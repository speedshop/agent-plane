use crate::{
    engine, internal,
    lease::{self, valid_id},
    machine::Output,
    workspace,
};
use anyhow::{Context, Result, ensure};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, File},
    io,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    time::Duration,
};
use tempfile::{NamedTempFile, TempDir};

pub const MAX_CPUS: u32 = 8;
pub const MAX_MEMORY_MIB: u32 = 16 * 1024;
const PROTOCOL_MAX_CPUS: u32 = 64;
const PROTOCOL_MAX_MEMORY_MIB: u32 = 128 * 1024;
const PENDING_RESULT: &str = "pending-result";
const RESULT: &str = "result";
const SMOLVM_OWNER_SHUTDOWN_GRACE: Duration = Duration::from_secs(25);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub jti: String,
    digest: [u8; 32],
    cpus: u32,
    memory_mib: u32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nomad: bool,
    pub boot: String,
    pub exp: u64,
    pub engine: engine::State,
}

impl Claim {
    pub fn read(job: &Path) -> Result<Self> {
        ensure!(
            fs::symlink_metadata(job)?.is_dir(),
            "unexpected runtime job directory"
        );
        let claim: Self = serde_json::from_slice(&fs::read(job.join("claim"))?)?;
        ensure!(
            valid_id(&claim.jti)
                && engine::valid_uuid(&claim.boot)
                && (1..=PROTOCOL_MAX_CPUS).contains(&claim.cpus)
                && (256..=PROTOCOL_MAX_MEMORY_MIB).contains(&claim.memory_mib),
            "invalid runtime claim"
        );
        Ok(claim)
    }

    pub fn matches(&self, signed: &str) -> bool {
        let digest: [u8; 32] = Sha256::digest(signed.as_bytes()).into();
        self.digest == digest
    }
}

struct Live {
    job: PathBuf,
    claim: Claim,
}

pub struct Allocation<'a> {
    pub sub: &'a str,
    pub jti: &'a str,
    pub exp: u64,
    pub cpus: u8,
    pub memory_mib: u32,
    pub nomad: bool,
    pub kind: Kind<'a>,
}

pub enum Kind<'a> {
    Command,
    ManagedCommand,
    Snapshot(&'a str),
    Workspace(&'a str),
    Harness(&'a str),
}

pub struct Reservations {
    boot: String,
    operations: HashMap<String, [u8; 32]>,
    live: Vec<Live>,
}

fn unlocked(lock: &File) -> io::Result<bool> {
    match lock.try_lock() {
        Ok(()) => Ok(true),
        Err(fs::TryLockError::WouldBlock) => Ok(false),
        Err(fs::TryLockError::Error(e)) => Err(e),
    }
}

pub fn durable(file: &File) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: `file` is a valid open file descriptor for the duration of the `F_FULLFSYNC` call.
        #[allow(unsafe_code)]
        let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) };
        if rc == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    file.sync_all()
}

#[derive(Deserialize, Serialize)]
pub struct Completion {
    #[serde(flatten)]
    pub output: Output,
    #[serde(default)]
    pub suspended: bool,
}

impl Completion {
    pub fn exited(output: Output) -> Self {
        Self {
            output,
            suspended: false,
        }
    }

    pub fn suspended() -> Self {
        Self {
            output: Output {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            },
            suspended: true,
        }
    }
}

pub fn supervisor_live(job: &Path) -> Result<bool> {
    Ok(!unlocked(&File::open(job.join("active"))?)?)
}

pub fn read_result(job: &Path) -> Result<Option<Completion>> {
    match fs::read(job.join(RESULT)) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn ending(job: &Path) -> Result<bool> {
    Ok(job.join(PENDING_RESULT).try_exists()? || job.join(RESULT).try_exists()?)
}

fn stage_result(job: &Path, result: &Completion) -> Result<()> {
    let mut file = NamedTempFile::new_in(job)?;
    serde_json::to_writer(&mut file, result)?;
    durable(file.as_file())?;
    file.persist_noclobber(job.join(PENDING_RESULT))?;
    durable(&File::open(job)?)?;
    Ok(())
}

fn stage_completion(job: &Path, result: &Completion) -> Result<()> {
    if result.suspended && lease::now()? >= Claim::read(job)?.exp {
        stage_result(
            job,
            &Completion::exited(Output::failure("compute lease expired")),
        )
    } else {
        stage_result(job, result)
    }
}

pub fn cancel_command(job: &Path, boot: &str) -> Result<(), StatusCode> {
    if !job.try_exists().map_err(internal)?
        || job.join("workspace").try_exists().map_err(internal)?
        || job.join("snapshot").try_exists().map_err(internal)?
        || job.join("harness").try_exists().map_err(internal)?
    {
        return Err(StatusCode::NOT_FOUND);
    }
    let claim = Claim::read(job).map_err(internal)?;
    if ending(job).map_err(internal)? {
        return Ok(());
    }
    let _gate = match engine::try_gate(job).map_err(internal)? {
        Some(gate) => gate,
        None if ending(job).map_err(internal)? => return Ok(()),
        None => return Err(StatusCode::SERVICE_UNAVAILABLE),
    };
    if !ending(job).map_err(internal)? {
        if claim.boot != boot || lease::now().map_err(internal)? >= claim.exp {
            return Err(StatusCode::CONFLICT);
        }
        stage_result(
            job,
            &Completion::exited(Output::failure("command canceled")),
        )
        .map_err(internal)?;
    }
    Ok(())
}

pub fn finish(job: &Path, claim: &Claim, same_boot: bool, result: &Completion) -> Result<bool> {
    let Some(_gate) = engine::try_gate(job)? else {
        return Ok(false);
    };
    if job.join(RESULT).try_exists()? {
        return Ok(true);
    }
    let workspace = job.join("workspace").try_exists()?;
    let harness = job.join("harness").try_exists()?;
    let harness_suspended = harness && job.join("suspend").try_exists()?;
    let pending = job.join(PENDING_RESULT);
    if harness {
        if !pending.try_exists()? {
            if harness_suspended {
                stage_completion(job, &Completion::suspended())?;
            } else {
                stage_completion(job, result)?;
            }
        }
        if !crate::harness::docker::cleaned(job, same_boot)? {
            return Ok(false);
        }
    }
    if same_boot && harness {
        if !engine::stop_ephemeral_cli(job)? {
            return Ok(false);
        }
        if engine::vm_live(job)? {
            if harness_suspended
                && pending
                    .metadata()?
                    .modified()?
                    .elapsed()
                    .unwrap_or_default()
                    >= SMOLVM_OWNER_SHUTDOWN_GRACE
            {
                engine::stop_ephemeral_vmm(job)?;
            }
            return Ok(false);
        }
    }
    let snapshot = job.join("snapshot").try_exists()?;
    if result.output.exit_code != 0
        && !pending.try_exists()?
        && (snapshot || job.join("scoped").try_exists()?)
        && !job.join("publishing").try_exists()?
    {
        stage_completion(job, result)?;
    }
    if same_boot && !workspace && !harness && engine::vm_live(job)? {
        if pending.try_exists()? {
            engine::stop_ephemeral_vmm(job)?;
        }
        return Ok(false);
    }
    if !pending.try_exists()? {
        if snapshot {
            if same_boot && !engine::guarded_cli_clean(job)? {
                return Ok(false);
            }
            use crate::snapshot::Publication;
            match crate::snapshot::complete(job, &result.output, claim.exp)? {
                Publication::Busy => return Ok(false),
                Publication::Failed => stage_completion(job, result)?,
                Publication::Finished(output) => stage_result(job, &Completion::exited(output))?,
            }
        } else {
            stage_completion(job, result)?;
        }
    }
    if same_boot
        && !harness
        && (!engine::guarded_cli_clean(job)? || (workspace && engine::vm_live(job)?))
    {
        return Ok(false);
    }
    if workspace && !workspace::cleanup(job)? {
        return Ok(false);
    }
    if !claim
        .engine
        .cleanup(job)
        .with_context(|| format!("cleaning engine state for {}", job.display()))?
    {
        return Ok(false);
    }
    fs::rename(pending, job.join(RESULT))?;
    durable(&File::open(job)?)?;
    Ok(true)
}

pub fn reconcile(job: &Path, claim: &Claim, boot: &str) -> Result<Option<Completion>> {
    if let Some(result) = read_result(job)? {
        return Ok(Some(result));
    }
    let old_boot = claim.boot != boot;
    let expired = lease::now()? >= claim.exp;
    if !old_boot && !expired && supervisor_live(job)? && !ending(job)? {
        return read_result(job);
    }
    let output = Output::failure(if old_boot {
        "sandbox interrupted by host restart"
    } else if expired {
        "compute lease expired"
    } else {
        "sandbox supervisor lost"
    });
    if finish(job, claim, !old_boot, &Completion::exited(output))? {
        return read_result(job);
    }
    Ok(None)
}

impl Reservations {
    pub fn open(boot: String) -> Result<Self> {
        let mut reservations = Self {
            boot,
            operations: HashMap::new(),
            live: Vec::new(),
        };
        for entry in fs::read_dir("jobs")? {
            let entry = entry?;
            ensure!(
                entry.file_name().to_str().is_some_and(valid_id) && entry.file_type()?.is_dir(),
                "unexpected runtime job directory"
            );
            let job = entry.path();
            let claim = Claim::read(&job)?;
            ensure!(
                reservations
                    .operations
                    .insert(claim.jti.clone(), claim.digest)
                    .is_none(),
                "duplicate runtime operation"
            );
            reservations.live.push(Live { job, claim });
        }
        reservations.reap();
        Ok(reservations)
    }

    pub fn extend(&mut self, jti: &str, exp: u64) {
        if let Some(live) = self.live.iter_mut().find(|live| live.claim.jti == jti) {
            live.claim.exp = exp;
        }
    }

    pub fn reap(&mut self) {
        self.live
            .retain(|live| match reconcile(&live.job, &live.claim, &self.boot) {
                Ok(output) => output.is_none(),
                Err(error) => {
                    internal(error);
                    true
                }
            });
    }

    pub fn reserve(
        &mut self,
        lease: Allocation<'_>,
        signed: &str,
        max_cpus: u32,
        max_memory_mib: u32,
        supervisor: &Path,
    ) -> Result<Option<File>, crate::ApiError> {
        let job = Path::new("jobs").join(lease.sub);
        let digest: [u8; 32] = Sha256::digest(signed.as_bytes()).into();
        if let Some(existing) = self.operations.get(lease.jti) {
            return if *existing == digest {
                Ok(None)
            } else {
                Err(StatusCode::CONFLICT.into())
            };
        }
        if lease::now().map_err(internal)? >= lease.exp {
            return Err(StatusCode::FORBIDDEN.into());
        }
        if job.try_exists().map_err(internal)? {
            return Err(StatusCode::CONFLICT.into());
        }
        self.reap();
        let mut cpus = u32::from(lease.cpus);
        let mut memory_mib = lease.memory_mib;
        for live in &self.live {
            cpus = cpus.saturating_add(live.claim.cpus);
            memory_mib = memory_mib.saturating_add(live.claim.memory_mib);
        }
        if cpus > max_cpus || memory_mib > max_memory_mib {
            return Err(crate::ApiError::CapacityExhausted);
        }
        let pending = TempDir::new_in("pending").map_err(internal)?;
        let claim = Claim {
            nomad: lease.nomad,
            jti: lease.jti.to_owned(),
            digest,
            cpus: lease.cpus.into(),
            memory_mib: lease.memory_mib,
            boot: self.boot.clone(),
            exp: lease.exp,
            engine: engine::State::prepare(pending.path()).map_err(internal)?,
        };
        let lock =
            prepare(pending.path(), &job, &claim, supervisor, lease.kind).map_err(internal)?;
        self.operations.insert(claim.jti.clone(), digest);
        self.live.push(Live { job, claim });
        durable(&File::open("jobs").map_err(internal)?).map_err(internal)?;
        Ok(Some(lock))
    }
}

pub fn base_builder(root: &Path) -> Result<(PathBuf, File, Claim)> {
    let pending = TempDir::new_in(root)?;
    let id = "00000000000000000000000000000000";
    let job = root.join(id);
    let claim = Claim {
        nomad: false,
        jti: id.to_owned(),
        digest: [0; 32],
        cpus: 1,
        memory_mib: 512,
        boot: engine::boot_id()?,
        exp: lease::now()? + 180,
        engine: engine::State::prepare(pending.path())?,
    };
    let lock = prepare(
        pending.path(),
        &job,
        &claim,
        &std::env::current_exe()?,
        Kind::ManagedCommand,
    )?;
    Ok((job, lock, claim))
}

fn prepare(
    path: &Path,
    job: &Path,
    claim: &Claim,
    supervisor: &Path,
    kind: Kind<'_>,
) -> Result<File> {
    let lock = File::create_new(path.join("active"))?;
    lock.try_lock()?;
    File::create_new(path.join("gate"))?;
    let marker = match kind {
        Kind::Workspace(id) => Some(("workspace", id)),
        Kind::Harness(id) => Some(("harness", id)),
        Kind::Command => None,
        Kind::ManagedCommand => Some(("scoped", "")),
        Kind::Snapshot(scope) => Some(("snapshot", scope)),
    };
    if let Some((name, id)) = marker {
        fs::write(path.join(name), id)?;
        durable(&File::open(path.join(name))?)?;
    }
    let file = File::create_new(path.join("claim"))?;
    serde_json::to_writer(&file, claim)?;
    durable(&file)?;
    symlink(supervisor, path.join(engine::ENTRY))?;
    durable(&File::open(path)?)?;
    fs::rename(path, job)?;
    Ok(lock)
}
