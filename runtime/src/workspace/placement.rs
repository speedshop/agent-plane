use super::guest::guest_command;
use super::{GUEST_BIN, available};
use crate::{
    Runtime, engine, internal,
    lease::{Lease, Workspace, valid_id},
    reservations::{Claim, durable, ending, read_result},
};
use anyhow::{Context, Result, ensure};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use std::{
    env,
    fs::{self, File},
    io,
    os::{
        fd::AsRawFd,
        unix::{fs::FileTypeExt, net::UnixStream},
    },
    path::{Path, PathBuf},
    process::Stdio,
};
use tempfile::{NamedTempFile, TempDir};
use tokio::process::Child;

#[derive(Serialize, Deserialize, PartialEq)]
struct Owner {
    session_id: String,
    project: String,
    compartment: String,
    repository: String,
    cpus: u8,
    memory_mib: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Placement {
    id: String,
    previous: Option<String>,
    owner: Owner,
    disk: engine::State,
}

impl Placement {
    fn read(dir: &Path) -> Result<Self> {
        let placement: Self = serde_json::from_slice(&fs::read(dir.join("placement"))?)?;
        ensure!(
            valid_id(&placement.id) && placement.previous.as_deref().is_none_or(valid_id),
            "invalid workspace placement"
        );
        Ok(placement)
    }

    fn write(&self, dir: &Path, lock: &File) -> Result<()> {
        let mut file = NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut file, self)?;
        durable(file.as_file())?;
        file.persist(dir.join("placement"))?;
        durable(lock)?;
        Ok(())
    }
}

pub(super) fn discard(job: &Path, id: &str) -> Result<(), StatusCode> {
    let dir = workspace_dir(job).map_err(internal)?;
    let lock = engine::open_directory(&dir).map_err(internal)?;
    lock.try_lock().map_err(|_| StatusCode::CONFLICT)?;
    if job.join("archived").is_file() {
        return Ok(());
    }
    let placement = Placement::read(&dir).map_err(internal)?;
    if placement.id != id {
        return Err(StatusCode::CONFLICT);
    }
    remove_disk(&dir, &lock, &placement.disk, &job.join("archiving")).map_err(internal)?;
    fs::rename(job.join("archiving"), job.join("archived")).map_err(internal)?;
    durable(&File::open(job).map_err(internal)?).map_err(internal)?;
    Ok(())
}

fn remove_disk(dir: &Path, lock: &File, state: &engine::State, intent: &Path) -> Result<()> {
    let vm = dir.join("vm");
    match state.open(&vm) {
        Ok(_owned) => {
            if !intent.try_exists()? {
                durable(&File::create_new(intent)?)?;
                durable(&File::open(
                    intent.parent().context("missing intent directory")?,
                )?)?;
            }
            fs::remove_dir_all(&vm)?;
        }
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
                && intent.try_exists()? => {}
        Err(error) => return Err(error),
    }
    durable(lock)?;
    Ok(())
}

fn runtime_dir(job: &Path) -> Result<&Path> {
    job.parent()
        .and_then(Path::parent)
        .context("missing runtime directory")
}

fn workspace_dir(job: &Path) -> Result<PathBuf> {
    let id = fs::read_to_string(job.join("workspace"))?;
    ensure!(valid_id(&id), "invalid workspace ID");
    Ok(runtime_dir(job)?.join("spaces").join(id))
}

pub struct Binding {
    directory: PathBuf,
    original: Placement,
}

impl Binding {
    pub fn current(&self) -> Result<(PathBuf, Option<String>)> {
        let placement = Placement::read(&self.directory)?;
        let job = Path::new("jobs").join(&placement.id);
        ensure!(
            placement.owner == self.original.owner
                && workspace_dir(&job)? == self.directory
                && job.join("ready").is_file()
                && !job.join("suspend").try_exists()?
                && available(&job, &Claim::read(&job)?, &engine::boot_id()?)?,
            "unavailable workspace"
        );
        self.original.disk.open(&self.directory.join("vm"))?;
        let successor = (placement.id != self.original.id).then_some(placement.id);
        Ok((tool_socket(&job)?, successor))
    }
}

pub fn bind(id: &str, session: &str, project: &str, compartment: &str) -> Result<Binding> {
    ensure!(valid_id(id), "invalid workspace placement");
    let job = Path::new("jobs").join(id);
    let directory = workspace_dir(&job)?;
    let placement = Placement::read(&directory)?;
    ensure!(
        placement.id == id
            && placement.owner.session_id == session
            && placement.owner.project == project
            && placement.owner.compartment == compartment,
        "unavailable workspace"
    );
    let binding = Binding {
        directory,
        original: placement,
    };
    ensure!(
        binding.current()?.1.is_none(),
        "workspace changed during binding"
    );
    Ok(binding)
}

pub struct PreviewTarget {
    binding: Binding,
    job: PathBuf,
}

impl PreviewTarget {
    pub fn bind(id: &str, session: &str, project: &str, compartment: &str) -> Result<Self> {
        let binding = bind(id, session, project, compartment)?;
        let job = env::current_dir()?.join("jobs").join(id);
        Ok(Self { binding, job })
    }

    pub fn check(&self, boot: &str, exp: u64) -> Result<()> {
        let placement = Placement::read(&self.binding.directory)?;
        let claim = Claim::read(&self.job)?;
        ensure!(
            placement.id == self.binding.original.id
                && placement.owner == self.binding.original.owner
                && workspace_dir(&self.job)? == env::current_dir()?.join(&self.binding.directory)
                && self.job.join("ready").is_file()
                && !self.job.join("suspend").try_exists()?
                && crate::lease::now()? < exp
                && exp <= claim.exp
                && available(&self.job, &claim, boot)?
                && engine::vm_live(&self.job)?,
            "workspace unavailable for preview"
        );
        self.binding
            .original
            .disk
            .open(&self.binding.directory.join("vm"))?;
        Ok(())
    }

    pub fn exec(&self, runtime: &Runtime, exp: u64, port: u16) -> Result<(Child, UnixStream)> {
        self.check(&runtime.boot, exp)?;
        let left = exp
            .checked_sub(crate::lease::now()?)
            .filter(|&left| left > 0)
            .context("preview expired")?;
        let state = env::current_dir()?.join(self.binding.directory.join("vm"));
        let (cancel, guard) = UnixStream::pair()?;
        let mut cmd = guest_command(&self.job, &state, &runtime.config.smolvm, "exec", true);
        cmd.args([
            "-i",
            "--timeout",
            &format!("{left}s"),
            "--",
            GUEST_BIN,
            "preview-relay",
            &port.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        // SAFETY: The `pre_exec` closure only calls async-signal-safe `dup2` and `fcntl` on `guard`,
        // which is moved into the closure and remains open until `exec`.
        #[allow(unsafe_code)]
        unsafe {
            cmd.pre_exec(move || {
                let fd = engine::PREVIEW_CANCEL_FD;
                if libc::dup2(guard.as_raw_fd(), fd) < 0 || libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok((cmd.spawn()?, cancel))
    }
}

pub(super) fn tool_socket(job: &Path) -> Result<PathBuf> {
    Ok(Path::new("tools").join(job.file_name().context("missing placement ID")?))
}

pub fn open_vm(job: &Path) -> Result<PathBuf> {
    let dir = workspace_dir(job)?;
    let _directory = engine::open_directory(&dir)?;
    let placement = Placement::read(&dir)?;
    ensure!(
        job.file_name()
            .is_some_and(|id| id == placement.id.as_str()),
        "workspace placement changed"
    );
    let vm = dir.join("vm");
    placement.disk.open(&vm)?;
    Ok(vm)
}

pub(super) fn mark(job: &Path, name: &str) -> Result<()> {
    durable(&File::create_new(job.join(name))?)?;
    durable(&File::open(job)?)?;
    Ok(())
}

pub(super) fn acquire(
    job: &Path,
    lease: &Lease,
    space: &Workspace,
    _prepared: bool,
) -> Result<PathBuf> {
    let _gate = engine::try_gate(job)?.context("workspace finalization in progress")?;
    ensure!(
        !ending(job)? && crate::lease::now()? < lease.exp,
        "workspace lease ended"
    );
    let dir = workspace_dir(job)?;
    ensure!(
        dir.file_name().is_some_and(|id| id == space.id.as_str()),
        "workspace claim mismatch"
    );
    let root = dir.parent().context("missing spaces directory")?;
    let spaces = engine::open_directory(root)?;
    let owner = Owner {
        session_id: space.session_id.clone(),
        project: space.project.clone(),
        compartment: space.compartment.clone(),
        repository: lease.repository.clone(),
        cpus: lease.cpus,
        memory_mib: lease.memory_mib,
    };
    if let Some(previous) = &space.resume_from {
        let lock = engine::open_directory(&dir)?;
        lock.try_lock()?;
        let mut placement = Placement::read(&dir)?;
        ensure!(placement.owner == owner, "workspace owner mismatch");
        let prior = job.with_file_name(previous);
        ensure!(
            placement.id == *previous
                && read_result(&prior)?.is_some()
                && prior.join("ready").is_file()
                && !prior.join("archiving").try_exists()?
                && !prior.join("archived").try_exists()?,
            "stale or unavailable placement"
        );
        placement.disk.open(&dir.join("vm"))?;
        placement.id.clone_from(&lease.sub);
        placement.previous = Some(previous.clone());
        mark(job, "acquiring")?;
        placement.write(&dir, &lock)?;
    } else {
        match fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
            Ok(_) => anyhow::bail!("workspace already exists"),
        }
        let pending = TempDir::new_in(root)?;
        let vm = pending.path().join("vm");
        fs::create_dir(&vm)?;
        engine::link_image_cache(&vm)?;
        let placement = Placement {
            id: lease.sub.clone(),
            previous: None,
            owner,
            disk: engine::State::record(&vm)?,
        };
        placement.write(pending.path(), &File::open(pending.path())?)?;
        mark(job, "acquiring")?;
        fs::rename(pending.path(), &dir)?;
        durable(&spaces)?;
    }
    Ok(dir.join("vm"))
}

pub fn cleanup(job: &Path) -> Result<bool> {
    let endpoint = runtime_dir(job)?.join(tool_socket(job)?);
    match fs::symlink_metadata(&endpoint) {
        Ok(meta) => {
            ensure!(meta.file_type().is_socket(), "unexpected workspace endpoint");
            fs::remove_file(&endpoint)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    if !job.join("acquiring").try_exists()? || job.join("ready").try_exists()? {
        return Ok(true);
    }
    let dir = workspace_dir(job)?;
    let lock = match engine::open_directory(&dir) {
        Ok(lock) => lock,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e.into()),
    };
    match lock.try_lock() {
        Ok(()) => (),
        Err(fs::TryLockError::WouldBlock) => return Ok(false),
        Err(fs::TryLockError::Error(e)) => return Err(e.into()),
    }
    let mut placement = Placement::read(&dir)?;
    if !job
        .file_name()
        .is_some_and(|id| id == placement.id.as_str())
    {
        return Ok(true);
    }
    if let Some(previous) = placement.previous.take() {
        placement.id = previous;
        placement.write(&dir, &lock)?;
    } else {
        remove_disk(&dir, &lock, &placement.disk, &job.join("discarding"))?;
    }
    Ok(true)
}
