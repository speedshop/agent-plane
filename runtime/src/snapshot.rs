use crate::{
    engine::{self, State},
    lease::{Lease, valid_id},
    machine::{OVERLAY_GIB, Output, STORAGE_GIB},
    reservations::{durable, ending},
};
use anyhow::{Context, Result, ensure};
use ed25519_dalek::VerifyingKey;
use rustix::fs::{CWD, RenameFlags, renameat_with};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

pub(crate) const DISKS: [&str; 2] = ["storage", "overlay"];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    scope: String,
    id: String,
    commit: String,
    directory: State,
}

pub fn scope(lease: &Lease, key: &VerifyingKey, image: &str) -> Result<Option<String>> {
    let (project, compartment) = if let Some(s) = &lease.snapshot {
        (&s.project, &s.compartment)
    } else if let Some(w) = &lease.workspace {
        (&w.project, &w.compartment)
    } else {
        return Ok(None);
    };
    let binding = serde_json::to_vec(&(
        "ap-snapshot-v1",
        STORAGE_GIB,
        OVERLAY_GIB,
        key.as_bytes(),
        &lease.aud,
        project,
        compartment,
        &lease.repository,
        image,
        std::env::consts::ARCH,
        std::env::consts::OS,
    ))?;
    Ok(Some(format!("{:x}", Sha256::digest(binding))))
}

fn catalog(scope: &str) -> Result<PathBuf> {
    ensure!(
        scope.len() == 64 && scope.bytes().all(|c| c.is_ascii_hexdigit()),
        "invalid snapshot scope"
    );
    let root = Path::new("snapshots");
    engine::open_directory(root)?;
    Ok(root.join(scope))
}

pub(crate) fn metadata_file(path: &Path) -> Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= 1024,
        "invalid snapshot metadata"
    );
    Ok(file)
}

fn read_image(path: &Path, scope: &str) -> Result<Option<Image>> {
    match engine::open_directory(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    let image: Image = serde_json::from_reader(metadata_file(&path.join("image"))?)?;
    ensure!(
        image.scope == scope && valid_id(&image.id) && valid_commit(&image.commit),
        "snapshot binding mismatch"
    );
    image.directory.open(path)?;
    Ok(Some(image))
}

pub fn valid_commit(commit: &str) -> bool {
    commit.len() == 40 && commit.bytes().all(|c| c.is_ascii_hexdigit())
}

pub fn setup_command(setup_override: Option<&str>) -> Result<String> {
    crate::scripts::snapshot_setup_command(setup_override)
}

pub fn catalog_setup_command() -> &'static str {
    crate::scripts::guest_hook_with_catalog_fallback()
}

pub(crate) fn disk(dir: &Path, name: &str) -> Result<File> {
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join(format!("{name}.raw")))?;
    let meta = f.metadata()?;
    let gib = match name {
        "storage" => STORAGE_GIB,
        "overlay" => OVERLAY_GIB,
        _ => anyhow::bail!("unknown snapshot disk"),
    };
    ensure!(
        meta.is_file() && meta.len() == gib << 30,
        "invalid snapshot disk"
    );
    Ok(f)
}

pub fn pin(job: &Path, state: &Path, scope: &str, lease: &Lease) -> Result<Option<String>> {
    let dir = catalog(scope)?;
    let build = lease.snapshot.as_ref().is_some_and(|s| s.build);
    if build {
        fs::create_dir_all(&dir)?;
        durable(&engine::open_directory(Path::new("snapshots"))?)?;
    }
    let lock = match engine::open_directory(&dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound && !build => return Ok(None),
        other => other?,
    };
    loop {
        match lock.try_lock() {
            Ok(()) => break,
            Err(fs::TryLockError::WouldBlock)
                if crate::lease::now()? < lease.exp && !ending(job)? =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10))
            }
            Err(e) => return Err(e.into()),
        }
    }
    let _gate = engine::try_gate(job)?.context("sandbox is closing")?;
    ensure!(
        !ending(job)? && crate::lease::now()? < lease.exp,
        "sandbox is closing"
    );
    verify_state(job, state, lease)?;
    if build {
        let building = dir.join("building");
        if building.try_exists()? {
            let prior = io::read_to_string(metadata_file(&building)?)?;
            ensure!(
                valid_id(&prior) && Path::new("jobs").join(prior).join("result").is_file(),
                "snapshot build already in progress"
            );
        }
        let mut file = NamedTempFile::new_in(&dir)?;
        file.write_all(lease.sub.as_bytes())?;
        durable(file.as_file())?;
        file.persist(building)?;
        durable(&lock)?;
    }
    let Some(image) = read_image(&dir.join("current"), scope)? else {
        return Ok(None);
    };
    let source = dir.join("current");
    let pin = state.join("snapshot-pin");
    fs::create_dir(&pin)?;
    for name in DISKS {
        disk(&source, name)?;
        let file = format!("{name}.raw");
        fs::hard_link(source.join(&file), pin.join(file))?;
    }
    fs::hard_link(source.join("image"), pin.join("image"))?;
    durable(&engine::open_directory(&pin)?)?;
    durable(&engine::open_directory(state)?)?;
    Ok(Some(image.commit))
}

pub(crate) fn machine_dir(state: &Path) -> Result<PathBuf> {
    let hash = format!("{:x}", Sha256::digest(b"box"));
    let mut dir = engine::cache_path(state);
    if cfg!(target_os = "macos") {
        engine::open_directory(&state.join("Library"))?;
    }
    engine::open_directory(&dir)?;
    for part in Path::new("smolvm/vms")
        .iter()
        .chain(Path::new(&hash[..16]).iter())
    {
        dir.push(part);
        engine::open_directory(&dir)?;
    }
    ensure!(
        io::read_to_string(metadata_file(&dir.join("name"))?)? == "box",
        "wrong snapshot machine"
    );
    Ok(dir)
}

fn verify_state(job: &Path, state: &Path, lease: &Lease) -> Result<()> {
    if lease.workspace.is_some() {
        ensure!(
            crate::workspace::open_vm(job)? == state,
            "workspace changed"
        );
    } else {
        crate::reservations::Claim::read(job)?.engine.open(state)?;
    }
    Ok(())
}

pub fn restore(job: &Path, state: &Path, lease: &Lease, disks: Option<[File; 2]>) -> Result<()> {
    let _gate = engine::try_gate(job)?.context("sandbox is closing")?;
    ensure!(
        !ending(job)? && crate::lease::now()? < lease.exp,
        "sandbox is closing"
    );
    verify_state(job, state, lease)?;
    let target = machine_dir(state)?;
    let disks = match disks {
        Some(disks) => disks,
        None => {
            let pin = state.join("snapshot-pin");
            engine::open_directory(&pin)?;
            [disk(&pin, DISKS[0])?, disk(&pin, DISKS[1])?]
        }
    };
    for (name, source) in DISKS.into_iter().zip(disks) {
        let out = target.join(format!("{name}.raw"));
        for path in [&out, &target.join(format!("{name}.qcow2"))] {
            match fs::symlink_metadata(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
                Ok(_) => anyhow::bail!("machine already has a disk"),
            }
        }
        let original = source.metadata()?;
        clone_disk(source, &out)?;
        let cloned = disk(&target, name)?;
        let meta = cloned.metadata()?;
        ensure!(
            meta.nlink() == 1 && (meta.dev(), meta.ino()) != (original.dev(), original.ino()),
            "cloned disk is not private"
        );
        cloned.set_permissions(fs::Permissions::from_mode(0o600))?;
        let mut marker = File::create_new(target.join(format!("{name}.formatted")))?;
        marker.write_all(b"1")?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn clone_disk(source: File, out: &Path) -> Result<()> {
    use std::os::fd::AsRawFd;
    let path = std::ffi::CString::new(out.as_os_str().as_encoded_bytes())?;
    // SAFETY: `source` is an open file descriptor and `path` is a valid NUL-terminated path.
    if unsafe { libc::fclonefileat(source.as_raw_fd(), libc::AT_FDCWD, path.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error()).context("cloning snapshot disk");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn clone_disk(mut source: File, out: &Path) -> Result<()> {
    use rustix::fs::{SeekFrom, seek};
    use std::io::Read;
    use std::os::fd::AsRawFd;
    let mut dest = File::create_new(out)?;
    // SAFETY: `dest` and `source` are valid open file descriptors for the `FICLONE` ioctl.
    if unsafe { libc::ioctl(dest.as_raw_fd(), libc::FICLONE, source.as_raw_fd()) } == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    ensure!(
        matches!(
            err.raw_os_error(),
            Some(libc::EOPNOTSUPP | libc::ENOTTY | libc::EXDEV | libc::EINVAL)
        ),
        "cannot clone snapshot: {err}"
    );
    let size = source.metadata()?.len();
    let mut offset = 0;
    while offset < size {
        let start = match seek(&source, SeekFrom::Data(offset)) {
            Ok(value) => value,
            Err(rustix::io::Errno::NXIO) => break,
            Err(e) => return Err(e.into()),
        };
        let end = seek(&source, SeekFrom::Hole(start))?;
        ensure!(
            start >= offset && start < end && end <= size,
            "invalid snapshot extent"
        );
        seek(&source, SeekFrom::Start(start))?;
        seek(&dest, SeekFrom::Start(start))?;
        let bytes = io::copy(&mut (&mut source).take(end - start), &mut dest)?;
        ensure!(bytes == end - start, "short snapshot disk");
        offset = end;
    }
    dest.set_len(size)?;
    Ok(())
}

pub fn seal(job: &Path, lease: &Lease, scope: &str, commit: &str) -> Result<()> {
    let _gate = engine::try_gate(job)?.context("snapshot is closing")?;
    ensure!(
        !ending(job)?
            && crate::lease::now()? < lease.exp
            && !engine::vm_live(job)?
            && engine::guarded_cli_clean(job)?,
        "snapshot build is not quiescent"
    );
    let state = State::path(job);
    crate::reservations::Claim::read(job)?.engine.open(&state)?;
    let source = machine_dir(&state)?;
    let next = state.join("sealed");
    fs::create_dir(&next)?;
    for name in DISKS {
        let file = disk(&source, name)?;
        ensure!(
            file.metadata()?.nlink() == 1
                && io::read_to_string(metadata_file(&source.join(format!("{name}.formatted")))?)?
                    == "1"
                && !source.join(format!("{name}.qcow2")).try_exists()?,
            "unexpected snapshot source"
        );
        durable(&file)?;
        let raw = format!("{name}.raw");
        fs::rename(source.join(&raw), next.join(raw))?;
    }
    let image = Image {
        scope: scope.to_owned(),
        id: lease.sub.clone(),
        commit: commit.to_owned(),
        directory: State::record(&next)?,
    };
    let f = File::create_new(next.join("image"))?;
    serde_json::to_writer(&f, &image)?;
    durable(&f)?;
    durable(&engine::open_directory(&next)?)?;
    durable(&engine::open_directory(&state)?)?;
    Ok(())
}

pub enum Publication {
    Busy,
    Failed,
    Finished(Output),
}

pub fn complete(job: &Path, result: &Output, exp: u64) -> Result<Publication> {
    let scope = fs::read_to_string(job.join("snapshot"))?;
    let dir = catalog(&scope)?;
    let lock = match engine::open_directory(&dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound && result.exit_code != 0 => {
            return Ok(Publication::Failed);
        }
        other => other?,
    };
    match lock.try_lock() {
        Ok(()) => (),
        Err(fs::TryLockError::WouldBlock) => return Ok(Publication::Busy),
        Err(fs::TryLockError::Error(e)) => return Err(e.into()),
    }
    let id = job
        .file_name()
        .and_then(|id| id.to_str())
        .context("missing build id")?;
    let target = dir.join("current");
    let prior = read_image(&target, &scope)?;
    let state = State::path(job);
    if !prior.as_ref().is_some_and(|p| p.id == id) {
        if result.exit_code != 0 {
            return Ok(Publication::Failed);
        }
        ensure!(
            io::read_to_string(metadata_file(&dir.join("building"))?)? == id,
            "snapshot build slot lost"
        );
        crate::reservations::Claim::read(job)?.engine.open(&state)?;
        let next = state.join("sealed");
        let image = read_image(&next, &scope)?.context("missing sealed snapshot")?;
        ensure!(image.id == id, "wrong snapshot candidate");
        for name in DISKS {
            disk(&next, name)?;
        }
        durable(&File::create_new(job.join("publishing"))?)?;
        durable(&engine::open_directory(job)?)?;
        if crate::lease::now()? >= exp {
            return Ok(Publication::Finished(Output::failure(
                "compute lease expired",
            )));
        }
        if prior.is_some() {
            renameat_with(CWD, &next, CWD, &target, RenameFlags::EXCHANGE)?;
        } else {
            fs::rename(next, &target)?;
        }
    }
    durable(&lock)?;
    durable(&engine::open_directory(&state)?)?;
    let image = read_image(&target, &scope)?.context("snapshot missing")?;
    ensure!(image.id == id, "snapshot publication failed");
    Ok(Publication::Finished(Output {
        exit_code: 0,
        stdout: format!("{}\n", image.commit),
        stderr: String::new(),
    }))
}
