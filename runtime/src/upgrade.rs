use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const RELEASES_DIR: &str = "releases";
const SNAPSHOTS_DIR: &str = "snapshots";
const SANDBOXES_DIR: &str = "sandboxes";
const CURRENT_POINTER: &str = "current.json";
const RELEASE_MANIFEST: &str = "release.json";
const SNAPSHOT_MANIFEST: &str = "snapshot.json";
const PIN_MANIFEST: &str = "pin.json";
const RUNTIME_ARTIFACT: &str = "runtime";
const SANDBOX_IMAGE_ARTIFACT: &str = "sandbox.tar";
const SNAPSHOT_DISK: &str = "disk.raw";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSpec {
    pub version: String,
    pub runtime_sha256: String,
    pub sandbox_image_sha256: String,
    pub harness_images: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    pub version: String,
    pub runtime_sha256: String,
    pub sandbox_image_sha256: String,
    pub harness_images: BTreeMap<String, String>,
    pub runtime_path: PathBuf,
    pub sandbox_image_path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CurrentPointer {
    version: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRecord {
    pub scope: String,
    pub release_version: String,
    pub runtime_sha256: String,
    pub sandbox_image_sha256: String,
    pub project: String,
    pub compartment: String,
    pub repository: String,
    pub commit: String,
    pub disk_path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxPin {
    pub sandbox_id: String,
    pub release_version: String,
    pub runtime_sha256: String,
    pub sandbox_image_sha256: String,
    pub harness_images: BTreeMap<String, String>,
    pub snapshot_scope: Option<String>,
    pub snapshot_commit: Option<String>,
    pub cow_clone_path: PathBuf,
    pub running: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeResult {
    pub previous_version: Option<String>,
    pub active_version: String,
    pub untouched_sandboxes: Vec<String>,
}

pub struct UpgradeStore {
    root: PathBuf,
}

impl UpgradeStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        for sub in [RELEASES_DIR, SNAPSHOTS_DIR, SANDBOXES_DIR] {
            let dir = root.join(sub);
            fs::create_dir_all(&dir)?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn release_dir(&self, version: &str) -> Result<PathBuf> {
        validate_identifier(version, "release version")?;
        Ok(self.root.join(RELEASES_DIR).join(version))
    }

    pub fn install_release(
        &self,
        spec: &ReleaseSpec,
        runtime_bytes: &[u8],
        sandbox_image_bytes: &[u8],
    ) -> Result<ReleaseManifest> {
        validate_release_spec(spec)?;
        ensure!(!runtime_bytes.is_empty(), "runtime binary artifact is empty");
        ensure!(
            !sandbox_image_bytes.is_empty(),
            "sandbox image artifact is empty"
        );
        let actual_runtime = sha256_hex(runtime_bytes);
        ensure!(
            actual_runtime == spec.runtime_sha256,
            "runtime artifact digest mismatch: expected {}, got {actual_runtime}",
            spec.runtime_sha256
        );
        let actual_sandbox = sha256_hex(sandbox_image_bytes);
        ensure!(
            actual_sandbox == spec.sandbox_image_sha256,
            "sandbox image digest mismatch: expected {}, got {actual_sandbox}",
            spec.sandbox_image_sha256
        );

        let final_dir = self.release_dir(&spec.version)?;
        ensure!(
            !final_dir.try_exists()?,
            "release {} already exists and is immutable",
            spec.version
        );

        let releases_root = self.root.join(RELEASES_DIR);
        let staging = tempfile::Builder::new()
            .prefix(".stage-")
            .tempdir_in(&releases_root)?;
        let stage_path = staging.path();

        let runtime_stage = stage_path.join(RUNTIME_ARTIFACT);
        write_readonly_file(&runtime_stage, runtime_bytes, 0o500)?;

        let sandbox_stage = stage_path.join(SANDBOX_IMAGE_ARTIFACT);
        write_readonly_file(&sandbox_stage, sandbox_image_bytes, 0o400)?;

        let manifest = ReleaseManifest {
            version: spec.version.clone(),
            runtime_sha256: spec.runtime_sha256.clone(),
            sandbox_image_sha256: spec.sandbox_image_sha256.clone(),
            harness_images: spec.harness_images.clone(),
            runtime_path: final_dir.join(RUNTIME_ARTIFACT),
            sandbox_image_path: final_dir.join(SANDBOX_IMAGE_ARTIFACT),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        write_readonly_file(&stage_path.join(RELEASE_MANIFEST), &manifest_bytes, 0o400)?;

        fs::set_permissions(stage_path, fs::Permissions::from_mode(0o500))?;
        let kept = staging.keep();
        if let Err(err) = fs::rename(&kept, &final_dir) {
            let _ = fs::set_permissions(&kept, fs::Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&kept);
            return Err(err).context("publishing immutable release directory");
        }
        sync_dir(&releases_root)?;

        if !self.root.join(CURRENT_POINTER).try_exists()? {
            self.write_current(&spec.version)?;
        }

        Ok(manifest)
    }

    pub fn current(&self) -> Result<ReleaseManifest> {
        let pointer_path = self.root.join(CURRENT_POINTER);
        let pointer: CurrentPointer =
            serde_json::from_slice(&fs::read(&pointer_path).context("reading current release pointer")?)?;
        self.load_release(&pointer.version)
    }

    pub fn load_release(&self, version: &str) -> Result<ReleaseManifest> {
        let dir = self.release_dir(version)?;
        let manifest_path = dir.join(RELEASE_MANIFEST);
        let manifest: ReleaseManifest = serde_json::from_slice(
            &fs::read(&manifest_path)
                .with_context(|| format!("reading release manifest for {version}"))?,
        )?;
        ensure!(
            manifest.version == version,
            "release manifest version mismatch"
        );
        Ok(manifest)
    }

    /// Atomically upgrades the compute host's active runtime and harness images to `spec`.
    /// Existing running sandboxes and their copy-on-write snapshot clones remain completely
    /// untouched on their pinned release versions.
    pub fn upgrade_to(
        &self,
        spec: &ReleaseSpec,
        runtime_bytes: &[u8],
        sandbox_image_bytes: &[u8],
    ) -> Result<UpgradeResult> {
        let previous_version = if self.root.join(CURRENT_POINTER).try_exists()? {
            Some(self.current()?.version)
        } else {
            None
        };

        let untouched_sandboxes: Vec<String> = self
            .list_running_sandboxes()?
            .into_iter()
            .map(|pin| pin.sandbox_id)
            .collect();

        if !self.release_dir(&spec.version)?.try_exists()? {
            self.install_release(spec, runtime_bytes, sandbox_image_bytes)?;
        } else {
            // Verify existing immutable release matches the requested spec before switching.
            let existing = self.load_release(&spec.version)?;
            ensure!(
                existing.runtime_sha256 == spec.runtime_sha256
                    && existing.sandbox_image_sha256 == spec.sandbox_image_sha256
                    && existing.harness_images == spec.harness_images,
                "existing release {} does not match requested spec",
                spec.version
            );
        }

        self.write_current(&spec.version)?;

        Ok(UpgradeResult {
            previous_version,
            active_version: spec.version.clone(),
            untouched_sandboxes,
        })
    }

    pub fn snapshot_scope(
        project: &str,
        compartment: &str,
        repository: &str,
        release: &ReleaseManifest,
    ) -> String {
        let payload = serde_json::to_vec(&(
            "ap-snapshot-v2",
            project,
            compartment,
            repository,
            &release.runtime_sha256,
            &release.sandbox_image_sha256,
            std::env::consts::ARCH,
            std::env::consts::OS,
        ))
        .expect("serializing snapshot scope tuple");
        sha256_hex(&payload)
    }

    /// Builds and atomically publishes a snapshot using the host's currently active release.
    pub fn build_snapshot(
        &self,
        project: &str,
        compartment: &str,
        repository: &str,
        commit: &str,
        disk_bytes: &[u8],
    ) -> Result<SnapshotRecord> {
        ensure!(
            commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid snapshot commit"
        );
        ensure!(!disk_bytes.is_empty(), "snapshot disk cannot be empty");

        let release = self.current()?;
        let scope = Self::snapshot_scope(project, compartment, repository, &release);
        let scope_dir = self.root.join(SNAPSHOTS_DIR).join(&scope);
        fs::create_dir_all(&scope_dir)?;
        fs::set_permissions(&scope_dir, fs::Permissions::from_mode(0o700))?;

        let staging = tempfile::Builder::new()
            .prefix(".build-")
            .tempdir_in(&scope_dir)?;
        let stage_path = staging.path();

        let final_current = scope_dir.join("current");
        let record = SnapshotRecord {
            scope: scope.clone(),
            release_version: release.version.clone(),
            runtime_sha256: release.runtime_sha256.clone(),
            sandbox_image_sha256: release.sandbox_image_sha256.clone(),
            project: project.to_owned(),
            compartment: compartment.to_owned(),
            repository: repository.to_owned(),
            commit: commit.to_owned(),
            disk_path: final_current.join(SNAPSHOT_DISK),
        };

        write_readonly_file(&stage_path.join(SNAPSHOT_DISK), disk_bytes, 0o400)?;
        write_readonly_file(
            &stage_path.join(SNAPSHOT_MANIFEST),
            &serde_json::to_vec_pretty(&record)?,
            0o400,
        )?;
        fs::set_permissions(stage_path, fs::Permissions::from_mode(0o500))?;

        let kept = staging.keep();
        if final_current.try_exists()? {
            let old = scope_dir.join(format!(".replaced-{}", std::process::id()));
            if old.try_exists()? {
                make_writable_recursive(&old)?;
                fs::remove_dir_all(&old)?;
            }
            fs::rename(&final_current, &old)?;
            fs::rename(&kept, &final_current)?;
            make_writable_recursive(&old)?;
            fs::remove_dir_all(&old)?;
        } else {
            fs::rename(&kept, &final_current)?;
        }
        sync_dir(&scope_dir)?;

        Ok(record)
    }

    pub fn lookup_snapshot(
        &self,
        project: &str,
        compartment: &str,
        repository: &str,
        release: &ReleaseManifest,
    ) -> Result<Option<SnapshotRecord>> {
        let scope = Self::snapshot_scope(project, compartment, repository, release);
        let manifest_path = self
            .root
            .join(SNAPSHOTS_DIR)
            .join(&scope)
            .join("current")
            .join(SNAPSHOT_MANIFEST);
        match fs::read(&manifest_path) {
            Ok(bytes) => {
                let record: SnapshotRecord = serde_json::from_slice(&bytes)?;
                ensure!(record.scope == scope, "snapshot scope mismatch");
                Ok(Some(record))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// Launches a new sandbox pinned to the currently active release and a private
    /// copy-on-write clone of the matching snapshot disk.
    pub fn launch_sandbox(
        &self,
        sandbox_id: &str,
        project: &str,
        compartment: &str,
        repository: &str,
    ) -> Result<SandboxPin> {
        validate_identifier(sandbox_id, "sandbox ID")?;
        let release = self.current()?;
        let sandbox_dir = self.root.join(SANDBOXES_DIR).join(sandbox_id);
        ensure!(
            !sandbox_dir.try_exists()?,
            "sandbox {sandbox_id} already exists"
        );
        fs::create_dir(&sandbox_dir)?;
        fs::set_permissions(&sandbox_dir, fs::Permissions::from_mode(0o700))?;

        let cow_clone_path = sandbox_dir.join(SNAPSHOT_DISK);
        let snapshot = self.lookup_snapshot(project, compartment, repository, &release)?;
        let (snapshot_scope, snapshot_commit) = if let Some(snap) = snapshot {
            let source = File::options()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&snap.disk_path)
                .with_context(|| format!("opening snapshot disk {}", snap.disk_path.display()))?;
            let orig_meta = source.metadata()?;
            clone_cow_disk(source, &cow_clone_path)?;
            let cloned_meta = fs::symlink_metadata(&cow_clone_path)?;
            ensure!(
                cloned_meta.is_file()
                    && cloned_meta.nlink() == 1
                    && (cloned_meta.dev(), cloned_meta.ino())
                        != (orig_meta.dev(), orig_meta.ino()),
                "sandbox CoW clone is not private"
            );
            fs::set_permissions(&cow_clone_path, fs::Permissions::from_mode(0o600))?;
            (Some(snap.scope), Some(snap.commit))
        } else {
            let mut file = File::create_new(&cow_clone_path)?;
            file.write_all(b"")?;
            file.sync_all()?;
            fs::set_permissions(&cow_clone_path, fs::Permissions::from_mode(0o600))?;
            (None, None)
        };

        let pin = SandboxPin {
            sandbox_id: sandbox_id.to_owned(),
            release_version: release.version,
            runtime_sha256: release.runtime_sha256,
            sandbox_image_sha256: release.sandbox_image_sha256,
            harness_images: release.harness_images,
            snapshot_scope,
            snapshot_commit,
            cow_clone_path,
            running: true,
        };
        write_atomic_json(&sandbox_dir.join(PIN_MANIFEST), &pin)?;
        sync_dir(&sandbox_dir)?;

        Ok(pin)
    }

    pub fn sandbox_pin(&self, sandbox_id: &str) -> Result<SandboxPin> {
        validate_identifier(sandbox_id, "sandbox ID")?;
        let path = self
            .root
            .join(SANDBOXES_DIR)
            .join(sandbox_id)
            .join(PIN_MANIFEST);
        let pin: SandboxPin = serde_json::from_slice(
            &fs::read(&path).with_context(|| format!("reading pin for sandbox {sandbox_id}"))?,
        )?;
        ensure!(pin.sandbox_id == sandbox_id, "sandbox pin ID mismatch");
        Ok(pin)
    }

    pub fn stop_sandbox(&self, sandbox_id: &str) -> Result<SandboxPin> {
        let mut pin = self.sandbox_pin(sandbox_id)?;
        pin.running = false;
        let path = self
            .root
            .join(SANDBOXES_DIR)
            .join(sandbox_id)
            .join(PIN_MANIFEST);
        write_atomic_json(&path, &pin)?;
        Ok(pin)
    }

    pub fn list_running_sandboxes(&self) -> Result<Vec<SandboxPin>> {
        let dir = self.root.join(SANDBOXES_DIR);
        let mut running = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path().join(PIN_MANIFEST);
            if !path.is_file() {
                continue;
            }
            let pin: SandboxPin = serde_json::from_slice(&fs::read(&path)?)?;
            if pin.running {
                running.push(pin);
            }
        }
        running.sort_by(|a, b| a.sandbox_id.cmp(&b.sandbox_id));
        Ok(running)
    }

    /// Garbage-collects old release directories that are neither `current` nor pinned
    /// by any running sandbox.
    pub fn gc_unreferenced_releases(&self) -> Result<Vec<String>> {
        let mut pinned = BTreeSet::new();
        if self.root.join(CURRENT_POINTER).try_exists()? {
            pinned.insert(self.current()?.version);
        }
        for sandbox in self.list_running_sandboxes()? {
            pinned.insert(sandbox.release_version);
        }

        let releases_root = self.root.join(RELEASES_DIR);
        let mut removed = Vec::new();
        for entry in fs::read_dir(&releases_root)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(version) = name.to_str() else {
                continue;
            };
            if version.starts_with('.') || pinned.contains(version) {
                continue;
            }
            let path = entry.path();
            if path.is_dir() {
                make_writable_recursive(&path)?;
                fs::remove_dir_all(&path)?;
                removed.push(version.to_owned());
            }
        }
        removed.sort();
        Ok(removed)
    }

    fn write_current(&self, version: &str) -> Result<()> {
        validate_identifier(version, "release version")?;
        let pointer = CurrentPointer {
            version: version.to_owned(),
        };
        write_atomic_json(&self.root.join(CURRENT_POINTER), &pointer)?;
        sync_dir(&self.root)?;
        Ok(())
    }
}

fn validate_release_spec(spec: &ReleaseSpec) -> Result<()> {
    validate_identifier(&spec.version, "release version")?;
    ensure!(
        is_sha256_hex(&spec.runtime_sha256),
        "runtime_sha256 must be 64 lowercase hex characters"
    );
    ensure!(
        is_sha256_hex(&spec.sandbox_image_sha256),
        "sandbox_image_sha256 must be 64 lowercase hex characters"
    );
    ensure!(
        !spec.harness_images.is_empty(),
        "release must specify at least one harness image"
    );
    for (harness, image_ref) in &spec.harness_images {
        validate_identifier(harness, "harness name")?;
        ensure!(
            image_ref
                .strip_prefix("sha256:")
                .is_some_and(is_sha256_hex),
            "harness image for {harness} must be an immutable sha256:<64-hex> digest"
        );
    }
    Ok(())
}

fn validate_identifier(value: &str, label: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 128
            && !value.starts_with('.')
            && !value.contains("..")
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
        "invalid {label}: {value}"
    );
    Ok(())
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn write_readonly_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut file = File::create_new(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn write_atomic_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let parent = path.parent().context("missing parent directory")?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(&mut tmp, value)?;
    tmp.as_file().sync_all()?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    tmp.persist(path)
        .map_err(|err| anyhow::anyhow!("persisting {}: {}", path.display(), err.error))?;
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<()> {
    let file = File::open(dir)?;
    file.sync_all()?;
    Ok(())
}

fn make_writable_recursive(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        for entry in fs::read_dir(path)? {
            make_writable_recursive(&entry?.path())?;
        }
    } else if meta.is_file() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn clone_cow_disk(source: File, out: &Path) -> Result<()> {
    use std::os::fd::AsRawFd;
    let cpath = std::ffi::CString::new(out.as_os_str().as_encoded_bytes())?;
    // SAFETY: `source` is an open file descriptor and `cpath` is a valid NUL-terminated path.
    if unsafe { libc::fclonefileat(source.as_raw_fd(), libc::AT_FDCWD, cpath.as_ptr(), 0) } == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::ENOTSUP | libc::EXDEV | libc::EINVAL)) {
        copy_disk(source, out)
    } else {
        Err(err).context("cloning snapshot disk with fclonefileat")
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn clone_cow_disk(source: File, out: &Path) -> Result<()> {
    use std::os::fd::AsRawFd;
    let dest = File::create_new(out)?;
    // SAFETY: `dest` and `source` are valid open file descriptors for the `FICLONE` ioctl.
    if unsafe { libc::ioctl(dest.as_raw_fd(), libc::FICLONE, source.as_raw_fd()) } == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::ENOTTY | libc::EXDEV | libc::EINVAL)
    ) {
        drop(dest);
        fs::remove_file(out)?;
        copy_disk(source, out)
    } else {
        anyhow::bail!("cannot clone snapshot disk with FICLONE: {err}");
    }
}

fn copy_disk(mut source: File, out: &Path) -> Result<()> {
    let mut dest = File::create_new(out)?;
    io::copy(&mut source, &mut dest)?;
    dest.sync_all()?;
    Ok(())
}
