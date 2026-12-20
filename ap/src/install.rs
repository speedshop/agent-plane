use crate::{command, run};
use anyhow::{Result, bail, ensure};
use std::{
    env::consts::{ARCH, OS},
    fs,
    path::Path,
};

const SMOLVM: &str = "1.41.0";

pub struct Release {
    os: &'static str,
    smolvm_arch: &'static str,
    smolvm_sha: &'static str,
}

impl Release {
    pub fn host() -> Result<Self> {
        let (os, smolvm_arch, smolvm_sha) = match (OS, ARCH) {
            ("macos", "aarch64") => (
                "darwin",
                "arm64",
                "e050611f1b34725849ef7636cb205c002d4de7540d4ac6680e7d62d07feba5c2",
            ),
            ("linux", "aarch64") => (
                "linux",
                "arm64",
                "2d6172b72bcf2fdd19be5c572f700b7d642e70dd81ec3e34020325bac521b014",
            ),
            ("linux", "x86_64") => (
                "linux",
                "x86_64",
                "18801df0c293ca3302691dbf98fec398f6fd779c9dce30f637fadfede719a8e2",
            ),
            _ => bail!("unsupported host {OS}/{ARCH}"),
        };
        Ok(Self {
            os,
            smolvm_arch,
            smolvm_sha,
        })
    }

    pub fn install_runtime(self, root: &Path) -> Result<()> {
        let Self {
            os,
            smolvm_arch,
            smolvm_sha,
        } = self;
        download(
            root,
            &format!(
                "https://github.com/smol-machines/smolvm/releases/download/v{SMOLVM}/smolvm-{SMOLVM}-{os}-{smolvm_arch}.tar.gz"
            ),
            "smolvm.tgz",
            smolvm_sha,
        )?;
        fs::create_dir(root.join("runtime"))?;
        run(command(root, "tar").args([
            "-xzf",
            "smolvm.tgz",
            "-C",
            "runtime",
            "--strip-components=1",
        ]))?;
        fs::remove_file(root.join("smolvm.tgz"))?;
        ensure!(
            run(command(root, "./runtime/smolvm").arg("--version"))?.trim()
                == format!("smolvm {SMOLVM}"),
            "unexpected smolvm version"
        );
        if supports_reflink(&root.join("runtime")) == Some(false) {
            eprintln!("{}", reflink_warning(&root.join("runtime")));
        }
        Ok(())
    }
}

pub fn reflink_warning(dir: &Path) -> String {
    format!(
        "warning: runtime directory {} is on a filesystem without copy-on-write reflinks (e.g. ext4). \
         Warm sandbox starts will copy full snapshot disks; mount it on XFS (reflink=1) or Btrfs for instant clones.",
        dir.display()
    )
}

/// Checks whether KVM virtualization (`/dev/kvm`) is present and accessible on Linux.
/// Returns a user-actionable warning if unavailable, or `None` when usable (or on non-Linux hosts).
pub fn kvm_warning() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        use std::io::ErrorKind;
        let path = Path::new("/dev/kvm");
        if !path.exists() {
            return Some(
                "warning: /dev/kvm not found; Linux sandboxes require KVM virtualization (/dev/kvm). Enable KVM or run on a KVM-capable host."
                    .to_owned(),
            );
        }
        if let Err(err) = fs::OpenOptions::new().read(true).write(true).open(path) {
            return Some(match err.kind() {
                ErrorKind::PermissionDenied => {
                    "warning: /dev/kvm is not readable/writable by the current user; add your user to the `kvm` group (e.g. `sudo usermod -aG kvm $USER`) and re-login."
                        .to_owned()
                }
                _ => format!(
                    "warning: /dev/kvm could not be opened for read/write ({err}); Linux sandboxes require working KVM virtualization."
                ),
            });
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Probes whether `dir` supports instant copy-on-write file cloning
/// (`FICLONE` on Linux, `fclonefileat` on macOS). Returns `None` if the probe
/// could not run (e.g. non-writable directory).
pub fn supports_reflink(dir: &Path) -> Option<bool> {
    use std::io::Write;
    let tmp = tempfile::Builder::new()
        .prefix(".ap-reflink-probe-")
        .tempdir_in(dir)
        .ok()?;
    let src_path = tmp.path().join("src");
    let dst_path = tmp.path().join("dst");
    let mut src = fs::File::create(&src_path).ok()?;
    src.write_all(&[0u8; 4096]).ok()?;
    src.flush().ok()?;
    probe_clone(&src_path, &dst_path)
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn probe_clone(src_path: &Path, dst_path: &Path) -> Option<bool> {
    use std::os::fd::AsRawFd;
    let src = fs::File::open(src_path).ok()?;
    let dst = fs::File::create_new(dst_path).ok()?;
    // SAFETY: `dst` and `src` are valid open file descriptors for the duration of the `FICLONE` ioctl.
    let rc = unsafe { libc::ioctl(dst.as_raw_fd(), libc::FICLONE, src.as_raw_fd()) };
    if rc == 0 {
        return Some(true);
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::EOPNOTSUPP | libc::ENOTTY | libc::EXDEV | libc::EINVAL) => Some(false),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn probe_clone(src_path: &Path, dst_path: &Path) -> Option<bool> {
    use std::os::fd::AsRawFd;
    let src = fs::File::open(src_path).ok()?;
    let dst = std::ffi::CString::new(dst_path.as_os_str().as_encoded_bytes()).ok()?;
    // SAFETY: `src` is a valid open file descriptor and `dst` is a valid NUL-terminated C string.
    let rc = unsafe { libc::fclonefileat(src.as_raw_fd(), libc::AT_FDCWD, dst.as_ptr(), 0) };
    if rc == 0 {
        return Some(true);
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::ENOTSUP | libc::EXDEV | libc::EINVAL) => Some(false),
        _ => None,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn probe_clone(_src_path: &Path, _dst_path: &Path) -> Option<bool> {
    None
}

fn download(root: &Path, url: &str, file: &str, expected: &str) -> Result<()> {
    run(command(root, "curl").args([
        "-q",
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        "180",
        "-o",
        file,
        url,
    ]))?;
    let digest = if OS == "macos" {
        run(command(root, "shasum").args(["-a", "256", file]))?
    } else {
        run(command(root, "sha256sum").arg(file))?
    };
    ensure!(
        digest.split_whitespace().next() == Some(expected),
        "checksum mismatch for {file}"
    );
    Ok(())
}
