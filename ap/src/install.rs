use crate::{command, nomad::Ports, run};
use anyhow::{Result, bail, ensure};
use std::{
    env::consts::{ARCH, OS},
    fs,
    path::Path,
};
use uuid::Uuid;

const NOMAD: &str = "2.1.1";
const SMOLVM: &str = "1.41.0";

pub struct Release {
    os: &'static str,
    nomad_arch: &'static str,
    smolvm_arch: &'static str,
    nomad_sha: &'static str,
    smolvm_sha: &'static str,
}

impl Release {
    pub fn host() -> Result<Self> {
        let (os, nomad_arch, smolvm_arch, nomad_sha, smolvm_sha) = match (OS, ARCH) {
            ("macos", "aarch64") => (
                "darwin",
                "arm64",
                "arm64",
                "5aa9e30a8649608b790daad92177a40e7ca0109b03205a587ede9850811d1a77",
                "e050611f1b34725849ef7636cb205c002d4de7540d4ac6680e7d62d07feba5c2",
            ),
            ("linux", "aarch64") => (
                "linux",
                "arm64",
                "arm64",
                "ed7222af2f9b924262a8c4e053688ad9e7a7c82fa9485d6d147261072b3b8d50",
                "2d6172b72bcf2fdd19be5c572f700b7d642e70dd81ec3e34020325bac521b014",
            ),
            ("linux", "x86_64") => (
                "linux",
                "amd64",
                "x86_64",
                "073084f7690fdaea756ff1eff8b669b25c3a6c17778f19ae0c47606973ed3f39",
                "18801df0c293ca3302691dbf98fec398f6fd779c9dce30f637fadfede719a8e2",
            ),
            _ => bail!("unsupported host {OS}/{ARCH}"),
        };
        Ok(Self {
            os,
            nomad_arch,
            smolvm_arch,
            nomad_sha,
            smolvm_sha,
        })
    }

    fn install(self, root: &Path) -> Result<()> {
        let Self {
            os,
            nomad_arch,
            nomad_sha,
            ..
        } = self;
        download(
            root,
            &format!(
                "https://releases.hashicorp.com/nomad/{NOMAD}/nomad_{NOMAD}_{os}_{nomad_arch}.zip"
            ),
            "nomad.zip",
            nomad_sha,
        )?;
        run(command(root, "unzip").args(["-q", "nomad.zip", "nomad", "LICENSE.txt", "-d", "bin"]))?;
        fs::remove_file(root.join("nomad.zip"))?;
        ensure!(
            run(command(root, "./bin/nomad").arg("version"))?
                .lines()
                .next()
                == Some(&format!("Nomad v{NOMAD}")),
            "unexpected Nomad version"
        );

        self.install_runtime(root)
    }

    pub fn install_runtime(self, root: &Path) -> Result<()> {
        let Self {
            os,
            smolvm_arch,
            smolvm_sha,
            ..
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

pub fn prepare(home: &Path, root: &Path, ports: Ports) -> Result<()> {
    let staging = tempfile::Builder::new()
        .prefix(".install-")
        .tempdir_in(home)?;
    let stage = staging.path();
    fs::create_dir(stage.join("tmp"))?;
    Release::host()?.install(stage)?;

    let tls = stage.join("tls");
    fs::create_dir(&tls)?;
    let nomad = || {
        let mut cmd = command(stage, "../bin/nomad");
        cmd.current_dir(&tls);
        cmd
    };
    run(nomad().args(["tls", "ca", "create"]))?;
    for role in ["-server", "-cli"] {
        run(nomad().args(["tls", "cert", "create", role]))?;
    }
    fs::write(stage.join("token"), Uuid::new_v4().to_string())?;
    ports.write_config(stage, root)?;
    fs::rename(stage, root)?;
    Ok(())
}
