use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeSet,
    ffi::CString,
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;

const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: libc::c_int,
}

#[repr(C)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

#[allow(unsafe_code)]
pub fn set_pdeathsig(expected_parent_pid: u32) -> Result<()> {
    // SAFETY: `prctl(PR_SET_PDEATHSIG, SIGKILL)` and `getppid()` have no pointer arguments.
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0 {
            return Err(io::Error::last_os_error()).context("setting PR_SET_PDEATHSIG");
        }
        let ppid = libc::getppid();
        if ppid <= 0 || u32::try_from(ppid).ok() != Some(expected_parent_pid) {
            bail!("parent process exited before PR_SET_PDEATHSIG was armed");
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
fn open_path_fd(path: &Path) -> Result<OwnedFd> {
    let raw = CString::new(path.as_os_str().as_encoded_bytes())
        .with_context(|| format!("invalid path: {}", path.display()))?;
    // SAFETY: `raw` is a NUL-terminated path passed to `open(O_PATH | O_CLOEXEC)` and wrapped in `OwnedFd`.
    let fd = unsafe { libc::open(raw.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("opening {} for Landlock rule", path.display()));
    }
    // SAFETY: `fd` is a valid newly opened file descriptor owned exclusively here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[allow(unsafe_code)]
fn check_noexec(data: &Path) -> Result<()> {
    let raw = CString::new(data.as_os_str().as_encoded_bytes())
        .with_context(|| format!("invalid data path: {}", data.display()))?;
    // SAFETY: `statvfs` writes into a valid zeroed `libc::statvfs` struct for a NUL-terminated path.
    let (rc, stat) = unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        let rc = libc::statvfs(raw.as_ptr(), &mut stat);
        (rc, stat)
    };
    if rc < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("checking mount flags on {}", data.display()));
    }
    ensure!(
        (stat.f_flag & libc::ST_NOEXEC) != 0,
        "Claude requires /data mounted noexec"
    );
    Ok(())
}

#[allow(unsafe_code)]
pub fn confine(claude: &Path, work: &Path, data: &Path, ports: &[u16]) -> Result<()> {
    check_noexec(data)?;

    // SAFETY: Querying Landlock ABI version with NULL attr pointer and size 0 per Linux Landlock UAPI.
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 0 {
        return Err(io::Error::last_os_error()).context("querying Linux Landlock ABI");
    }
    ensure!(abi >= 4, "Claude requires Linux Landlock ABI 4 or newer");

    let attr = LandlockRulesetAttr {
        handled_access_fs: (1u64 << 15) - 1,
        handled_access_net: LANDLOCK_ACCESS_NET_CONNECT_TCP | LANDLOCK_ACCESS_NET_BIND_TCP,
    };
    // SAFETY: Passing valid `LandlockRulesetAttr` pointer and its exact size to `landlock_create_ruleset`.
    let ruleset_raw = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const LandlockRulesetAttr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    };
    if ruleset_raw < 0 {
        return Err(io::Error::last_os_error()).context("creating Landlock ruleset");
    }
    let ruleset_fd = libc::c_int::try_from(ruleset_raw).context("invalid ruleset fd")?;
    // SAFETY: `ruleset_fd` is a valid file descriptor returned by `landlock_create_ruleset`.
    let ruleset = unsafe { OwnedFd::from_raw_fd(ruleset_fd) };

    let allow_path = |path: &Path, access: u64| -> Result<()> {
        let fd = open_path_fd(path)?;
        let rule = LandlockPathBeneathAttr {
            allowed_access: access,
            parent_fd: fd.as_raw_fd(),
        };
        // SAFETY: Passing valid `LandlockPathBeneathAttr` pointer to `landlock_add_rule` while `fd` is open.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset.as_raw_fd(),
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const LandlockPathBeneathAttr,
                0u32,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("adding Landlock path rule for {}", path.display()));
        }
        Ok(())
    };

    allow_path(claude, LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE)?;
    let loader = match std::env::consts::ARCH {
        "aarch64" => Path::new("/lib/ld-linux-aarch64.so.1"),
        "x86_64" => Path::new("/lib64/ld-linux-x86-64.so.2"),
        other => bail!("unsupported architecture for Landlock loader rule: {other}"),
    };
    allow_path(loader, LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE)?;
    allow_path(work, LANDLOCK_ACCESS_FS_READ_DIR)?;
    allow_path(
        data,
        LANDLOCK_ACCESS_FS_READ_FILE
            | LANDLOCK_ACCESS_FS_READ_DIR
            | LANDLOCK_ACCESS_FS_WRITE_FILE
            | LANDLOCK_ACCESS_FS_REMOVE_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_FILE
            | LANDLOCK_ACCESS_FS_MAKE_DIR
            | LANDLOCK_ACCESS_FS_MAKE_REG
            | LANDLOCK_ACCESS_FS_REFER
            | LANDLOCK_ACCESS_FS_TRUNCATE,
    )?;
    allow_path(
        Path::new("/usr/lib"),
        LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR,
    )?;
    for path in ["/etc/passwd", "/etc/localtime", "/dev/urandom"] {
        allow_path(Path::new(path), LANDLOCK_ACCESS_FS_READ_FILE)?;
    }
    for path in ["/dev/null", "/dev/tty"] {
        allow_path(
            Path::new(path),
            LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
        )?;
    }

    let unique_ports: BTreeSet<u16> = ports.iter().copied().collect();
    for port in unique_ports {
        let rule = LandlockNetPortAttr {
            allowed_access: LANDLOCK_ACCESS_NET_CONNECT_TCP,
            port: u64::from(port),
        };
        // SAFETY: Passing valid `LandlockNetPortAttr` pointer to `landlock_add_rule`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset.as_raw_fd(),
                LANDLOCK_RULE_NET_PORT,
                &rule as *const LandlockNetPortAttr,
                0u32,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("adding Landlock port rule for {port}"));
        }
    }

    // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1)` and `landlock_restrict_self` take scalar arguments and an open ruleset fd.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
            return Err(io::Error::last_os_error()).context("setting PR_SET_NO_NEW_PRIVS");
        }
        if libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32) < 0 {
            return Err(io::Error::last_os_error()).context("enforcing Landlock ruleset");
        }
    }

    Ok(())
}

pub fn run(args: &[&str]) -> Result<ExitCode> {
    let mut claude: Option<PathBuf> = None;
    let mut work: Option<PathBuf> = None;
    let mut data: Option<PathBuf> = None;
    let mut parent_pid: Option<u32> = None;
    let mut ports: Vec<u16> = Vec::new();
    let mut cmd_index: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--claude" => {
                i += 1;
                ensure!(i < args.len(), "missing --claude value");
                claude = Some(PathBuf::from(args[i]));
            }
            "--work" => {
                i += 1;
                ensure!(i < args.len(), "missing --work value");
                work = Some(PathBuf::from(args[i]));
            }
            "--data" => {
                i += 1;
                ensure!(i < args.len(), "missing --data value");
                data = Some(PathBuf::from(args[i]));
            }
            "--allow-port" => {
                i += 1;
                ensure!(i < args.len(), "missing --allow-port value");
                let port: u16 = args[i].parse().context("invalid --allow-port value")?;
                ensure!(port != 0, "--allow-port must be non-zero");
                ports.push(port);
            }
            "--parent-pid" => {
                i += 1;
                ensure!(i < args.len(), "missing --parent-pid value");
                parent_pid = Some(args[i].parse().context("invalid --parent-pid value")?);
            }
            "--" => {
                cmd_index = Some(i + 1);
                break;
            }
            other => bail!("unknown confine-exec argument: {other}"),
        }
        i += 1;
    }

    let cmd_start = cmd_index.context("confine-exec requires -- <command> [args...]")?;
    ensure!(cmd_start < args.len(), "confine-exec requires a command after --");

    if let Some(pid) = parent_pid {
        set_pdeathsig(pid)?;
    }

    let claude = claude.context("confine-exec requires --claude")?;
    let work = work.context("confine-exec requires --work")?;
    let data = data.context("confine-exec requires --data")?;
    confine(&claude, &work, &data, &ports)?;

    let err = Command::new(args[cmd_start])
        .args(&args[cmd_start + 1..])
        .exec();
    Err(err).with_context(|| format!("exec {}", args[cmd_start]))
}
