use crate::{
    lease,
    reservations::{Claim, durable, ending, supervisor_live},
    workspace,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    env,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
    thread::sleep,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;

pub const SMOLVM_VERSION: &str = "smolvm 1.41.0\n";
pub const ENTRY: &str = "engine-entry";
pub const IMAGE_CACHE: &str = "public-images";
pub const IMAGE_SEEDS: &str = "image-seeds";
const CLI: &str = "cli";
const CLI_GUARD: &str = "cli-guard";
const CLI_WORKER: &str = "cli-worker";
pub const PREVIEW_CLI: &str = "preview-cli";
pub const PREVIEW_CANCEL_FD: i32 = 3;
pub const PREVIEW_SLOTS: usize = 16;
const PREVIEW_WORKER_PREFIX: &str = "preview-cli-worker-";
pub const TOOL_SLOTS: usize = 16;
pub const TOOL_EXEC_TIMEOUT_SECS: u64 = 600;
pub const TOOL_CLI_GUARD_TIMEOUT: Duration = Duration::from_secs(TOOL_EXEC_TIMEOUT_SECS + 15);
const _: () = assert!(TOOL_CLI_GUARD_TIMEOUT.as_secs() > TOOL_EXEC_TIMEOUT_SECS);
const TOOL_WORKER_PREFIX: &str = "tool-cli-worker-";
const VMM: &str = "vmm";

enum CliKind {
    Primary,
    Preview(usize),
    Tool(usize),
}

struct CliRoles {
    guard: String,
    worker: String,
    kind: CliKind,
}

impl CliRoles {
    fn primary() -> Self {
        Self {
            guard: CLI_GUARD.into(),
            worker: CLI.into(),
            kind: CliKind::Primary,
        }
    }

    fn preview(slot: usize) -> Self {
        Self {
            guard: format!("preview-guard-{slot}"),
            worker: format!("preview-worker-{slot}"),
            kind: CliKind::Preview(slot),
        }
    }

    fn tool(slot: usize) -> Self {
        Self {
            guard: format!("tool-guard-{slot}"),
            worker: format!("tool-worker-{slot}"),
            kind: CliKind::Tool(slot),
        }
    }

    fn free_preview(job: &Path) -> Result<Self> {
        for slot in 0..PREVIEW_SLOTS {
            let roles = Self::preview(slot);
            if roles.clean(job)? {
                return Ok(roles);
            }
        }
        anyhow::bail!("workspace preview CLI capacity exhausted")
    }

    fn free_tool(job: &Path) -> Result<Self> {
        for slot in 0..TOOL_SLOTS {
            let roles = Self::tool(slot);
            if roles.clean(job)? {
                return Ok(roles);
            }
        }
        anyhow::bail!("workspace tool CLI capacity exhausted")
    }

    fn worker_arg(&self) -> String {
        match self.kind {
            CliKind::Primary => CLI_WORKER.to_owned(),
            CliKind::Preview(slot) => format!("{PREVIEW_WORKER_PREFIX}{slot}"),
            CliKind::Tool(slot) => format!("{TOOL_WORKER_PREFIX}{slot}"),
        }
    }

    fn is_preview(&self) -> bool {
        matches!(self.kind, CliKind::Preview(_))
    }

    fn clean(&self, job: &Path) -> Result<bool> {
        Ok(!job.join(&self.guard).try_exists()? && !job.join(&self.worker).try_exists()?)
    }

    fn clear(&self, job: &Path) -> Result<()> {
        match fs::remove_file(job.join(&self.worker)) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        fs::remove_file(job.join(&self.guard))?;
        durable(&File::open(job)?)?;
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    device: u64,
    inode: u64,
}

impl State {
    pub fn path(job: &Path) -> PathBuf {
        job.join("engine")
    }

    pub fn prepare(job: &Path) -> Result<Self> {
        let path = Self::path(job);
        fs::create_dir(&path)?;
        fs::create_dir(path.join("tmp"))?;
        link_image_cache(&path)?;
        Self::record(&path)
    }

    pub fn record(path: &Path) -> Result<Self> {
        let directory = open_directory(path)?;
        let metadata = directory.metadata()?;
        durable(&directory)?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    pub fn open(&self, path: &Path) -> Result<File> {
        let directory = open_directory(path)?;
        let metadata = directory.metadata()?;
        ensure!(
            metadata.dev() == self.device && metadata.ino() == self.inode,
            "unfamiliar engine state at {}",
            path.display()
        );
        Ok(directory)
    }

    pub fn cleanup(&self, job: &Path) -> Result<bool> {
        let path = Self::path(job);
        let directory = self.open(&path)?;
        if directory.metadata()?.mode() & 0o777 == 0o500
            && fs::read_dir(&path)?.next().transpose()?.is_none()
        {
            durable(&directory)?;
            return Ok(true);
        }
        directory.set_permissions(fs::Permissions::from_mode(0o700))?;
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            let is_directory = entry.file_type()?.is_dir();
            let result = if is_directory {
                remove_dir_all_writable(&entry.path())
            } else {
                fs::remove_file(entry.path())
            };
            match result {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) if is_directory && e.kind() == io::ErrorKind::DirectoryNotEmpty => {
                    return Ok(false);
                }
                Err(e) => return Err(e.into()),
            }
        }
        directory.set_permissions(fs::Permissions::from_mode(0o500))?;
        if fs::read_dir(&path)?.next().transpose()?.is_some() {
            return Ok(false);
        }
        durable(&directory)?;
        Ok(true)
    }
}

fn remove_dir_all_writable(path: &Path) -> io::Result<()> {
    make_tree_writable(path);
    fs::remove_dir_all(path)
}

fn make_tree_writable(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            make_tree_writable(&entry.path());
        }
    }
}

pub fn cache_path(home: &Path) -> PathBuf {
    home.join(if cfg!(target_os = "macos") {
        "Library/Caches"
    } else {
        ".cache"
    })
}

pub fn link_image_cache(home: &Path) -> Result<()> {
    let cache = cache_path(home);
    fs::create_dir_all(&cache)?;
    let root = env::current_dir()?;
    symlink(
        root.join(IMAGE_CACHE),
        cache.join("smolvm-image-archives"),
    )?;
    let seeds = root.join(IMAGE_SEEDS);
    fs::create_dir_all(&seeds)?;
    let smolvm_cache = cache.join("smolvm");
    fs::create_dir_all(&smolvm_cache)?;
    symlink(seeds, smolvm_cache.join("image-seeds"))?;
    durable(&open_directory(&cache)?)?;
    if cfg!(target_os = "macos") {
        durable(&open_directory(&home.join("Library"))?)?;
    }
    Ok(())
}

pub fn open_directory(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
}

pub const SYSTEM_PATH: &str = if cfg!(target_os = "linux") {
    "/usr/bin:/bin:/run/current-system/sw/bin"
} else {
    "/usr/bin:/bin"
};

pub fn check_version(engine: &Path) -> Result<()> {
    let output = Command::new(engine)
        .env_clear()
        .env("PATH", SYSTEM_PATH)
        .arg("--version")
        .output()?;
    ensure!(
        output.status.success() && output.stdout == SMOLVM_VERSION.as_bytes(),
        "runtime requires smolvm 1.41.0 for deadline enforcement"
    );
    Ok(())
}

pub fn boot_id() -> Result<String> {
    #[cfg(target_os = "linux")]
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    #[cfg(target_os = "macos")]
    let id = {
        let mut bytes = [0u8; 37];
        let mut len = bytes.len();
        // SAFETY: `bytes` is a valid writable buffer of `len` bytes and the sysctl name is NUL-terminated.
        #[allow(unsafe_code)]
        let ret = unsafe {
            libc::sysctlbyname(
                c"kern.bootsessionuuid".as_ptr(),
                bytes.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error().into());
        }
        ensure!(
            len == bytes.len() && bytes[36] == 0,
            "invalid host boot UUID"
        );
        String::from_utf8(bytes[..36].to_vec())?
    };
    let id = id.trim();
    ensure!(valid_uuid(id), "invalid host boot UUID");
    Ok(id.to_owned())
}

pub fn valid_uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, ch)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                ch == b'-'
            } else {
                ch.is_ascii_hexdigit()
            }
        })
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProcessIdentity {
    pid: i32,
    start: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unique_id: Option<u64>,
}

impl ProcessIdentity {
    pub(crate) fn present(&self) -> Result<bool> {
        Ok(Self::get(self.pid)?.is_some_and(|other| other.start == self.start))
    }

    pub(crate) fn get(pid: i32) -> Result<Option<Self>> {
        ensure!(pid > 0, "invalid engine PID");
        #[cfg(target_os = "linux")]
        let start = match LinuxProcess::live(pid, None)? {
            Some(process) => process.start,
            None => return Ok(None),
        };
        #[cfg(target_os = "macos")]
        #[allow(unsafe_code)]
        let start = {
            // SAFETY: `libc::proc_bsdinfo` is a plain C struct where an all-zero bit pattern is valid.
            let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
            let size = std::mem::size_of_val(&info).try_into()?;
            // SAFETY: `info` is a valid writable `proc_bsdinfo` buffer of `size` bytes.
            let got = unsafe {
                libc::proc_pidinfo(
                    pid,
                    libc::PROC_PIDTBSDINFO,
                    0,
                    (&mut info as *mut libc::proc_bsdinfo).cast(),
                    size,
                )
            };
            if got != size {
                let error = io::Error::last_os_error();
                if got == 0 && error.raw_os_error() == Some(libc::ESRCH) {
                    return Ok(None);
                }
                return Err(error).context("reading engine process identity");
            }
            const ZOMBIE: u32 = 5;
            if info.pbi_status == ZOMBIE {
                return Ok(None);
            }
            info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec
        };
        Ok(Some(Self {
            pid,
            start,
            unique_id: None,
        }))
    }

    fn publish(job: &Path, role: &str) -> Result<()> {
        let current = Self::get(std::process::id().try_into()?)?
            .context("missing engine process identity")?;
        let current = if job.join("harness").try_exists()?
            || (role == VMM && !job.join("workspace").try_exists()?)
        {
            Self {
                unique_id: unique_process_id(current.pid)?,
                ..current
            }
        } else {
            current
        };
        let mut file = NamedTempFile::new_in(job)?;
        serde_json::to_writer(&mut file, &current)?;
        durable(file.as_file())?;
        file.persist_noclobber(job.join(role))?;
        durable(&File::open(job)?)?;
        Ok(())
    }

    fn recorded(job: &Path, role: &str) -> Result<Option<Self>> {
        match fs::read(job.join(role)) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn live(job: &Path, role: &str) -> Result<Option<Self>> {
        let Some(identity) = Self::recorded(job, role)? else {
            return Ok(None);
        };
        if !identity.present()? {
            return Ok(None);
        }
        if identity.unique_id.is_none() {
            return Ok(Some(identity));
        }
        let current = unique_process_id(identity.pid)?;
        Ok(identity.check_unique_id(current))
    }

    fn check_unique_id(mut self, current: Option<u64>) -> Option<Self> {
        if current.is_some() && current != self.unique_id {
            return None;
        }
        self.unique_id = current;
        Some(self)
    }

    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    fn kill_verified(&self) -> Result<()> {
        use std::os::fd::AsRawFd;

        let Some(id) = self.unique_id else {
            return Ok(());
        };
        if let Some(fd) = pidfd(self.pid)?
            && fd.metadata()?.ino() == id
            && Self::get(self.pid)?.is_some_and(|actual| actual.start == self.start)
        {
            // SAFETY: `fd` is an open pidfd for the verified process and the siginfo pointer is null as allowed by `pidfd_send_signal`.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            if rc < 0 {
                return ignore_missing_process(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[allow(unsafe_code)]
    fn kill_verified(&self) -> Result<()> {
        unsafe extern "C" {
            fn proc_signal_with_audittoken(token: *mut [u32; 8], signal: i32) -> i32;
        }
        let Some(actual) =
            MacProcess::get(self.pid)?.filter(|actual| self.unique_id == Some(actual.unique_id))
        else {
            return Ok(());
        };
        let mut token = [0; 8];
        token[5] = self.pid.try_into()?;
        token[7] = actual.pid_version;
        // SAFETY: `token` is a valid, initialized 8-word audit token buffer matching macOS's `audit_token_t` layout.
        let error = unsafe { proc_signal_with_audittoken(&mut token, libc::SIGKILL) };
        if error != 0 {
            return ignore_missing_process(io::Error::from_raw_os_error(error));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn pidfd(pid: i32) -> Result<Option<File>> {
    use std::os::fd::FromRawFd;
    // SAFETY: `SYS_pidfd_open` takes a PID and flags and returns a new file descriptor or -1 on error.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ESRCH | libc::ENOSYS) => Ok(None),
            _ => Err(error.into()),
        };
    }
    // SAFETY: `fd` is a newly created, owned file descriptor returned by `pidfd_open`.
    Ok(Some(unsafe { File::from_raw_fd(fd.try_into()?) }))
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn unique_process_id(pid: i32) -> Result<Option<u64>> {
    use std::os::fd::AsRawFd;
    const PID_FS_MAGIC: i128 = 0x50494446;
    let Some(fd) = pidfd(pid)? else {
        return Ok(None);
    };
    // SAFETY: `libc::statfs` is a plain C struct where an all-zero bit pattern is valid.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a valid open file descriptor and `stat` is a valid writable `statfs` buffer.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    if i128::from(stat.f_type) != PID_FS_MAGIC {
        return Ok(None);
    }
    Ok(Some(fd.metadata()?.ino()))
}

#[cfg(target_os = "macos")]
fn unique_process_id(pid: i32) -> Result<Option<u64>> {
    Ok(MacProcess::get(pid)?.map(|process| process.unique_id))
}

fn ignore_missing_process(error: io::Error) -> Result<()> {
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(error.into())
    }
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct MacProcess {
    executable_uuid: [u8; 16],
    unique_id: u64,
    parent_unique_id: u64,
    pid_version: u32,
    original_parent_pid_version: u32,
    reserved: [u64; 2],
}

#[cfg(target_os = "macos")]
impl MacProcess {
    #[allow(unsafe_code)]
    fn get(pid: i32) -> Result<Option<Self>> {
        ensure!(pid > 0, "invalid engine PID");
        const PROC_PIDUNIQIDENTIFIERINFO: i32 = 17;
        // SAFETY: `MacProcess` is `#[repr(C)]` with only integer/array fields, so zeroed is valid.
        let mut info: Self = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of_val(&info).try_into()?;
        // SAFETY: `info` is a valid writable buffer of `size` bytes matching `proc_uniqidentifierinfo`.
        let got = unsafe {
            libc::proc_pidinfo(
                pid,
                PROC_PIDUNIQIDENTIFIERINFO,
                0,
                std::ptr::from_mut(&mut info).cast(),
                size,
            )
        };
        if got != size {
            let error = io::Error::last_os_error();
            if got == 0 && error.raw_os_error() == Some(libc::ESRCH) {
                return Ok(None);
            }
            return Err(error).context("reading engine process ID");
        }
        Ok(Some(info))
    }
}

pub fn try_gate(job: &Path) -> Result<Option<File>> {
    let gate = File::open(job.join("gate"))?;
    match gate.try_lock() {
        Ok(()) => Ok(Some(gate)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

pub fn vm_live(job: &Path) -> Result<bool> {
    Ok(ProcessIdentity::live(job, VMM)?.is_some())
}

fn stop_ephemeral_process(job: &Path, role: &str) -> Result<bool> {
    let Some(process) = ProcessIdentity::live(job, role)? else {
        return Ok(true);
    };
    process
        .kill_verified()
        .with_context(|| format!("terminating ephemeral {role}"))?;
    Ok(false)
}

pub fn stop_ephemeral_vmm(job: &Path) -> Result<bool> {
    stop_ephemeral_process(job, VMM)
}

pub fn stop_ephemeral_cli(job: &Path) -> Result<bool> {
    stop_ephemeral_process(job, CLI)
}

pub fn guarded_cli_clean(job: &Path) -> Result<bool> {
    for slot in 0..PREVIEW_SLOTS {
        if !CliRoles::preview(slot).clean(job)? {
            return Ok(false);
        }
    }
    for slot in 0..TOOL_SLOTS {
        if !CliRoles::tool(slot).clean(job)? {
            return Ok(false);
        }
    }
    CliRoles::primary().clean(job)
}

#[allow(unsafe_code)]
fn kill_group(group: i32) -> Result<()> {
    ensure!(group > 0, "invalid engine CLI process group");
    // SAFETY: `group > 0` is checked above, so `-group` targets only that process group.
    if unsafe { libc::kill(-group, libc::SIGKILL) } != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        if error.raw_os_error() == Some(libc::EPERM) && !group_live(group)? {
            return Ok(());
        }
        return Err(error).context("terminating engine CLI process group");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
struct LinuxProcess {
    group: i32,
    start: u64,
}

#[cfg(target_os = "linux")]
impl LinuxProcess {
    fn live(pid: i32, expected_group: Option<i32>) -> Result<Option<Self>> {
        if let Some(group) = expected_group
            && process_group(pid)? != Some(group)
        {
            return Ok(None);
        }
        let stat = match fs::read(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => {
                if let Some(group) = expected_group
                    && process_group(pid)? == Some(group)
                {
                    return Err(e)
                        .with_context(|| format!("reading process {pid} in target group"));
                }
                return Ok(None);
            }
            Err(e) => return Err(e).with_context(|| format!("reading process {pid}")),
        };
        let end = stat
            .iter()
            .rposition(|&b| b == b')')
            .context("invalid process stat")?;
        let mut fields = std::str::from_utf8(&stat[end + 1..])?.split_ascii_whitespace();
        let state = fields.next().context("missing process state")?;
        let group = fields.nth(1).context("missing process group")?.parse()?;
        let threads: u32 = fields
            .nth(14)
            .context("missing process thread count")?
            .parse()?;
        if matches!(state, "Z" | "X") && threads <= 1 {
            return Ok(None);
        }
        let start = fields
            .nth(1)
            .context("missing process start time")?
            .parse()?;
        Ok(Some(Self { group, start }))
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn process_group(pid: i32) -> Result<Option<i32>> {
    // SAFETY: `getpgid` has no memory-safety preconditions and returns -1 on error.
    let group = unsafe { libc::getpgid(pid) };
    if group >= 0 {
        return Ok(Some(group));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        return Ok(None);
    }
    Err(error).with_context(|| format!("getting process group for {pid}"))
}

#[cfg(target_os = "linux")]
fn group_live(group: i32) -> Result<bool> {
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>()
            && LinuxProcess::live(pid, Some(group))?.is_some_and(|process| process.group == group)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn group_live(group: i32) -> Result<bool> {
    let mut pids = vec![0i32; 16];
    loop {
        let bytes = std::mem::size_of_val(pids.as_slice()).try_into()?;
        // SAFETY: `__error()` returns a valid thread-local `errno` pointer, and `pids` has `bytes` writable bytes.
        let count = unsafe {
            *libc::__error() = 0;
            libc::proc_listpgrppids(group, pids.as_mut_ptr().cast(), bytes)
        };
        if count <= 0 {
            let error = io::Error::last_os_error();
            ensure!(
                count == 0 && error.raw_os_error() == Some(0),
                "listing engine CLI process group: {error}"
            );
        }
        let count = usize::try_from(count)?;
        if count < pids.len() {
            for &pid in &pids[..count] {
                if ProcessIdentity::get(pid)?.is_some() {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        pids.resize(pids.len() * 2, 0);
    }
}

#[allow(unsafe_code)]
fn arm_timer(exp: u64) -> Result<()> {
    let deadline = UNIX_EPOCH
        .checked_add(Duration::from_secs(exp))
        .context("invalid lease expiry")?;
    let left = deadline.duration_since(SystemTime::now())?;
    ensure!(left.as_micros() > 0, "compute lease expired");
    // SAFETY: `libc::sigset_t` is a plain C struct initialized before use via `sigemptyset`.
    let mut signals = unsafe { std::mem::zeroed::<libc::sigset_t>() };
    // SAFETY: `libc::sigaction` is a plain C struct where zeroed is valid before setting fields.
    let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
    action.sa_sigaction = libc::SIG_DFL;
    let timer = libc::itimerval {
        it_interval: libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
        it_value: libc::timeval {
            tv_sec: left.as_secs().try_into()?,
            tv_usec: left.subsec_micros() as _,
        },
    };
    // SAFETY: All pointers reference valid stack-allocated structs and `SIG_DFL` is a valid disposition.
    if unsafe {
        libc::sigemptyset(&mut signals) != 0
            || libc::sigaddset(&mut signals, libc::SIGALRM) != 0
            || libc::sigemptyset(&mut action.sa_mask) != 0
            || libc::sigaction(libc::SIGALRM, &action, std::ptr::null_mut()) != 0
            || libc::sigprocmask(libc::SIG_UNBLOCK, &signals, std::ptr::null_mut()) != 0
            || libc::setitimer(libc::ITIMER_REAL, &timer, std::ptr::null_mut()) != 0
    } {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn watch_parent(job: &Path, role: &str) -> Result<()> {
    use rustix::process::{PidfdFlags, Signal, getppid, pidfd_open, pidfd_send_signal};
    use std::io::Write;
    let parent = getppid().context("missing engine parent")?;
    let fd = pidfd_open(parent, PidfdFlags::empty())?;
    let identity = ProcessIdentity::live(job, role)?.context("engine is no longer running")?;
    ensure!(
        identity.pid == parent.as_raw_nonzero().get() && getppid() == Some(parent),
        "engine parent changed"
    );
    std::io::stdout().write_all(b"ready\n")?;
    while getppid() == Some(parent) {
        let remaining =
            Claim::read(job).and_then(|claim| Ok(claim.exp.saturating_sub(lease::now()?)));
        match remaining {
            Ok(left) if left > 0 => sleep(Duration::from_secs(1)),
            _ => {
                pidfd_send_signal(&fd, Signal::KILL)?;
                break;
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn arm_watch(entry: &Path, role: &str) -> Result<()> {
    use std::{io::Read, process::Stdio};
    let mut child = Command::new(entry)
        .args(["watch-lease", role])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut ready = [0u8; 6];
    child
        .stdout
        .take()
        .context("missing lease watcher pipe")?
        .read_exact(&mut ready)?;
    ensure!(&ready == b"ready\n", "lease watcher failed");
    Ok(())
}

pub fn enter(entry: &Path, args: impl Iterator<Item = OsString>) -> Result<()> {
    let mut args = args.peekable();
    let mode = args.peek().and_then(|arg| arg.to_str());
    let preview = mode == Some(PREVIEW_CLI);
    let preview_slot = mode
        .and_then(|mode| mode.strip_prefix(PREVIEW_WORKER_PREFIX))
        .and_then(|slot| slot.parse::<usize>().ok())
        .filter(|&slot| slot < PREVIEW_SLOTS);
    let tool_slot = mode
        .and_then(|mode| mode.strip_prefix(TOOL_WORKER_PREFIX))
        .and_then(|slot| slot.parse::<usize>().ok())
        .filter(|&slot| slot < TOOL_SLOTS);
    let worker = mode == Some(CLI_WORKER) || preview_slot.is_some() || tool_slot.is_some();
    if preview || worker {
        args.next();
    }
    let mut roles = match (preview_slot, tool_slot) {
        (Some(slot), None) => CliRoles::preview(slot),
        (None, Some(slot)) => CliRoles::tool(slot),
        _ => CliRoles::primary(),
    };
    let args: Vec<_> = args.collect();
    #[cfg(target_os = "linux")]
    if args.len() == 2 && args[0] == "watch-lease" {
        let role = args[1].to_str().context("invalid engine role")?;
        ensure!(
            matches!(role, VMM | CLI)
                || (0..TOOL_SLOTS).any(|slot| CliRoles::tool(slot).worker == role),
            "invalid engine role"
        );
        return watch_parent(entry.parent().context("missing job directory")?, role);
    }
    let boot = args.len() == 3 && args[0] == "_boot-vm-owned";
    let op = args.get(1).and_then(|arg| arg.to_str()).unwrap_or_default();
    let machine = args.first().is_some_and(|arg| arg == "machine");
    let workspace_cli = machine && matches!(op, "create" | "start" | "exec" | "stop");
    ensure!(
        workspace_cli || (!worker && boot) || (machine && op == "run"),
        "invalid engine operation"
    );
    ensure!(
        !(preview || preview_slot.is_some()) || op == "exec",
        "invalid preview operation"
    );
    ensure!(tool_slot.is_none() || op == "exec", "invalid tool operation");
    let job = entry.parent().context("missing job directory")?;
    ensure!(
        job.file_name()
            .and_then(OsStr::to_str)
            .is_some_and(lease::valid_id),
        "invalid job directory"
    );
    let claim = Claim::read(job)?;
    ensure!(
        claim.boot == boot_id()?,
        "runtime claim is from another host boot"
    );
    let engine = PathBuf::from(env::var_os("AP_RUNTIME_SMOLVM").context("missing smolvm path")?);
    ensure!(engine.is_absolute(), "invalid smolvm path");
    let is_workspace = job.join("workspace").try_exists()?;
    let snapshot = job.join("snapshot").try_exists()?;
    let scoped = job.join("scoped").try_exists()?;
    let harness = job.join("harness").try_exists()?;
    let gate = File::open(job.join("gate"))?;
    if preview {
        // SAFETY: `PREVIEW_CANCEL_FD` is inherited from the preview relay parent; `F_SETFD` safely returns EBADF if absent.
        #[allow(unsafe_code)]
        let rc = unsafe { libc::fcntl(PREVIEW_CANCEL_FD, libc::F_SETFD, libc::FD_CLOEXEC) };
        if rc < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let deadline = UNIX_EPOCH + Duration::from_secs(claim.exp);
        loop {
            ensure!(!preview_cancelled()?, "preview canceled");
            let left = deadline.duration_since(SystemTime::now())?;
            match gate.try_lock() {
                Ok(()) => break,
                Err(fs::TryLockError::WouldBlock) => sleep(left.min(Duration::from_millis(10))),
                Err(fs::TryLockError::Error(error)) => return Err(error.into()),
            }
        }
    } else if is_workspace || snapshot || scoped || worker {
        gate.lock()?;
    } else {
        match gate.try_lock() {
            Ok(()) => (),
            Err(fs::TryLockError::WouldBlock) if ending(job)? => {
                bail!("sandbox already terminated");
            }
            Err(error) => return Err(error.into()),
        }
    }
    ensure!(!ending(job)?, "sandbox already terminated");
    ensure!(
        !harness || !job.join("suspend").try_exists()? || job.join("ready").try_exists()?,
        "harness boot canceled"
    );
    claim.engine.open(&State::path(job))?;
    ensure!(
        boot || scoped || (is_workspace || snapshot) == workspace_cli,
        "engine operation does not match claim"
    );
    if !is_workspace {
        ensure!(
            !preview && preview_slot.is_none(),
            "preview requires workspace"
        );
        ensure!(tool_slot.is_none(), "tool slot requires workspace");
    }
    if is_workspace || snapshot || (scoped && workspace_cli) {
        ensure!(supervisor_live(job)?, "sandbox supervisor lost");
        let disk = if is_workspace {
            workspace::open_vm(job)?
        } else {
            State::path(job)
        };
        if workspace_cli {
            ensure!(
                args.get(2..6)
                    == Some(&[
                        "--name".into(),
                        "box".into(),
                        "--state-dir".into(),
                        disk.into_os_string()
                    ]),
                "invalid workspace CLI arguments"
            );
            if preview || preview_slot.is_some() {
                ensure!(
                    job.join("ready").is_file()
                        && !job.join("suspend").try_exists()?
                        && vm_live(job)?,
                    "workspace unavailable for preview"
                );
            }
        }
    }
    if boot && !harness {
        // SAFETY: `getpgrp` and `setpgid(0, 0)` have no memory-safety preconditions.
        #[allow(unsafe_code)]
        let pgrp = unsafe { libc::getpgrp() };
        if pgrp != i32::try_from(std::process::id())? {
            // SAFETY: `setpgid(0, 0)` places the current process in its own process group.
            #[allow(unsafe_code)]
            let rc = unsafe { libc::setpgid(0, 0) };
            if rc != 0 {
                return Err(io::Error::last_os_error()).context("isolating VMM process group");
            }
        }
    } else if worker {
        ensure!(!harness, "unexpected harness CLI worker");
        let guard = ProcessIdentity::live(job, &roles.guard)?.context("missing CLI guard")?;
        // SAFETY: `getppid` has no preconditions and cannot fail.
        #[allow(unsafe_code)]
        let ppid = unsafe { libc::getppid() };
        ensure!(guard.pid == ppid, "unexpected CLI parent");
        // SAFETY: `getpgrp` has no preconditions and cannot fail.
        #[allow(unsafe_code)]
        let pgrp = unsafe { libc::getpgrp() };
        ensure!(
            pgrp == i32::try_from(std::process::id())?,
            "CLI needs its own process group"
        );
    } else if !harness {
        let deadline = UNIX_EPOCH + Duration::from_secs(claim.exp);
        let limit = if preview {
            ensure!(!preview_cancelled()?, "preview canceled");
            roles = CliRoles::free_preview(job)?;
            deadline
        } else {
            if op == "exec" && is_workspace {
                roles = CliRoles::free_tool(job)?;
                if job.join("renewable").is_file() {
                    ensure!(SystemTime::now() < deadline, "workspace lease expired");
                    return run_guarded_cli(
                        job,
                        gate,
                        entry,
                        &roles,
                        &args,
                        SystemTime::now() + TOOL_CLI_GUARD_TIMEOUT,
                    );
                }
            }
            cli_deadline(op, is_workspace, SystemTime::now(), deadline)
        };
        return run_guarded_cli(job, gate, entry, &roles, &args, limit);
    }
    let role = if boot { VMM } else { &roles.worker };
    ProcessIdentity::publish(job, role)?;
    #[cfg(target_os = "linux")]
    if (boot || harness || tool_slot.is_some()) && job.join("renewable").is_file() {
        arm_watch(entry, role)?;
    } else {
        arm_timer(claim.exp)?;
    }
    #[cfg(not(target_os = "linux"))]
    arm_timer(claim.exp)?;
    Err(Command::new(engine).args(args).exec().into())
}

fn cli_deadline(
    op: &str,
    is_workspace: bool,
    now: SystemTime,
    lease_deadline: SystemTime,
) -> SystemTime {
    let limit = match op {
        "exec" if is_workspace => now + TOOL_CLI_GUARD_TIMEOUT,
        "stop" => now + Duration::from_secs(15),
        _ => lease_deadline,
    };
    lease_deadline.min(limit)
}

fn run_guarded_cli(
    job: &Path,
    gate: File,
    entry: &Path,
    roles: &CliRoles,
    args: &[OsString],
    deadline: SystemTime,
) -> Result<()> {
    ensure!(SystemTime::now() < deadline, "CLI deadline expired");
    ensure!(roles.clean(job)?, "previous CLI cleanup is unconfirmed");
    ProcessIdentity::publish(job, &roles.guard)?;
    let worker = roles.worker_arg();
    let child = Command::new(entry)
        .arg(worker)
        .args(args)
        .process_group(0)
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(error) => {
            roles.clear(job)?;
            return Err(error.into());
        }
    };
    drop(gate);
    let pid = child.id();
    let completed = wait_for_cli(job, pid, deadline, roles.is_preview());
    let group = pid.try_into()?;
    loop {
        kill_group(group)?;
        if !group_live(group)? {
            break;
        }
        sleep(Duration::from_millis(10));
    }
    let exit = child.wait()?;
    let gate = File::open(job.join("gate"))?;
    gate.lock()?;
    roles.clear(job)?;
    ensure!(completed?, "CLI interrupted");
    std::process::exit(exit.code().unwrap_or(125));
}

#[allow(unsafe_code)]
fn preview_cancelled() -> io::Result<bool> {
    let mut byte = 0u8;
    // SAFETY: `byte` is a valid 1-byte writable buffer and `MSG_DONTWAIT` makes `recv` non-blocking.
    if unsafe {
        libc::recv(
            PREVIEW_CANCEL_FD,
            (&mut byte as *mut u8).cast(),
            1,
            libc::MSG_DONTWAIT,
        )
    } >= 0
    {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(false),
        _ => Err(error),
    }
}

fn wait_for_cli(job: &Path, pid: u32, deadline: SystemTime, preview: bool) -> Result<bool> {
    loop {
        if ending(job)?
            || (preview && (preview_cancelled()? || job.join("suspend").try_exists()?))
        {
            return Ok(false);
        }
        let Ok(left) = deadline.duration_since(SystemTime::now()) else {
            return Ok(false);
        };
        // SAFETY: `libc::siginfo_t` is a plain C struct where an all-zero bit pattern is valid.
        #[allow(unsafe_code)]
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a valid writable `siginfo_t` buffer for `waitid`.
        #[allow(unsafe_code)]
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result == 0 {
            if matches!(
                info.si_code,
                libc::CLD_EXITED | libc::CLD_KILLED | libc::CLD_DUMPED
            ) {
                return Ok(true);
            }
        } else {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error).context("waiting for CLI");
            }
        }
        sleep(left.min(Duration::from_millis(10)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_process_identity_neither_confirms_exit_nor_permits_a_signal() {
        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let pid = child.id().try_into().unwrap();
        let mut recorded = ProcessIdentity::get(pid).unwrap().unwrap();
        recorded.unique_id = Some(unique_process_id(pid).unwrap().unwrap_or(123));
        let live = recorded.check_unique_id(None).unwrap();
        assert!(live.unique_id.is_none());
        live.kill_verified().unwrap();
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn ephemeral_signal_rejects_stale_process_identity() {
        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let pid = child.id().try_into().unwrap();
        let mut stale = ProcessIdentity::get(pid).unwrap().unwrap();
        stale.kill_verified().unwrap();
        assert!(child.try_wait().unwrap().is_none());
        stale.unique_id = unique_process_id(pid).unwrap().map(|id| id ^ 1);
        stale.kill_verified().unwrap();
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        assert!(child.wait().unwrap().code().is_none());
    }

    #[test]
    fn workspace_exec_cli_deadline_exceeds_tool_exec_timeout() {
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let lease_deadline = now + Duration::from_secs(3_600);
        assert_eq!(
            cli_deadline("exec", true, now, lease_deadline),
            now + TOOL_CLI_GUARD_TIMEOUT
        );
        assert!(
            cli_deadline("exec", true, now, lease_deadline)
                .duration_since(now)
                .unwrap()
                > Duration::from_secs(TOOL_EXEC_TIMEOUT_SECS)
        );
        let short_lease = now + Duration::from_secs(30);
        assert_eq!(cli_deadline("exec", true, now, short_lease), short_lease);
        assert_eq!(
            cli_deadline("stop", true, now, lease_deadline),
            now + Duration::from_secs(15)
        );
    }
}
