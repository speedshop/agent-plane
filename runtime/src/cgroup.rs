use std::{
    env,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

const MAX_CGROUP_FILE_BYTES: u64 = 4096;

#[derive(Debug, Clone)]
pub struct OomBaseline {
    path: PathBuf,
    count: u64,
}

impl OomBaseline {
    pub fn capture() -> Option<Self> {
        let path = resolve_memory_events_path()?;
        let count = read_oom_kill_count(&path)?;
        Some(Self { path, count })
    }

    pub fn oom_killed(&self) -> bool {
        read_oom_kill_count(&self.path).is_some_and(|current| current > self.count)
    }
}

pub fn oom_message(memory_mib: u32) -> String {
    format!("sandbox killed by out-of-memory (cgroup oom_kill; {memory_mib} MiB guest)")
}

pub fn parse_cgroup_v2_path(proc_cgroup: &str) -> Option<&str> {
    proc_cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::trim)
}

pub fn parse_oom_kill_count(memory_events: &str) -> u64 {
    let mut total = 0u64;
    for line in memory_events.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        if matches!(key, "oom_kill" | "oom_group_kill")
            && let Some(val) = parts.next().and_then(|s| s.parse::<u64>().ok())
        {
            total = total.saturating_add(val);
        }
    }
    total
}

fn resolve_memory_events_path() -> Option<PathBuf> {
    if let Some(override_path) = env::var_os("AP_RUNTIME_CGROUP_MEMORY_EVENTS")
        && !override_path.is_empty()
    {
        return Some(PathBuf::from(override_path));
    }
    #[cfg(target_os = "linux")]
    {
        let raw = read_bounded(Path::new("/proc/self/cgroup"))?;
        let rel = parse_cgroup_v2_path(&raw)?.trim_start_matches('/');
        let base = Path::new("/sys/fs/cgroup");
        let dir = if rel.is_empty() {
            base.to_path_buf()
        } else {
            base.join(rel)
        };
        Some(dir.join("memory.events"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn read_oom_kill_count(path: &Path) -> Option<u64> {
    let raw = read_bounded(path)?;
    Some(parse_oom_kill_count(&raw))
}

fn read_bounded(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut buf = String::new();
    file.take(MAX_CGROUP_FILE_BYTES)
        .read_to_string(&mut buf)
        .ok()?;
    Some(buf)
}
