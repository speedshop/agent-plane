use anyhow::{Context, Result, anyhow, bail, ensure};
use http::Uri;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError},
    io::{self, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::UnixStream as StdUnixStream,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixListener, UnixStream},
    sync::{Mutex, Notify},
    time::{interval, sleep, timeout},
};

pub const DAEMON_DIR: &str = "daemon";
pub const MANIFEST_FILE: &str = "services.json";
pub const SOCKET_FILE: &str = "daemon.sock";
const LOCK_FILE: &str = "daemon.lock";
const LOGS_DIR: &str = "logs";

#[allow(dead_code)]
pub const LAUNCHD_LABEL: &str = "dev.agent-plane.daemon";
#[allow(dead_code)]
pub const LAUNCHD_PLIST_NAME: &str = "dev.agent-plane.daemon.plist";
#[allow(dead_code)]
pub const SYSTEMD_UNIT_NAME: &str = "agent-plane-daemon.service";

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_millis(500);

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub stop_timeout: Duration,
    pub default_upgrade_timeout: Duration,
    pub poll_interval: Duration,
    pub startup_grace: Duration,
    pub healthy_reset_after: Duration,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_millis(250),
            max_backoff: Duration::from_secs(30),
            stop_timeout: Duration::from_secs(5),
            default_upgrade_timeout: Duration::from_secs(30),
            poll_interval: Duration::from_millis(50),
            startup_grace: Duration::from_millis(100),
            healthy_reset_after: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
}

impl Manifest {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = fs::read(path)
            .with_context(|| format!("reading daemon manifest {}", path.display()))?;
        let manifest: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing daemon manifest {}", path.display()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<()> {
        let mut names = HashSet::new();
        for service in &self.services {
            service.validate()?;
            ensure!(
                names.insert(service.name.as_str()),
                "duplicate service name in manifest: {}",
                service.name
            );
        }
        Ok(())
    }

    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let parent = path.parent().context("manifest path has no parent")?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        tmp.as_file()
            .set_permissions(Permissions::from_mode(0o600))?;
        let data = serde_json::to_vec_pretty(self)?;
        tmp.write_all(&data)?;
        tmp.as_file().sync_all()?;
        tmp.persist(path).map_err(|e| e.error)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub working_dir: Option<PathBuf>,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub health: Option<HealthCheck>,
}

impl ServiceSpec {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.name.is_empty()
                && self
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "invalid service name {:?}",
            self.name
        );
        ensure!(
            !self.command.is_empty() && !self.command.chars().any(char::is_control),
            "invalid command for service {}",
            self.name
        );
        if let Some(health) = &self.health {
            health.validate()?;
        }
        Ok(())
    }
}

fn default_health_path() -> String {
    "/health".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HealthCheck {
    UnixHttp {
        socket: PathBuf,
        #[serde(default = "default_health_path")]
        path: String,
        #[serde(default)]
        expected_status: Option<u16>,
    },
    Http {
        url: String,
        #[serde(default)]
        expected_status: Option<u16>,
    },
    UnixSocket {
        socket: PathBuf,
    },
    Tcp {
        addr: String,
    },
}

impl HealthCheck {
    fn validate(&self) -> Result<()> {
        match self {
            HealthCheck::UnixHttp { socket, path, .. } => {
                ensure!(
                    socket.is_absolute(),
                    "unix_http health socket must be an absolute path"
                );
                ensure!(
                    path.starts_with('/') && !path.chars().any(|c| c.is_control() || c == ' '),
                    "invalid unix_http health path {:?}",
                    path
                );
            }
            HealthCheck::Http { url, .. } => {
                let _ = parse_loopback_http_url(url)?;
            }
            HealthCheck::UnixSocket { socket } => {
                ensure!(
                    socket.is_absolute(),
                    "unix_socket health path must be an absolute path"
                );
            }
            HealthCheck::Tcp { addr } => {
                ensure!(
                    !addr.is_empty() && !addr.chars().any(char::is_control),
                    "invalid tcp health address"
                );
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Starting,
    Running,
    Restarting,
    Upgrading,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Healthy,
    Unhealthy,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceStatus {
    pub name: String,
    pub pid: Option<u32>,
    pub state: ServiceState,
    pub version: String,
    pub restart_count: u64,
    pub health: HealthStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonStatus {
    pub daemon_pid: u32,
    pub state: String,
    pub services: Vec<ServiceStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeRequest {
    pub name: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Option<Vec<String>>,
    #[serde(default)]
    pub env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub working_dir: Option<PathBuf>,
    pub version: String,
    #[serde(default)]
    pub health: Option<HealthCheck>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeResponse {
    pub status: String,
    pub service: String,
    pub version: String,
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StopResponse {
    pub status: String,
    pub stopped_services: Vec<String>,
}

struct ManagedService {
    spec: ServiceSpec,
    child: Option<Child>,
    state: ServiceState,
    restart_count: u64,
    consecutive_failures: u32,
    started_at: Option<Instant>,
    next_restart_at: Option<Instant>,
}

impl ManagedService {
    fn new(spec: ServiceSpec) -> Self {
        Self {
            spec,
            child: None,
            state: ServiceState::Starting,
            restart_count: 0,
            consecutive_failures: 0,
            started_at: None,
            next_restart_at: None,
        }
    }

    fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    fn record_exit(&mut self, now: Instant, initial_backoff: Duration, max_backoff: Duration) {
        self.child = None;
        self.started_at = None;
        self.restart_count = self.restart_count.saturating_add(1);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let delay = compute_backoff(initial_backoff, max_backoff, self.consecutive_failures);
        self.next_restart_at = Some(now + delay);
        self.state = ServiceState::Restarting;
    }
}

struct SupervisorState {
    daemon_dir: PathBuf,
    manifest_path: PathBuf,
    logs_dir: PathBuf,
    config: DaemonConfig,
    services: Vec<ManagedService>,
    stopping: bool,
}

impl SupervisorState {
    fn index_of(&self, name: &str) -> Option<usize> {
        self.services.iter().position(|s| s.spec.name == name)
    }

    fn current_manifest(&self) -> Manifest {
        Manifest {
            services: self.services.iter().map(|s| s.spec.clone()).collect(),
        }
    }
}

/// Entrypoint for `ap daemon`.
pub fn run(home: &Path, uid: u32) -> Result<()> {
    let home = crate::private_home(home, uid, true)?;
    let daemon_dir = ensure_private_dir(&home.join(DAEMON_DIR), uid)?;
    SIGNAL_STOP.store(false, Ordering::SeqCst);
    #[allow(unsafe_code)]
    // SAFETY: `handle_signal` is an async-signal-safe `extern "C"` function that only sets an atomic flag.
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(serve_daemon(daemon_dir, DaemonConfig::default(), None))
}

fn ensure_private_dir(path: &Path, uid: u32) -> Result<PathBuf> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e).with_context(|| format!("creating {}", path.display())),
    }
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_dir() && meta.mode() & 0o777 == 0o700 && meta.uid() == uid,
        "{} must be a directory owned by the current user with mode 0700",
        path.display()
    );
    Ok(path.to_path_buf())
}

fn acquire_daemon_lock(daemon_dir: &Path) -> Result<File> {
    let lock_path = daemon_dir.join(LOCK_FILE);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .with_context(|| format!("opening {}", lock_path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => {
            bail!(
                "another ap daemon is already running in {}",
                daemon_dir.display()
            )
        }
        Err(TryLockError::Error(e)) => Err(e).context("locking daemon directory"),
    }
}

fn bind_control_socket(daemon_dir: &Path) -> Result<(UnixListener, PathBuf)> {
    let socket_path = daemon_dir.join(SOCKET_FILE);
    match fs::remove_file(&socket_path) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => {
            return Err(e)
                .with_context(|| format!("removing stale socket {}", socket_path.display()));
        }
    }
    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("binding daemon socket {}", socket_path.display()))?;
    fs::set_permissions(&socket_path, Permissions::from_mode(0o600))
        .with_context(|| format!("setting mode 0600 on {}", socket_path.display()))?;
    Ok((listener, socket_path))
}

fn compute_backoff(initial: Duration, max: Duration, consecutive_failures: u32) -> Duration {
    if consecutive_failures == 0 {
        return Duration::ZERO;
    }
    let shift = consecutive_failures.saturating_sub(1).min(30);
    let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
    initial.saturating_mul(factor).min(max)
}

fn spawn_service(logs_dir: &Path, spec: &ServiceSpec) -> Result<Child> {
    let log_path = logs_dir.join(format!("{}.log", spec.name));
    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&log_path)
        .with_context(|| format!("opening log file {}", log_path.display()))?;
    let mut cmd = Command::new(&spec.command);
    cmd.args(&spec.args)
        .envs(&spec.env)
        .stdin(Stdio::null())
        .stdout(log_file.try_clone()?)
        .stderr(log_file);
    if let Some(dir) = &spec.working_dir {
        cmd.current_dir(dir);
    }
    cmd.spawn()
        .with_context(|| format!("spawning service {} ({})", spec.name, spec.command))
}

/// Gracefully stops ONLY the direct supervised child PID (SIGTERM then SIGKILL).
/// Does not signal process groups, leaving detached/independent sandbox processes untouched.
#[allow(unsafe_code)]
async fn stop_child(mut child: Child, stop_timeout: Duration) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    let pid = match i32::try_from(child.id()) {
        Ok(pid) if pid > 1 => pid,
        _ => return,
    };
    // SAFETY: `pid` is a validated positive PID (`> 1`) belonging to the supervised child process.
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + stop_timeout;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => sleep(Duration::from_millis(20)).await,
            Err(_) => return,
        }
    }
    // SAFETY: `pid` is a validated positive PID (`> 1`) belonging to the supervised child process that did not exit after `SIGTERM`.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    let _ = child.wait();
}

pub async fn serve_daemon(
    daemon_dir: PathBuf,
    config: DaemonConfig,
    ready: Option<Arc<Notify>>,
) -> Result<()> {
    #[allow(unsafe_code)]
    // SAFETY: `geteuid` has no preconditions and is always safe to call.
    let uid = unsafe { libc::geteuid() };
    let daemon_dir = ensure_private_dir(&daemon_dir, uid)?;
    let _lock = acquire_daemon_lock(&daemon_dir)?;
    let logs_dir = ensure_private_dir(&daemon_dir.join(LOGS_DIR), uid)?;
    let manifest_path = daemon_dir.join(MANIFEST_FILE);
    let manifest = if manifest_path.try_exists()? {
        Manifest::load(&manifest_path)?
    } else {
        Manifest {
            services: Vec::new(),
        }
    };

    let (listener, socket_path) = bind_control_socket(&daemon_dir)?;

    let mut managed = Vec::with_capacity(manifest.services.len());
    for spec in manifest.services {
        let mut entry = ManagedService::new(spec);
        match spawn_service(&logs_dir, &entry.spec) {
            Ok(child) => {
                entry.child = Some(child);
                entry.state = ServiceState::Running;
                entry.started_at = Some(Instant::now());
            }
            Err(_) => {
                entry.consecutive_failures = 1;
                entry.restart_count = 1;
                entry.state = ServiceState::Restarting;
                entry.next_restart_at = Some(
                    Instant::now() + compute_backoff(config.initial_backoff, config.max_backoff, 1),
                );
            }
        }
        managed.push(entry);
    }

    let state = Arc::new(Mutex::new(SupervisorState {
        daemon_dir: daemon_dir.clone(),
        manifest_path,
        logs_dir,
        config: config.clone(),
        services: managed,
        stopping: false,
    }));
    let shutdown = Arc::new(Notify::new());

    if let Some(notify) = ready {
        notify.notify_waiters();
    }

    let mut ticker = interval(config.poll_interval);
    let shutdown_wait = shutdown.notified();
    tokio::pin!(shutdown_wait);

    loop {
        tokio::select! {
            _ = &mut shutdown_wait => {
                break;
            }
            _ = ticker.tick() => {
                if SIGNAL_STOP.load(Ordering::SeqCst) {
                    let _ = stop_all_services(&state).await;
                    break;
                }
                supervise_tick(&state).await;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let state = Arc::clone(&state);
                        let shutdown = Arc::clone(&shutdown);
                        tokio::spawn(async move {
                            let _ = handle_connection(stream, state, shutdown).await;
                        });
                    }
                    Err(e) => {
                        return Err(e).context("accepting daemon control connection");
                    }
                }
            }
        }
    }

    // Ensure all services are stopped before exiting.
    let _ = stop_all_services(&state).await;
    let _ = fs::remove_file(&socket_path);
    Ok(())
}

async fn supervise_tick(state: &Arc<Mutex<SupervisorState>>) {
    let mut guard = state.lock().await;
    if guard.stopping {
        return;
    }
    let now = Instant::now();
    let logs_dir = guard.logs_dir.clone();
    let initial_backoff = guard.config.initial_backoff;
    let max_backoff = guard.config.max_backoff;
    let healthy_reset_after = guard.config.healthy_reset_after;

    for service in &mut guard.services {
        if matches!(
            service.state,
            ServiceState::Upgrading | ServiceState::Stopped
        ) {
            continue;
        }
        if let Some(child) = &mut service.child {
            match child.try_wait() {
                Ok(Some(_status)) => {
                    service.record_exit(now, initial_backoff, max_backoff);
                }
                Ok(None) => {
                    if let Some(started) = service.started_at
                        && now.saturating_duration_since(started) >= healthy_reset_after
                    {
                        service.consecutive_failures = 0;
                    }
                }
                Err(_) => {
                    service.record_exit(now, initial_backoff, max_backoff);
                }
            }
        } else if service.state == ServiceState::Restarting
            && service.next_restart_at.is_some_and(|when| now >= when)
        {
            match spawn_service(&logs_dir, &service.spec) {
                Ok(child) => {
                    service.child = Some(child);
                    service.state = ServiceState::Running;
                    service.started_at = Some(now);
                    service.next_restart_at = None;
                }
                Err(_) => {
                    service.restart_count = service.restart_count.saturating_add(1);
                    service.consecutive_failures = service.consecutive_failures.saturating_add(1);
                    let delay =
                        compute_backoff(initial_backoff, max_backoff, service.consecutive_failures);
                    service.next_restart_at = Some(now + delay);
                }
            }
        }
    }
}

async fn stop_all_services(state: &Arc<Mutex<SupervisorState>>) -> Vec<String> {
    let (children, stop_timeout) = {
        let mut guard = state.lock().await;
        guard.stopping = true;
        let stop_timeout = guard.config.stop_timeout;
        let mut to_stop = Vec::new();
        for service in guard.services.iter_mut().rev() {
            service.state = ServiceState::Stopped;
            service.next_restart_at = None;
            service.started_at = None;
            if let Some(child) = service.child.take() {
                to_stop.push((service.spec.name.clone(), child));
            }
        }
        (to_stop, stop_timeout)
    };
    let mut stopped_names = Vec::with_capacity(children.len());
    for (name, child) in children {
        stop_child(child, stop_timeout).await;
        stopped_names.push(name);
    }
    stopped_names
}

async fn handle_connection(
    mut stream: UnixStream,
    state: Arc<Mutex<SupervisorState>>,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let request = match timeout(IO_TIMEOUT, read_http_request(&mut stream)).await {
        Ok(Ok(req)) => req,
        Ok(Err(err)) => {
            let body = serde_json::to_vec(&json!({ "error": err.to_string() }))?;
            let _ = write_http_response(&mut stream, 400, "Bad Request", &body).await;
            return Ok(());
        }
        Err(_) => return Ok(()),
    };

    let (status_code, reason, body, should_shutdown) =
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/v1/status") => {
                let status = build_status(&state).await;
                (200, "OK", serde_json::to_vec(&status)?, false)
            }
            ("POST", "/v1/upgrade") => {
                match serde_json::from_slice::<UpgradeRequest>(&request.body) {
                    Ok(req) => {
                        let (code, reason, resp) = handle_upgrade(&state, req).await;
                        (code, reason, serde_json::to_vec(&resp)?, false)
                    }
                    Err(e) => (
                        400,
                        "Bad Request",
                        serde_json::to_vec(
                            &json!({ "error": format!("invalid upgrade request: {e}") }),
                        )?,
                        false,
                    ),
                }
            }
            ("POST", "/v1/stop") => {
                let stopped_services = stop_all_services(&state).await;
                let resp = StopResponse {
                    status: "stopping".to_owned(),
                    stopped_services,
                };
                (200, "OK", serde_json::to_vec(&resp)?, true)
            }
            _ => (
                404,
                "Not Found",
                serde_json::to_vec(&json!({ "error": "not found" }))?,
                false,
            ),
        };

    let _ = timeout(
        IO_TIMEOUT,
        write_http_response(&mut stream, status_code, reason, &body),
    )
    .await;
    if should_shutdown {
        shutdown.notify_waiters();
    }
    Ok(())
}

async fn build_status(state: &Arc<Mutex<SupervisorState>>) -> DaemonStatus {
    let (stopping, snapshots) = {
        let mut guard = state.lock().await;
        let stopping = guard.stopping;
        let initial_backoff = guard.config.initial_backoff;
        let max_backoff = guard.config.max_backoff;
        let now = Instant::now();
        let mut items = Vec::with_capacity(guard.services.len());
        for service in &mut guard.services {
            if let Some(child) = &mut service.child
                && matches!(child.try_wait(), Ok(Some(_)))
            {
                if !stopping && service.state == ServiceState::Running {
                    service.record_exit(now, initial_backoff, max_backoff);
                } else {
                    service.child = None;
                    service.started_at = None;
                }
            }
            items.push((
                service.spec.name.clone(),
                service.pid(),
                service.state,
                service.spec.version.clone(),
                service.restart_count,
                service.spec.health.clone(),
            ));
        }
        (stopping, items)
    };

    let mut services = Vec::with_capacity(snapshots.len());
    for (name, pid, svc_state, version, restart_count, health_check) in snapshots {
        let health = match (svc_state, health_check) {
            (ServiceState::Running, Some(check)) => {
                match probe_health(&check, HEALTH_PROBE_TIMEOUT).await {
                    Ok(()) => HealthStatus::Healthy,
                    Err(_) => HealthStatus::Unhealthy,
                }
            }
            (ServiceState::Running, None) => HealthStatus::Healthy,
            (ServiceState::Starting | ServiceState::Upgrading, _) => HealthStatus::Unknown,
            (ServiceState::Restarting | ServiceState::Stopped | ServiceState::Failed, _) => {
                HealthStatus::Unhealthy
            }
        };
        services.push(ServiceStatus {
            name,
            pid,
            state: svc_state,
            version,
            restart_count,
            health,
        });
    }

    DaemonStatus {
        daemon_pid: std::process::id(),
        state: if stopping { "stopping" } else { "running" }.to_owned(),
        services,
    }
}

async fn handle_upgrade(
    state: &Arc<Mutex<SupervisorState>>,
    req: UpgradeRequest,
) -> (u16, &'static str, UpgradeResponse) {
    let (
        previous_spec,
        new_spec,
        old_child,
        logs_dir,
        stop_timeout,
        upgrade_timeout,
        startup_grace,
    ) = {
        let mut guard = state.lock().await;
        if guard.stopping {
            return (
                409,
                "Conflict",
                UpgradeResponse {
                    status: "rejected".to_owned(),
                    service: req.name,
                    version: req.version,
                    pid: None,
                    error: Some("daemon is stopping".to_owned()),
                },
            );
        }
        let Some(idx) = guard.index_of(&req.name) else {
            return (
                404,
                "Not Found",
                UpgradeResponse {
                    status: "not_found".to_owned(),
                    service: req.name,
                    version: req.version,
                    pid: None,
                    error: Some("unknown service".to_owned()),
                },
            );
        };
        if guard.services[idx].state == ServiceState::Upgrading {
            return (
                409,
                "Conflict",
                UpgradeResponse {
                    status: "rejected".to_owned(),
                    service: req.name,
                    version: req.version,
                    pid: guard.services[idx].pid(),
                    error: Some("service upgrade already in progress".to_owned()),
                },
            );
        }

        let previous_spec = guard.services[idx].spec.clone();
        let new_spec = ServiceSpec {
            name: previous_spec.name.clone(),
            command: req.command.unwrap_or_else(|| previous_spec.command.clone()),
            args: req.args.unwrap_or_else(|| previous_spec.args.clone()),
            env: req.env.unwrap_or_else(|| previous_spec.env.clone()),
            working_dir: req
                .working_dir
                .or_else(|| previous_spec.working_dir.clone()),
            version: req.version.clone(),
            health: req.health.or_else(|| previous_spec.health.clone()),
        };
        if let Err(err) = new_spec.validate() {
            return (
                400,
                "Bad Request",
                UpgradeResponse {
                    status: "invalid".to_owned(),
                    service: req.name,
                    version: previous_spec.version,
                    pid: guard.services[idx].pid(),
                    error: Some(err.to_string()),
                },
            );
        }

        guard.services[idx].state = ServiceState::Upgrading;
        guard.services[idx].next_restart_at = None;
        let old_child = guard.services[idx].child.take();
        let logs_dir = guard.logs_dir.clone();
        let stop_timeout = guard.config.stop_timeout;
        let upgrade_timeout = req
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(guard.config.default_upgrade_timeout);
        let startup_grace = guard.config.startup_grace;
        (
            previous_spec,
            new_spec,
            old_child,
            logs_dir,
            stop_timeout,
            upgrade_timeout,
            startup_grace,
        )
    };

    if let Some(child) = old_child {
        stop_child(child, stop_timeout).await;
    }

    let attempt = async {
        let mut child = spawn_service(&logs_dir, &new_spec)?;
        match wait_for_readiness(
            &mut child,
            new_spec.health.as_ref(),
            upgrade_timeout,
            startup_grace,
        )
        .await
        {
            Ok(()) => Ok(child),
            Err(err) => {
                stop_child(child, stop_timeout).await;
                Err(err)
            }
        }
    }
    .await;

    match attempt {
        Ok(new_child) => {
            let pid = new_child.id();
            let persist_result = {
                let mut guard = state.lock().await;
                if let Some(idx) = guard.index_of(&new_spec.name) {
                    let svc = &mut guard.services[idx];
                    svc.spec = new_spec.clone();
                    svc.child = Some(new_child);
                    svc.state = ServiceState::Running;
                    svc.started_at = Some(Instant::now());
                    svc.consecutive_failures = 0;
                    svc.next_restart_at = None;
                }
                let manifest = guard.current_manifest();
                let manifest_path = guard.manifest_path.clone();
                let daemon_dir = guard.daemon_dir.clone();
                if daemon_dir.exists() {
                    manifest.save_atomic(&manifest_path)
                } else {
                    Ok(())
                }
            };
            if let Err(err) = persist_result {
                return (
                    500,
                    "Internal Server Error",
                    UpgradeResponse {
                        status: "upgraded_unpersisted".to_owned(),
                        service: new_spec.name,
                        version: new_spec.version,
                        pid: Some(pid),
                        error: Some(format!("failed to persist manifest: {err}")),
                    },
                );
            }
            (
                200,
                "OK",
                UpgradeResponse {
                    status: "upgraded".to_owned(),
                    service: new_spec.name,
                    version: new_spec.version,
                    pid: Some(pid),
                    error: None,
                },
            )
        }
        Err(upgrade_err) => {
            // Automatically roll back to the previous spec.
            let rollback_timeout = upgrade_timeout.max(Duration::from_secs(2));
            let rolled_back = match spawn_service(&logs_dir, &previous_spec) {
                Ok(mut child) => {
                    let _ = wait_for_readiness(
                        &mut child,
                        previous_spec.health.as_ref(),
                        rollback_timeout,
                        startup_grace,
                    )
                    .await;
                    Some(child)
                }
                Err(_) => None,
            };
            let rolled_back_pid = rolled_back.as_ref().map(Child::id);
            {
                let mut guard = state.lock().await;
                if let Some(idx) = guard.index_of(&previous_spec.name) {
                    let svc = &mut guard.services[idx];
                    svc.spec = previous_spec.clone();
                    svc.child = rolled_back;
                    svc.state = if svc.child.is_some() {
                        ServiceState::Running
                    } else {
                        ServiceState::Failed
                    };
                    svc.started_at = svc.child.as_ref().map(|_| Instant::now());
                }
            }
            (
                502,
                "Bad Gateway",
                UpgradeResponse {
                    status: "rolled_back".to_owned(),
                    service: previous_spec.name,
                    version: previous_spec.version,
                    pid: rolled_back_pid,
                    error: Some(upgrade_err.to_string()),
                },
            )
        }
    }
}

async fn wait_for_readiness(
    child: &mut Child,
    health: Option<&HealthCheck>,
    wait: Duration,
    startup_grace: Duration,
) -> Result<()> {
    let deadline = Instant::now() + wait;
    match health {
        Some(check) => loop {
            if let Some(status) = child.try_wait()? {
                bail!("service exited before passing health check ({status})");
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let probe_wait = remaining
                .min(HEALTH_PROBE_TIMEOUT)
                .max(Duration::from_millis(10));
            match probe_health(check, probe_wait).await {
                Ok(()) => return Ok(()),
                Err(err) => {
                    if Instant::now() >= deadline {
                        return Err(err).context("health check timed out");
                    }
                    sleep(Duration::from_millis(25).min(remaining)).await;
                }
            }
        },
        None => {
            let grace_deadline = Instant::now() + startup_grace.min(wait);
            while Instant::now() < grace_deadline {
                if let Some(status) = child.try_wait()? {
                    bail!("service exited during startup ({status})");
                }
                sleep(Duration::from_millis(20)).await;
            }
            if let Some(status) = child.try_wait()? {
                bail!("service exited during startup ({status})");
            }
            Ok(())
        }
    }
}

async fn probe_health(check: &HealthCheck, wait: Duration) -> Result<()> {
    timeout(wait, async move {
        match check {
            HealthCheck::UnixHttp {
                socket,
                path,
                expected_status,
            } => {
                let mut stream = UnixStream::connect(socket)
                    .await
                    .with_context(|| format!("connecting to {}", socket.display()))?;
                let req =
                    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
                stream.write_all(req.as_bytes()).await?;
                let status = read_http_status_code(&mut stream).await?;
                check_expected_status(status, *expected_status)
            }
            HealthCheck::Http {
                url,
                expected_status,
            } => {
                let (host, port, path) = parse_loopback_http_url(url)?;
                let mut stream = TcpStream::connect((host.as_str(), port))
                    .await
                    .with_context(|| format!("connecting to {host}:{port}"))?;
                let req = format!(
                    "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(req.as_bytes()).await?;
                let status = read_http_status_code(&mut stream).await?;
                check_expected_status(status, *expected_status)
            }
            HealthCheck::UnixSocket { socket } => {
                let _ = UnixStream::connect(socket)
                    .await
                    .with_context(|| format!("connecting to {}", socket.display()))?;
                Ok(())
            }
            HealthCheck::Tcp { addr } => {
                let _ = TcpStream::connect(addr)
                    .await
                    .with_context(|| format!("connecting to {addr}"))?;
                Ok(())
            }
        }
    })
    .await
    .map_err(|_| anyhow!("health probe timed out"))?
}

fn check_expected_status(status: u16, expected: Option<u16>) -> Result<()> {
    match expected {
        Some(want) => ensure!(status == want, "expected HTTP {want}, got {status}"),
        None => ensure!(
            (200..=299).contains(&status),
            "expected HTTP 2xx, got {status}"
        ),
    }
    Ok(())
}

fn parse_loopback_http_url(url: &str) -> Result<(String, u16, String)> {
    let uri: Uri = url.parse().with_context(|| format!("invalid URL {url}"))?;
    ensure!(
        uri.scheme_str() == Some("http"),
        "health check URL must use http"
    );
    let host = uri.host().context("health check URL missing host")?;
    ensure!(
        matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1"),
        "health check URL host must be loopback"
    );
    let connect_host = host.trim_matches(['[', ']']).to_owned();
    let port = uri.port_u16().unwrap_or(80);
    let path = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());
    Ok((connect_host, port, path))
}

async fn read_http_status_code(stream: &mut (impl AsyncReadExt + Unpin)) -> Result<u16> {
    let mut buf = [0u8; 512];
    let n = stream.read(&mut buf).await?;
    ensure!(n > 0, "empty HTTP response");
    let header = std::str::from_utf8(&buf[..n]).context("non-UTF-8 HTTP status line")?;
    let line = header.lines().next().context("missing HTTP status line")?;
    let mut parts = line.split_whitespace();
    let version = parts.next().context("missing HTTP version")?;
    ensure!(version.starts_with("HTTP/1."), "invalid HTTP response");
    let code: u16 = parts
        .next()
        .context("missing HTTP status code")?
        .parse()
        .context("invalid HTTP status code")?;
    Ok(code)
}

struct HttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut UnixStream) -> Result<HttpRequest> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut chunk).await?;
        ensure!(n > 0, "unexpected EOF reading HTTP request");
        buf.extend_from_slice(&chunk[..n]);
        ensure!(buf.len() <= MAX_REQUEST_BYTES, "HTTP request too large");
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos;
        }
    };

    let header_str =
        std::str::from_utf8(&buf[..header_end]).context("non-UTF-8 HTTP request headers")?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().context("missing HTTP request line")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().context("missing HTTP method")?.to_owned();
    let raw_path = parts.next().context("missing HTTP path")?;
    let path = raw_path.split('?').next().unwrap_or(raw_path).to_owned();

    let mut content_length: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse().context("invalid Content-Length")?;
            ensure!(
                content_length <= MAX_REQUEST_BYTES,
                "HTTP request body too large"
            );
        }
    }

    let body_start = header_end + 4;
    let mut body = buf[body_start..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk).await?;
        ensure!(n > 0, "unexpected EOF reading HTTP body");
        body.extend_from_slice(&chunk[..n]);
        ensure!(
            body.len() <= MAX_REQUEST_BYTES,
            "HTTP request body too large"
        );
    }
    body.truncate(content_length);

    Ok(HttpRequest { method, path, body })
}

async fn write_http_response(
    stream: &mut UnixStream,
    status: u16,
    reason: &str,
    body: &[u8],
) -> Result<()> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await?;
    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Validates an absolute path for embedding in launchd/systemd unit files.
#[allow(dead_code)]
fn validate_unit_path(path: &Path, label: &str) -> Result<String> {
    ensure!(path.is_absolute(), "{label} must be an absolute path");
    let text = path
        .to_str()
        .with_context(|| format!("{label} must be valid UTF-8"))?;
    ensure!(
        !text.chars().any(char::is_control),
        "{label} must not contain control characters"
    );
    Ok(text.to_owned())
}

#[allow(dead_code)]
fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

#[allow(dead_code)]
fn systemd_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Generates a macOS `launchd` user agent plist (`dev.agent-plane.daemon.plist`) pointing to `ap daemon`.
#[allow(dead_code)]
pub fn render_launchd_plist(ap_bin: &Path, home: &Path) -> Result<String> {
    let bin = validate_unit_path(ap_bin, "ap binary path")?;
    let home_str = validate_unit_path(home, "appliance home")?;
    let stdout_log = validate_unit_path(
        &home.join(DAEMON_DIR).join("daemon.stdout.log"),
        "stdout log",
    )?;
    let stderr_log = validate_unit_path(
        &home.join(DAEMON_DIR).join("daemon.stderr.log"),
        "stderr log",
    )?;
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{bin}</string>
    <string>--home</string>
    <string>{home}</string>
    <string>daemon</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{stdout}</string>
  <key>StandardErrorPath</key>
  <string>{stderr}</string>
</dict>
</plist>
"#,
        label = xml_escape(LAUNCHD_LABEL),
        bin = xml_escape(&bin),
        home = xml_escape(&home_str),
        stdout = xml_escape(&stdout_log),
        stderr = xml_escape(&stderr_log),
    ))
}

/// Writes `dev.agent-plane.daemon.plist` into `dir` atomically with mode `0600`.
#[allow(dead_code)]
pub fn write_launchd_plist(dir: &Path, ap_bin: &Path, home: &Path) -> Result<PathBuf> {
    let content = render_launchd_plist(ap_bin, home)?;
    let dest = dir.join(LAUNCHD_PLIST_NAME);
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.as_file()
        .set_permissions(Permissions::from_mode(0o600))?;
    tmp.write_all(content.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(&dest).map_err(|e| e.error)?;
    Ok(dest)
}

/// Generates a Linux `systemd --user` service unit (`agent-plane-daemon.service`) pointing to `ap daemon`.
#[allow(dead_code)]
pub fn render_systemd_unit(ap_bin: &Path, home: &Path) -> Result<String> {
    let bin = validate_unit_path(ap_bin, "ap binary path")?;
    let home_str = validate_unit_path(home, "appliance home")?;
    Ok(format!(
        "[Unit]\n\
Description=agent-plane local daemon\n\
After=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={bin} --home {home} daemon\n\
Restart=on-failure\n\
RestartSec=2\n\
\n\
[Install]\n\
WantedBy=default.target\n",
        bin = systemd_quote(&bin),
        home = systemd_quote(&home_str),
    ))
}

/// Writes `agent-plane-daemon.service` into `dir` atomically with mode `0600`.
#[allow(dead_code)]
pub fn write_systemd_unit(dir: &Path, ap_bin: &Path, home: &Path) -> Result<PathBuf> {
    let content = render_systemd_unit(ap_bin, home)?;
    let dest = dir.join(SYSTEMD_UNIT_NAME);
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.as_file()
        .set_permissions(Permissions::from_mode(0o600))?;
    tmp.write_all(content.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(&dest).map_err(|e| e.error)?;
    Ok(dest)
}

/// Sends a synchronous HTTP/1.1 JSON request over the daemon's Unix control socket.
pub fn control_request(
    socket: &Path,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    read_timeout: Duration,
) -> Result<(u16, Vec<u8>)> {
    let mut stream = StdUnixStream::connect(socket)
        .with_context(|| format!("connecting to ap daemon socket {}", socket.display()))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.set_read_timeout(Some(read_timeout))?;
    let payload = body.unwrap_or(&[]);
    let header = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(header.as_bytes())?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    stream.flush()?;

    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .context("reading response from ap daemon")?;
    let header_end =
        find_subslice(&resp, b"\r\n\r\n").context("malformed HTTP response from ap daemon")?;
    let head = std::str::from_utf8(&resp[..header_end])
        .context("non-UTF-8 HTTP response header from ap daemon")?;
    let status_line = head
        .lines()
        .next()
        .context("missing HTTP status line from ap daemon")?;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .context("missing HTTP status code from ap daemon")?
        .parse()
        .context("invalid HTTP status code from ap daemon")?;
    Ok((code, resp[header_end + 4..].to_vec()))
}

pub fn fetch_status(socket: &Path) -> Result<DaemonStatus> {
    let (code, body) = control_request(socket, "GET", "/v1/status", None, Duration::from_secs(15))?;
    ensure!(
        code == 200,
        "daemon status failed with HTTP {code}: {}",
        String::from_utf8_lossy(&body).trim()
    );
    serde_json::from_slice(&body).context("parsing daemon status response")
}

pub fn send_upgrade(
    socket: &Path,
    request: &UpgradeRequest,
    read_timeout: Duration,
) -> Result<(u16, UpgradeResponse)> {
    let payload = serde_json::to_vec(request)?;
    let (code, body) =
        control_request(socket, "POST", "/v1/upgrade", Some(&payload), read_timeout)?;
    let resp: UpgradeResponse = serde_json::from_slice(&body).with_context(|| {
        format!(
            "parsing daemon upgrade response (HTTP {code}): {}",
            String::from_utf8_lossy(&body).trim()
        )
    })?;
    Ok((code, resp))
}

pub fn send_stop(socket: &Path) -> Result<StopResponse> {
    let (code, body) = control_request(socket, "POST", "/v1/stop", None, Duration::from_secs(30))?;
    ensure!(
        code == 200,
        "daemon stop failed with HTTP {code}: {}",
        String::from_utf8_lossy(&body).trim()
    );
    serde_json::from_slice(&body).context("parsing daemon stop response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn test_config() -> DaemonConfig {
        DaemonConfig {
            initial_backoff: Duration::from_millis(30),
            max_backoff: Duration::from_millis(120),
            stop_timeout: Duration::from_secs(2),
            default_upgrade_timeout: Duration::from_secs(3),
            poll_interval: Duration::from_millis(20),
            startup_grace: Duration::from_millis(80),
            healthy_reset_after: Duration::from_secs(60),
        }
    }

    fn make_private_daemon_dir() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("d");
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        (tmp, dir)
    }

    async fn send_control_request(
        socket: &Path,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> (u16, Vec<u8>) {
        let mut stream = UnixStream::connect(socket).await.unwrap();
        let body = body.unwrap_or(&[]);
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let header_end = find_subslice(&resp, b"\r\n\r\n").unwrap();
        let header = std::str::from_utf8(&resp[..header_end]).unwrap();
        let status_line = header.lines().next().unwrap();
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (code, resp[header_end + 4..].to_vec())
    }

    fn reserve_loopback_port() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    fn write_executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[allow(unsafe_code)]
    fn pid_alive(pid: i32) -> bool {
        // SAFETY: `kill(pid, 0)` only checks process existence without delivering a signal.
        let rc = unsafe { libc::kill(pid, 0) };
        if rc == 0 {
            return true;
        }
        io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }

    #[test]
    fn backoff_is_exponential_and_bounded() {
        let init = Duration::from_millis(100);
        let max = Duration::from_millis(500);
        assert_eq!(compute_backoff(init, max, 0), Duration::ZERO);
        assert_eq!(compute_backoff(init, max, 1), Duration::from_millis(100));
        assert_eq!(compute_backoff(init, max, 2), Duration::from_millis(200));
        assert_eq!(compute_backoff(init, max, 3), Duration::from_millis(400));
        assert_eq!(compute_backoff(init, max, 4), Duration::from_millis(500));
        assert_eq!(compute_backoff(init, max, 100), Duration::from_millis(500));
    }

    #[tokio::test]
    async fn daemon_supervises_services_reports_status_and_stops_cleanly_without_touching_detached_processes()
     {
        let (_tmp, daemon_dir) = make_private_daemon_dir();
        let detached_pid_file = daemon_dir.join("detached.pid");

        // Script spawns a detached background process (simulating an independent sandbox)
        // in its own session, writes its PID, then sleeps as the supervised control-plane service.
        let svc_script = write_executable_script(
            &daemon_dir,
            "svc.sh",
            &format!(
                "#!/bin/sh\n\
                 /usr/bin/python3 -c 'import os, subprocess, sys; p = subprocess.Popen([\"/bin/sleep\", \"30\"], start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); open(sys.argv[1], \"w\").write(str(p.pid))' \"{}\"\n\
                 exec /bin/sleep 30\n",
                detached_pid_file.display()
            ),
        );

        let manifest = Manifest {
            services: vec![ServiceSpec {
                name: "dispatcher".to_owned(),
                command: svc_script.to_string_lossy().into_owned(),
                args: vec![],
                env: BTreeMap::new(),
                working_dir: None,
                version: "1.0.0".to_owned(),
                health: None,
            }],
        };
        manifest
            .save_atomic(&daemon_dir.join(MANIFEST_FILE))
            .unwrap();

        let ready = Arc::new(Notify::new());
        let daemon_handle = tokio::spawn(serve_daemon(
            daemon_dir.clone(),
            test_config(),
            Some(Arc::clone(&ready)),
        ));
        ready.notified().await;

        let sock = daemon_dir.join(SOCKET_FILE);
        let sock_meta = fs::symlink_metadata(&sock).unwrap();
        assert_eq!(sock_meta.mode() & 0o777, 0o600);

        // Wait for detached process PID file to be written.
        let deadline = Instant::now() + Duration::from_secs(3);
        let detached_pid: i32 = loop {
            if let Ok(contents) = fs::read_to_string(&detached_pid_file)
                && let Ok(pid) = contents.trim().parse::<i32>()
            {
                break pid;
            }
            assert!(Instant::now() < deadline, "detached PID file never written");
            sleep(Duration::from_millis(25)).await;
        };
        assert!(pid_alive(detached_pid));

        // GET /v1/status
        let (code, body) = send_control_request(&sock, "GET", "/v1/status", None).await;
        assert_eq!(code, 200);
        let status: DaemonStatus = serde_json::from_slice(&body).unwrap();
        assert_eq!(status.state, "running");
        assert_eq!(status.services.len(), 1);
        assert_eq!(status.services[0].name, "dispatcher");
        assert_eq!(status.services[0].version, "1.0.0");
        assert_eq!(status.services[0].state, ServiceState::Running);
        assert_eq!(status.services[0].health, HealthStatus::Healthy);
        assert_eq!(status.services[0].restart_count, 0);
        let supervised_pid = status.services[0].pid.unwrap() as i32;
        assert!(pid_alive(supervised_pid));

        // POST /v1/stop
        let (code, body) = send_control_request(&sock, "POST", "/v1/stop", None).await;
        assert_eq!(code, 200);
        let stop_resp: StopResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(stop_resp.status, "stopping");
        assert_eq!(stop_resp.stopped_services, vec!["dispatcher".to_owned()]);

        daemon_handle.await.unwrap().unwrap();
        assert!(!sock.exists());

        // Supervised service must be gone, detached sandbox process must still be alive.
        assert!(!pid_alive(supervised_pid));
        assert!(
            pid_alive(detached_pid),
            "detached process must not be killed by POST /v1/stop"
        );

        // Clean up detached test process.
        #[allow(unsafe_code)]
        // SAFETY: `detached_pid` is the PID of the test-spawned detached helper process.
        unsafe {
            libc::kill(detached_pid, libc::SIGKILL);
        }
    }

    #[tokio::test]
    async fn daemon_restarts_crashed_service_with_backoff() {
        let (_tmp, daemon_dir) = make_private_daemon_dir();
        let counter_file = daemon_dir.join("starts.txt");
        let crash_script = write_executable_script(
            &daemon_dir,
            "crasher.sh",
            &format!(
                "#!/bin/sh\n\
                 echo x >> \"{}\"\n\
                 count=$(wc -l < \"{}\")\n\
                 if [ \"$count\" -lt 3 ]; then\n\
                   exit 1\n\
                 fi\n\
                 exec /bin/sleep 30\n",
                counter_file.display(),
                counter_file.display(),
            ),
        );

        let manifest = Manifest {
            services: vec![ServiceSpec {
                name: "broker".to_owned(),
                command: crash_script.to_string_lossy().into_owned(),
                args: vec![],
                env: BTreeMap::new(),
                working_dir: None,
                version: "0.1.0".to_owned(),
                health: None,
            }],
        };
        manifest
            .save_atomic(&daemon_dir.join(MANIFEST_FILE))
            .unwrap();

        let ready = Arc::new(Notify::new());
        let daemon_handle = tokio::spawn(serve_daemon(
            daemon_dir.clone(),
            test_config(),
            Some(Arc::clone(&ready)),
        ));
        ready.notified().await;

        let sock = daemon_dir.join(SOCKET_FILE);
        let deadline = Instant::now() + Duration::from_secs(5);
        let final_status = loop {
            let (code, body) = send_control_request(&sock, "GET", "/v1/status", None).await;
            assert_eq!(code, 200);
            let status: DaemonStatus = serde_json::from_slice(&body).unwrap();
            let svc = &status.services[0];
            if svc.restart_count >= 2 && svc.state == ServiceState::Running && svc.pid.is_some() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "service did not recover after crashes: {svc:?}"
            );
            sleep(Duration::from_millis(30)).await;
        };

        assert_eq!(final_status.services[0].restart_count, 2);
        assert_eq!(final_status.services[0].health, HealthStatus::Healthy);

        let (code, _) = send_control_request(&sock, "POST", "/v1/stop", None).await;
        assert_eq!(code, 200);
        daemon_handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn daemon_upgrades_healthy_service_and_rolls_back_on_failed_healthcheck() {
        let (_tmp, daemon_dir) = make_private_daemon_dir();
        let port = reserve_loopback_port();

        // Simple Python HTTP health server taking <port> <status_code>.
        let http_server_script = write_executable_script(
            &daemon_dir,
            "http_svc.py",
            r#"#!/usr/bin/env python3
import http.server, socketserver, sys
port = int(sys.argv[1])
code = int(sys.argv[2])
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(code)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, format, *args):
        pass
socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(("127.0.0.1", port), Handler) as httpd:
    httpd.serve_forever()
"#,
        );

        let health = HealthCheck::Http {
            url: format!("http://127.0.0.1:{port}/health"),
            expected_status: Some(200),
        };

        let manifest = Manifest {
            services: vec![ServiceSpec {
                name: "provisioner".to_owned(),
                command: "/usr/bin/python3".to_owned(),
                args: vec![
                    http_server_script.to_string_lossy().into_owned(),
                    port.to_string(),
                    "200".to_owned(),
                ],
                env: BTreeMap::new(),
                working_dir: None,
                version: "1.0.0".to_owned(),
                health: Some(health.clone()),
            }],
        };
        manifest
            .save_atomic(&daemon_dir.join(MANIFEST_FILE))
            .unwrap();

        let ready = Arc::new(Notify::new());
        let daemon_handle = tokio::spawn(serve_daemon(
            daemon_dir.clone(),
            test_config(),
            Some(Arc::clone(&ready)),
        ));
        ready.notified().await;

        let sock = daemon_dir.join(SOCKET_FILE);
        // Wait for v1.0.0 to become healthy.
        let deadline = Instant::now() + Duration::from_secs(5);
        let initial_pid = loop {
            let (code, body) = send_control_request(&sock, "GET", "/v1/status", None).await;
            assert_eq!(code, 200);
            let status: DaemonStatus = serde_json::from_slice(&body).unwrap();
            if status.services[0].health == HealthStatus::Healthy {
                break status.services[0].pid.unwrap();
            }
            assert!(Instant::now() < deadline, "v1.0.0 never became healthy");
            sleep(Duration::from_millis(30)).await;
        };

        // 1. Healthy upgrade to v2.0.0.
        let upgrade_ok = UpgradeRequest {
            name: "provisioner".to_owned(),
            command: None,
            args: Some(vec![
                http_server_script.to_string_lossy().into_owned(),
                port.to_string(),
                "200".to_owned(),
            ]),
            env: None,
            working_dir: None,
            version: "2.0.0".to_owned(),
            health: None,
            timeout_ms: Some(3000),
        };
        let (code, body) = send_control_request(
            &sock,
            "POST",
            "/v1/upgrade",
            Some(&serde_json::to_vec(&upgrade_ok).unwrap()),
        )
        .await;
        assert_eq!(
            code,
            200,
            "upgrade response: {}",
            String::from_utf8_lossy(&body)
        );
        let resp: UpgradeResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(resp.status, "upgraded");
        assert_eq!(resp.version, "2.0.0");
        assert_ne!(resp.pid.unwrap(), initial_pid);

        // Verify manifest persisted v2.0.0.
        let saved = Manifest::load(&daemon_dir.join(MANIFEST_FILE)).unwrap();
        assert_eq!(saved.services[0].version, "2.0.0");

        // 2. Bad upgrade to v3.0.0 (returns HTTP 500 on /health) -> must roll back to v2.0.0.
        let upgrade_bad = UpgradeRequest {
            name: "provisioner".to_owned(),
            command: None,
            args: Some(vec![
                http_server_script.to_string_lossy().into_owned(),
                port.to_string(),
                "500".to_owned(),
            ]),
            env: None,
            working_dir: None,
            version: "3.0.0".to_owned(),
            health: None,
            timeout_ms: Some(600),
        };
        let (code, body) = send_control_request(
            &sock,
            "POST",
            "/v1/upgrade",
            Some(&serde_json::to_vec(&upgrade_bad).unwrap()),
        )
        .await;
        assert_eq!(
            code,
            502,
            "rollback response: {}",
            String::from_utf8_lossy(&body)
        );
        let resp: UpgradeResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(resp.status, "rolled_back");
        assert_eq!(resp.version, "2.0.0");
        assert!(resp.pid.is_some());
        assert!(resp.error.is_some());

        // Verify service is healthy again on v2.0.0.
        let (code, body) = send_control_request(&sock, "GET", "/v1/status", None).await;
        assert_eq!(code, 200);
        let status: DaemonStatus = serde_json::from_slice(&body).unwrap();
        assert_eq!(status.services[0].version, "2.0.0");
        assert_eq!(status.services[0].state, ServiceState::Running);
        assert_eq!(status.services[0].health, HealthStatus::Healthy);

        // Verify manifest still has v2.0.0.
        let saved = Manifest::load(&daemon_dir.join(MANIFEST_FILE)).unwrap();
        assert_eq!(saved.services[0].version, "2.0.0");

        let (code, _) = send_control_request(&sock, "POST", "/v1/stop", None).await;
        assert_eq!(code, 200);
        daemon_handle.await.unwrap().unwrap();
    }

    #[test]
    fn generates_valid_launchd_plist_and_systemd_unit_in_tempdir() {
        let tmp = tempfile::tempdir().unwrap();
        let ap_bin = Path::new("/usr/local/bin/ap");
        let home = Path::new("/Users/operator/.agent-plane-appliance");

        let plist_path = write_launchd_plist(tmp.path(), ap_bin, home).unwrap();
        assert_eq!(plist_path.file_name().unwrap(), LAUNCHD_PLIST_NAME);
        let plist = fs::read_to_string(&plist_path).unwrap();
        assert!(plist.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(plist.contains("<string>dev.agent-plane.daemon</string>"));
        assert!(plist.contains("<string>/usr/local/bin/ap</string>"));
        assert!(plist.contains("<string>--home</string>"));
        assert!(plist.contains("<string>/Users/operator/.agent-plane-appliance</string>"));
        assert!(plist.contains("<string>daemon</string>"));
        assert!(plist.contains("<key>KeepAlive</key>"));
        assert_eq!(fs::metadata(&plist_path).unwrap().mode() & 0o777, 0o600);

        let unit_path = write_systemd_unit(tmp.path(), ap_bin, home).unwrap();
        assert_eq!(unit_path.file_name().unwrap(), SYSTEMD_UNIT_NAME);
        let unit = fs::read_to_string(&unit_path).unwrap();
        assert!(unit.contains("[Unit]"));
        assert!(unit.contains("[Service]"));
        assert!(unit.contains(
            "ExecStart=\"/usr/local/bin/ap\" --home \"/Users/operator/.agent-plane-appliance\" daemon"
        ));
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("[Install]"));
        assert!(unit.contains("WantedBy=default.target"));
        assert_eq!(fs::metadata(&unit_path).unwrap().mode() & 0o777, 0o600);

        // Reject relative paths and control characters.
        assert!(render_launchd_plist(Path::new("bin/ap"), home).is_err());
        assert!(render_systemd_unit(ap_bin, Path::new("relative/home")).is_err());
        assert!(render_systemd_unit(Path::new("/bin/ap\nevil"), home).is_err());
    }

    #[tokio::test]
    async fn daemon_supports_unix_socket_healthcheck_and_rolls_back_crashing_upgrade() {
        let (_tmp, daemon_dir) = make_private_daemon_dir();
        let svc_sock = daemon_dir.join("s.sock");

        let unix_http_script = write_executable_script(
            &daemon_dir,
            "unix_svc.py",
            r#"#!/usr/bin/env python3
import os, socket, sys
sock_path = sys.argv[1]
if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(8)
while True:
    conn, _ = srv.accept()
    conn.recv(1024)
    conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
    conn.close()
"#,
        );

        let manifest = Manifest {
            services: vec![ServiceSpec {
                name: "model".to_owned(),
                command: "/usr/bin/python3".to_owned(),
                args: vec![
                    unix_http_script.to_string_lossy().into_owned(),
                    svc_sock.to_string_lossy().into_owned(),
                ],
                env: BTreeMap::new(),
                working_dir: None,
                version: "1.0.0".to_owned(),
                health: Some(HealthCheck::UnixHttp {
                    socket: svc_sock.clone(),
                    path: "/health".to_owned(),
                    expected_status: Some(204),
                }),
            }],
        };
        manifest
            .save_atomic(&daemon_dir.join(MANIFEST_FILE))
            .unwrap();

        let ready = Arc::new(Notify::new());
        let daemon_handle = tokio::spawn(serve_daemon(
            daemon_dir.clone(),
            test_config(),
            Some(Arc::clone(&ready)),
        ));
        ready.notified().await;

        let sock = daemon_dir.join(SOCKET_FILE);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let (code, body) = send_control_request(&sock, "GET", "/v1/status", None).await;
            assert_eq!(code, 200);
            let status: DaemonStatus = serde_json::from_slice(&body).unwrap();
            if status.services[0].health == HealthStatus::Healthy {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "unix_http service never became healthy"
            );
            sleep(Duration::from_millis(30)).await;
        }

        // Attempt upgrade to a crashing command -> immediate failure & rollback to v1.0.0.
        let crash_upgrade = UpgradeRequest {
            name: "model".to_owned(),
            command: Some("/bin/sh".to_owned()),
            args: Some(vec!["-c".to_owned(), "exit 42".to_owned()]),
            env: None,
            working_dir: None,
            version: "2.0.0-broken".to_owned(),
            health: None,
            timeout_ms: Some(2000),
        };
        let (code, body) = send_control_request(
            &sock,
            "POST",
            "/v1/upgrade",
            Some(&serde_json::to_vec(&crash_upgrade).unwrap()),
        )
        .await;
        assert_eq!(code, 502);
        let resp: UpgradeResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(resp.status, "rolled_back");
        assert_eq!(resp.version, "1.0.0");

        // Unknown service returns 404.
        let unknown_upgrade = UpgradeRequest {
            name: "nonexistent".to_owned(),
            command: None,
            args: None,
            env: None,
            working_dir: None,
            version: "2.0.0".to_owned(),
            health: None,
            timeout_ms: None,
        };
        let (code, _) = send_control_request(
            &sock,
            "POST",
            "/v1/upgrade",
            Some(&serde_json::to_vec(&unknown_upgrade).unwrap()),
        )
        .await;
        assert_eq!(code, 404);

        let (code, _) = send_control_request(&sock, "POST", "/v1/stop", None).await;
        assert_eq!(code, 200);
        daemon_handle.await.unwrap().unwrap();
    }
}
