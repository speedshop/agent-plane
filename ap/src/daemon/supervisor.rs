use super::health::{probe_health, read_http_request, wait_for_readiness, write_http_response};
use super::types::{
    DaemonConfig, DaemonStatus, HealthStatus, Manifest, ServiceSpec, ServiceState, ServiceStatus,
    StopResponse, UpgradeRequest, UpgradeResponse,
};
use super::{
    HEALTH_PROBE_TIMEOUT, IO_TIMEOUT, LOCK_FILE, LOGS_DIR, MANIFEST_FILE, SIGNAL_STOP, SOCKET_FILE,
};
use anyhow::{Context, Result, bail};
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions, Permissions, TryLockError},
    io,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::{Mutex, Notify},
    time::{interval, sleep, timeout},
};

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

pub(super) fn compute_backoff(
    initial: Duration,
    max: Duration,
    consecutive_failures: u32,
) -> Duration {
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
    let daemon_dir = crate::ensure_private_dir(&daemon_dir, uid)?;
    let _lock = acquire_daemon_lock(&daemon_dir)?;
    let logs_dir = crate::ensure_private_dir(&daemon_dir.join(LOGS_DIR), uid)?;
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
