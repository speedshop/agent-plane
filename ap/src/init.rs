use crate::daemon::{
    self, DAEMON_DIR, HealthStatus, MANIFEST_FILE, Manifest, SOCKET_FILE, ServiceSpec,
    ServiceState, UpgradeRequest,
};
use crate::write_atomic_file;
use anyhow::{Context, Result, bail, ensure};
use ed25519_dalek::{
    SigningKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, KeypairBytes},
};
use serde::{Deserialize, Serialize};
use std::{
    env,
    fs::{self, File},
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use uuid::Uuid;

const OPERATOR_PRIVATE_KEY: &str = "operator-private.pem";
const OPERATOR_PUBLIC_KEY: &str = "operator.pem";
const OPERATOR_TOKEN: &str = "operator.token";
const CLIENT_CONFIG_FILE: &str = "client.json";
const CATALOG_DIR: &str = "catalog";
pub const NETWORK_FILE: &str = "network.json";
const DEFAULT_SINGLE_MACHINE_BIND: &str = "127.0.0.1";
const DEFAULT_LOCAL_DISPATCHER_PORT: u16 = 4040;
const DEFAULT_LOCAL_BROKER_PORT: u16 = 4060;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SingleMachineNetworkConfig {
    pub topology: String,
    pub client_bind: String,
    pub operator_bind: String,
    pub internal_bind: String,
    pub network_scope: String,
}

const CANONICAL_SERVICE_ORDER: &[&str] = &[
    "broker",
    "provisioner",
    "dispatcher",
    "model-gateway",
    "mcp-gateway",
    "ap-runtime",
];

const STARTER_PROJECTS_YML: &str = r#"default_template: default

project_rules:
  - owner: "*"
    visibility: public
    compartment: oss
    inference_policy: unrestricted
    default_template: default

projects:
  - name: scratch
    title: Scratch
    compartment: personal
    inference_policy: unrestricted
    repositories: []
    default_template: default
    pinned: true
"#;

const STARTER_DEFAULT_TEMPLATE_YML: &str = r#"name: default
scope: reusable
description: Starter template for single-machine agent-plane installations

harnesses: [pi, claude, codex, agy]
inference:
  routes: [claude]
  default: {model: claude-opus-5-5, thinking: medium}
  models: ["*"]
  policy: unrestricted

grants:
  sandbox:
    granted: {cpu: 1, memory: 2GiB, surfaces: [local]}
"#;

#[derive(Debug, Default)]
pub struct InitOptions {
    pub skip_download: bool,
    pub bundle: Option<PathBuf>,
    pub no_register: bool,
    pub bind: Option<String>,
}

#[derive(Debug, Default)]
pub struct UpgradeOptions {
    pub bundle: Option<PathBuf>,
    pub manifest: Option<PathBuf>,
    pub service: Option<String>,
    pub timeout_ms: Option<u64>,
}

pub fn run_init(home: &Path, uid: u32, opts: InitOptions) -> Result<()> {
    let bind_raw = opts
        .bind
        .as_deref()
        .unwrap_or(DEFAULT_SINGLE_MACHINE_BIND);
    let (bind_ip, network_scope) = validate_single_machine_bind(bind_raw)?;
    let bind_str = bind_ip.to_string();

    if opts.bundle.is_none() && !opts.skip_download {
        let existing_manifest = home.join(DAEMON_DIR).join(MANIFEST_FILE);
        let has_existing_services = existing_manifest
            .try_exists()
            .unwrap_or(false)
            && Manifest::load(&existing_manifest)
                .map(|m| !m.services.is_empty())
                .unwrap_or(false);
        ensure!(
            has_existing_services,
            "no agent-plane control-plane release bundle is configured for automatic download; \
             pass --bundle <DIR> with a local release bundle (containing services.json), \
             or pass --skip-download to initialize the home directory, catalog, and client config without control-plane services"
        );
    }

    let mut bundle_manifest = if let Some(bundle) = &opts.bundle {
        ensure!(
            bundle.is_dir(),
            "release bundle directory not found: {}",
            bundle.display()
        );
        let manifest_path = bundle.join(MANIFEST_FILE);
        ensure!(
            manifest_path.try_exists()?,
            "release bundle at {} is missing {}",
            bundle.display(),
            MANIFEST_FILE
        );
        let manifest = Manifest::load(&manifest_path)?;
        validate_manifest_bindings(&manifest)?;
        Some(manifest)
    } else {
        None
    };

    let git_bin = if !home.join(CATALOG_DIR).join(".git").try_exists().unwrap_or(false) {
        Some(find_git_on_path()?)
    } else {
        None
    };

    let home = crate::private_home(home, uid, true)?;
    ensure_operator_keypair(&home)?;
    ensure_operator_token(&home)?;
    let catalog_dir = ensure_starter_catalog(&home, uid, git_bin.as_deref())?;
    let client_path = ensure_single_machine_client_config(&home, bind_ip)?;

    if opts.bundle.is_none() && !opts.skip_download && !home.join("runtime").try_exists()? {
        install_pinned_runtime(&home)?;
    }

    if let Some(warning) = crate::install::kvm_warning() {
        eprintln!("{warning}");
    }

    if let Some(manifest) = bundle_manifest.as_mut() {
        apply_network_bindings(manifest, &bind_str);
        validate_manifest_bindings(manifest)?;
    }

    let daemon_dir = crate::ensure_private_dir(&home.join(DAEMON_DIR), uid)?;
    let _logs_dir = crate::ensure_private_dir(&daemon_dir.join("logs"), uid)?;
    let network_config = SingleMachineNetworkConfig {
        topology: "single-machine".to_owned(),
        client_bind: bind_str.clone(),
        operator_bind: bind_str.clone(),
        internal_bind: DEFAULT_SINGLE_MACHINE_BIND.to_owned(),
        network_scope: network_scope.to_owned(),
    };
    let network_path = daemon_dir.join(NETWORK_FILE);
    write_atomic_file(
        &network_path,
        &serde_json::to_vec_pretty(&network_config)?,
        0o600,
    )?;

    let manifest_path = daemon_dir.join(MANIFEST_FILE);
    if let Some(manifest) = bundle_manifest {
        manifest.save_atomic(&manifest_path)?;
    } else if !manifest_path.try_exists()? {
        Manifest {
            services: Vec::new(),
        }
        .save_atomic(&manifest_path)?;
    }

    let ap_bin = env::current_exe()
        .context("resolving ap executable path")?
        .canonicalize()
        .context("canonicalizing ap executable path")?;
    let unit_path = write_os_service_unit(&daemon_dir, &ap_bin, &home)?;
    if !opts.no_register {
        register_os_service_unit(&ap_bin, &home, uid)?;
    }

    println!("initialized agent-plane home at {}", home.display());
    println!("client: {}", client_path.display());
    println!("catalog: {}", catalog_dir.display());
    println!("manifest: {}", manifest_path.display());
    println!("network: {} ({network_scope})", bind_str);
    println!("service unit: {}", unit_path.display());
    Ok(())
}

pub fn run_upgrade(home: &Path, uid: u32, opts: UpgradeOptions) -> Result<()> {
    let home = crate::private_home(home, uid, false)?;
    let socket = home.join(DAEMON_DIR).join(SOCKET_FILE);
    ensure!(
        socket.try_exists()?,
        "ap daemon is not running (missing {}); start ap daemon first",
        socket.display()
    );

    let mut requests = if let Some(manifest_path) = &opts.manifest {
        load_upgrade_requests_from_file(manifest_path)?
    } else if let Some(bundle_dir) = &opts.bundle {
        load_upgrade_requests_from_bundle(bundle_dir, &socket)?
    } else {
        unreachable!("validated by UpgradeOptions::parse")
    };

    if let Some(service_name) = &opts.service {
        requests.retain(|req| req.name == *service_name);
        ensure!(
            !requests.is_empty(),
            "service {service_name:?} not found in upgrade source"
        );
    }
    ensure!(!requests.is_empty(), "no services found to upgrade");

    if let Some(timeout_ms) = opts.timeout_ms {
        for req in &mut requests {
            req.timeout_ms = Some(timeout_ms);
        }
    }

    for req in &requests {
        validate_upgrade_request_bindings(req)?;
    }

    let mut upgraded_names = Vec::with_capacity(requests.len());
    for req in &requests {
        let read_timeout =
            Duration::from_millis(req.timeout_ms.unwrap_or(30_000)) + Duration::from_secs(30);
        let (code, resp) = daemon::send_upgrade(&socket, req, read_timeout)?;
        if code == 200 && resp.status == "upgraded" {
            println!(
                "upgraded {} -> {} (pid {})",
                resp.service,
                resp.version,
                resp.pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "none".to_owned())
            );
            upgraded_names.push(resp.service);
        } else if resp.status == "rolled_back" {
            bail!(
                "upgrade of service {} failed health check and was automatically rolled back to version {}: {}",
                resp.service,
                resp.version,
                resp.error.as_deref().unwrap_or("unknown error")
            );
        } else {
            bail!(
                "upgrade of service {} failed (HTTP {}, status {}): {}",
                resp.service,
                code,
                resp.status,
                resp.error.as_deref().unwrap_or("unknown error")
            );
        }
    }

    let status = daemon::fetch_status(&socket)?;
    for name in &upgraded_names {
        let svc = status
            .services
            .iter()
            .find(|s| s.name == *name)
            .with_context(|| format!("upgraded service {name} missing from daemon status"))?;
        ensure!(
            svc.state == ServiceState::Running && svc.health == HealthStatus::Healthy,
            "service {} is not healthy after upgrade (state: {:?}, health: {:?})",
            svc.name,
            svc.state,
            svc.health
        );
    }

    println!("upgrade complete ({} service(s))", upgraded_names.len());
    Ok(())
}

pub fn is_daemon_home(home: &Path) -> Result<bool> {
    if home.join("cluster").try_exists()? {
        return Ok(false);
    }
    let daemon_dir = home.join(DAEMON_DIR);
    Ok(daemon_dir.join(MANIFEST_FILE).try_exists()?
        || daemon_dir.join(SOCKET_FILE).try_exists()?)
}

pub fn is_daemon_running(home: &Path) -> bool {
    let socket = home.join(DAEMON_DIR).join(SOCKET_FILE);
    socket.exists() && daemon::fetch_status(&socket).is_ok()
}

pub fn run_daemon_start(home: &Path, uid: u32) -> Result<()> {
    let daemon_dir = crate::ensure_private_dir(&home.join(DAEMON_DIR), uid)?;
    let logs_dir = crate::ensure_private_dir(&daemon_dir.join("logs"), uid)?;
    let socket = daemon_dir.join(SOCKET_FILE);
    if socket.try_exists()?
        && let Ok(status) = daemon::fetch_status(&socket)
    {
        println!(
            "daemon already running (pid={} state={})",
            status.daemon_pid, status.state
        );
        return Ok(());
    }

    let ap_bin = env::current_exe()
        .context("resolving ap executable path")?
        .canonicalize()
        .context("canonicalizing ap executable path")?;
    let log_path = logs_dir.join("daemon.log");
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("opening {}", log_path.display()))?;
    let stderr_file = log_file.try_clone()?;

    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new(&ap_bin);
    cmd.args(["--home"])
        .arg(home)
        .arg("daemon")
        .stdin(std::process::Stdio::null())
        .stdout(log_file)
        .stderr(stderr_file)
        .process_group(0);
    let mut child = cmd.spawn().context("spawning ap daemon")?;

    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if let Some(exit) = child.try_wait()? {
            let log_tail = fs::read_to_string(&log_path).unwrap_or_default();
            bail!(
                "ap daemon exited early with {exit}: {}",
                log_tail.trim()
            );
        }
        if socket.try_exists()?
            && let Ok(status) = daemon::fetch_status(&socket)
        {
            println!(
                "daemon started (pid={} state={})",
                status.daemon_pid, status.state
            );
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    bail!(
        "timed out waiting for ap daemon socket at {} (see {})",
        socket.display(),
        log_path.display()
    );
}

pub fn run_daemon_status(home: &Path) -> Result<()> {
    let socket = home.join(DAEMON_DIR).join(SOCKET_FILE);
    if !socket.try_exists()? {
        println!("daemon state=stopped (not running; run `ap start` to start it)");
        return Ok(());
    }
    let status = match daemon::fetch_status(&socket) {
        Ok(status) => status,
        Err(_) => {
            println!("daemon state=stopped (not running; run `ap start` to start it)");
            return Ok(());
        }
    };
    println!("daemon pid={} state={}", status.daemon_pid, status.state);
    for svc in &status.services {
        println!(
            "  {} state={:?} health={:?} version={} pid={} restarts={}",
            svc.name,
            svc.state,
            svc.health,
            svc.version,
            svc.pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".to_owned()),
            svc.restart_count
        );
    }
    Ok(())
}

pub fn run_daemon_stop(home: &Path) -> Result<()> {
    let socket = home.join(DAEMON_DIR).join(SOCKET_FILE);
    if !socket.try_exists()? {
        println!("daemon already stopped");
        return Ok(());
    }
    match daemon::send_stop(&socket) {
        Ok(resp) => {
            println!(
                "daemon {} (stopped {} service(s))",
                resp.status,
                resp.stopped_services.len()
            );
            Ok(())
        }
        Err(_) => {
            println!("daemon already stopped");
            Ok(())
        }
    }
}

fn ensure_single_machine_client_config(home: &Path, bind_ip: IpAddr) -> Result<PathBuf> {
    let client_path = home.join(CLIENT_CONFIG_FILE);
    if client_path.try_exists()? {
        return Ok(client_path);
    }
    let loopback_host = match bind_ip {
        IpAddr::V6(v6) if v6.is_loopback() => "[::1]",
        _ => DEFAULT_SINGLE_MACHINE_BIND,
    };
    let config = serde_json::json!({
        "dispatcher_url": format!("http://{loopback_host}:{DEFAULT_LOCAL_DISPATCHER_PORT}"),
        "broker_url": format!("http://{loopback_host}:{DEFAULT_LOCAL_BROKER_PORT}"),
        "broker_id": "local-broker",
        "project": "scratch",
        "compartment": "personal",
        "policy_revision": "HEAD",
        "repository": "scratch",
    });
    write_atomic_file(&client_path, &serde_json::to_vec_pretty(&config)?, 0o600)?;
    Ok(client_path)
}

fn ensure_operator_keypair(home: &Path) -> Result<()> {
    let private_path = home.join(OPERATOR_PRIVATE_KEY);
    let public_path = home.join(OPERATOR_PUBLIC_KEY);
    if private_path.try_exists()? {
        if !public_path.try_exists()? {
            let pem = fs::read_to_string(&private_path)
                .with_context(|| format!("reading {}", private_path.display()))?;
            let signing = SigningKey::from_pkcs8_pem(pem.trim())
                .map_err(|_| anyhow::anyhow!("existing operator-private.pem is invalid"))?;
            let public_pem = signing
                .verifying_key()
                .to_public_key_pem(Default::default())?;
            write_atomic_file(&public_path, public_pem.as_bytes(), 0o600)?;
        }
        return Ok(());
    }

    let mut seed = [0u8; 32];
    File::open("/dev/urandom")
        .context("opening /dev/urandom")?
        .read_exact(&mut seed)
        .context("reading random seed for Ed25519 keypair")?;
    let signing = SigningKey::from_bytes(&seed);
    let mut pair = KeypairBytes::from(&signing);
    pair.public_key = None;
    let private_pem = pair.to_pkcs8_pem(Default::default())?;
    let public_pem = signing
        .verifying_key()
        .to_public_key_pem(Default::default())?;

    write_atomic_file(&private_path, private_pem.as_bytes(), 0o600)?;
    write_atomic_file(&public_path, public_pem.as_bytes(), 0o600)?;
    Ok(())
}

fn ensure_operator_token(home: &Path) -> Result<()> {
    let token_path = home.join(OPERATOR_TOKEN);
    if token_path.try_exists()? {
        return Ok(());
    }
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    write_atomic_file(&token_path, token.as_bytes(), 0o600)?;
    Ok(())
}

fn find_git_on_path() -> Result<PathBuf> {
    let path_var = env::var_os("PATH").unwrap_or_default();
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join("git");
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    bail!("git is required on PATH to initialize the starter template catalog; install git and re-run `ap init`");
}

fn ensure_starter_catalog(home: &Path, uid: u32, git_bin: Option<&Path>) -> Result<PathBuf> {
    let catalog_dir = crate::ensure_private_dir(&home.join(CATALOG_DIR), uid)?;
    let templates_dir = crate::ensure_private_dir(&catalog_dir.join("templates"), uid)?;
    let projects_path = catalog_dir.join("projects.yml");
    let default_template_path = templates_dir.join("default.yml");

    if !projects_path.try_exists()? {
        write_atomic_file(&projects_path, STARTER_PROJECTS_YML.as_bytes(), 0o600)?;
    }
    if !default_template_path.try_exists()? {
        write_atomic_file(
            &default_template_path,
            STARTER_DEFAULT_TEMPLATE_YML.as_bytes(),
            0o600,
        )?;
    }

    if !catalog_dir.join(".git").try_exists()? {
        let git_path = match git_bin {
            Some(path) => path.to_path_buf(),
            None => find_git_on_path()?,
        };
        let init_status = git_command(&catalog_dir, &git_path)
            .args(["init", "-b", "main"])
            .output()
            .context("running git init for starter catalog")?;
        if !init_status.status.success() {
            crate::run(git_command(&catalog_dir, &git_path).arg("init"))?;
        }
        crate::run(git_command(&catalog_dir, &git_path).args([
            "add",
            "projects.yml",
            "templates/default.yml",
        ]))?;
        crate::run(git_command(&catalog_dir, &git_path).args([
            "commit",
            "-m",
            "Initialize starter template catalog",
        ]))?;
    }
    Ok(catalog_dir)
}

fn git_command(dir: &Path, git_bin: &Path) -> Command {
    let mut cmd = Command::new(git_bin);
    cmd.current_dir(dir)
        .env_clear()
        .env(
            "PATH",
            "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin:/run/current-system/sw/bin",
        )
        .env("HOME", dir)
        .env("LC_ALL", "C")
        .env("GIT_AUTHOR_NAME", "agent-plane")
        .env("GIT_AUTHOR_EMAIL", "operator@agent-plane.local")
        .env("GIT_COMMITTER_NAME", "agent-plane")
        .env("GIT_COMMITTER_EMAIL", "operator@agent-plane.local");
    cmd
}

fn install_pinned_runtime(home: &Path) -> Result<()> {
    let staging = tempfile::Builder::new()
        .prefix(".runtime-init-")
        .tempdir_in(home)?;
    let stage = staging.path();
    fs::create_dir(stage.join("tmp"))?;
    crate::install::Release::host()?.install_runtime(stage)?;
    fs::rename(stage.join("runtime"), home.join("runtime"))?;
    Ok(())
}

fn write_os_service_unit(daemon_dir: &Path, ap_bin: &Path, home: &Path) -> Result<PathBuf> {
    if cfg!(target_os = "macos") {
        daemon::write_launchd_plist(daemon_dir, ap_bin, home)
    } else if cfg!(target_os = "linux") {
        daemon::write_systemd_unit(daemon_dir, ap_bin, home)
    } else {
        bail!("unsupported operating system for ap daemon service unit");
    }
}

fn register_os_service_unit(ap_bin: &Path, home: &Path, uid: u32) -> Result<()> {
    if cfg!(target_os = "macos") {
        let user_home = PathBuf::from(env::var_os("HOME").context("HOME not set")?);
        let agents_dir = user_home.join("Library/LaunchAgents");
        fs::create_dir_all(&agents_dir)?;
        let plist = daemon::write_launchd_plist(&agents_dir, ap_bin, home)?;
        let domain = format!("gui/{uid}");
        let _ = Command::new("launchctl")
            .args(["bootout", &domain])
            .arg(&plist)
            .output();
        crate::run(
            Command::new("launchctl")
                .args(["bootstrap", &domain])
                .arg(&plist),
        )?;
        Ok(())
    } else if cfg!(target_os = "linux") {
        let config_base = match env::var_os("XDG_CONFIG_HOME") {
            Some(xdg) if !xdg.is_empty() => PathBuf::from(xdg),
            _ => PathBuf::from(env::var_os("HOME").context("HOME not set")?).join(".config"),
        };
        let systemd_dir = config_base.join("systemd/user");
        fs::create_dir_all(&systemd_dir)?;
        let _unit = daemon::write_systemd_unit(&systemd_dir, ap_bin, home)?;
        crate::run(Command::new("systemctl").args(["--user", "daemon-reload"]))?;
        crate::run(Command::new("systemctl").args([
            "--user",
            "enable",
            "--now",
            daemon::SYSTEMD_UNIT_NAME,
        ]))?;
        Ok(())
    } else {
        bail!("unsupported operating system for ap daemon registration");
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum UpgradeFileFormat {
    Manifest(Manifest),
    Wrapped { upgrades: Vec<UpgradeRequest> },
    List(Vec<UpgradeRequest>),
}

fn spec_to_upgrade_request(spec: ServiceSpec) -> UpgradeRequest {
    UpgradeRequest {
        name: spec.name,
        command: Some(spec.command),
        args: Some(spec.args),
        env: Some(spec.env),
        working_dir: spec.working_dir,
        version: spec.version,
        health: spec.health,
        timeout_ms: None,
    }
}

fn load_upgrade_requests_from_file(path: &Path) -> Result<Vec<UpgradeRequest>> {
    let bytes =
        fs::read(path).with_context(|| format!("reading upgrade manifest {}", path.display()))?;
    let parsed: UpgradeFileFormat = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing upgrade manifest {}", path.display()))?;
    match parsed {
        UpgradeFileFormat::Manifest(manifest) => {
            manifest.validate()?;
            Ok(manifest
                .services
                .into_iter()
                .map(spec_to_upgrade_request)
                .collect())
        }
        UpgradeFileFormat::Wrapped { upgrades } => Ok(upgrades),
        UpgradeFileFormat::List(upgrades) => Ok(upgrades),
    }
}

fn load_upgrade_requests_from_bundle(
    bundle_dir: &Path,
    socket: &Path,
) -> Result<Vec<UpgradeRequest>> {
    ensure!(
        bundle_dir.is_dir(),
        "upgrade bundle directory not found: {}",
        bundle_dir.display()
    );
    let services_json = bundle_dir.join(MANIFEST_FILE);
    if services_json.try_exists()? {
        return load_upgrade_requests_from_file(&services_json);
    }
    let upgrade_json = bundle_dir.join("upgrade.json");
    if upgrade_json.try_exists()? {
        return load_upgrade_requests_from_file(&upgrade_json);
    }

    let version = {
        let version_file = bundle_dir.join("VERSION");
        if version_file.try_exists()? {
            fs::read_to_string(&version_file)?.trim().to_owned()
        } else {
            "upgraded".to_owned()
        }
    };

    let status = daemon::fetch_status(socket)?;
    let mut service_names: Vec<String> = status.services.into_iter().map(|s| s.name).collect();
    service_names.sort_by_key(|name| {
        CANONICAL_SERVICE_ORDER
            .iter()
            .position(|known| *known == name)
            .unwrap_or(usize::MAX)
    });

    let mut requests = Vec::new();
    for name in service_names {
        let direct = bundle_dir.join(&name);
        let in_bin = bundle_dir.join("bin").join(&name);
        let candidate = if direct.is_file() {
            Some(direct)
        } else if in_bin.is_file() {
            Some(in_bin)
        } else {
            None
        };
        if let Some(bin) = candidate {
            let bin = bin.canonicalize()?;
            requests.push(UpgradeRequest {
                name,
                command: Some(bin.to_string_lossy().into_owned()),
                args: None,
                env: None,
                working_dir: None,
                version: version.clone(),
                health: None,
                timeout_ms: None,
            });
        }
    }
    Ok(requests)
}

/// Validates that a single-machine listener bind address is either loopback
/// (`127.0.0.0/8`, `::1`), RFC 1918 private (`10.0.0.0/8`, `172.16.0.0/12`,
/// `192.168.0.0/16`), Tailscale/CGNAT tailnet (`100.64.0.0/10`), or IPv6 ULA
/// (`fc00::/7`, including Tailscale `fd7a:115c:a1e0::/48`).
///
/// Explicitly rejects wildcard (`0.0.0.0`, `::`), public internet, link-local,
/// and multicast addresses.
pub fn validate_single_machine_bind(raw: &str) -> Result<(IpAddr, &'static str)> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "--bind requires an IP address");
    let ip: IpAddr = trimmed.parse().with_context(|| {
        format!("--bind must be an IPv4 or IPv6 address (got {trimmed:?})")
    })?;

    if ip.is_unspecified() {
        bail!(
            "refusing to bind listeners to wildcard address {ip} (never 0.0.0.0 or :: on the public internet); use 127.0.0.1 or a private network / tailnet IP"
        );
    }

    if ip.is_loopback() {
        return Ok((ip, "loopback"));
    }

    match ip {
        IpAddr::V4(v4) => {
            if is_tailnet_v4(v4) {
                Ok((ip, "tailnet"))
            } else if v4.is_private() {
                Ok((ip, "private"))
            } else {
                bail!(
                    "refusing to bind listeners to non-private IPv4 address {v4}; single-machine installations must bind to loopback (127.0.0.1), a private RFC 1918 network, or a tailnet address (100.64.0.0/10)"
                );
            }
        }
        IpAddr::V6(v6) => {
            if is_tailnet_v6(v6) {
                Ok((ip, "tailnet"))
            } else if is_ula_v6(v6) {
                Ok((ip, "private"))
            } else {
                bail!(
                    "refusing to bind listeners to non-private IPv6 address {v6}; single-machine installations must bind to ::1 or a private ULA / tailnet address (fc00::/7)"
                );
            }
        }
    }
}

fn is_tailnet_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (64..=127).contains(&b)
}

fn is_ula_v6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn is_tailnet_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0
}

fn is_wildcard_bind_value(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed == "0.0.0.0"
        || trimmed == "::"
        || trimmed == "[::]"
        || trimmed.starts_with("0.0.0.0:")
        || trimmed.starts_with("[::]:")
        || trimmed.contains("://0.0.0.0")
        || trimmed.contains("://[::]")
}

fn validate_env_and_args_bindings(
    service_name: &str,
    env_map: &std::collections::BTreeMap<String, String>,
    args: &[String],
) -> Result<()> {
    for (k, v) in env_map {
        let upper = k.to_ascii_uppercase();
        if (upper.contains("BIND") || upper.contains("LISTEN") || upper == "HOST")
            && is_wildcard_bind_value(v)
        {
            bail!(
                "refusing wildcard bind {k}={v} for service {service_name:?} (never bind to 0.0.0.0 or ::)"
            );
        }
    }
    for arg in args {
        if is_wildcard_bind_value(arg) {
            bail!(
                "refusing wildcard bind argument {arg:?} for service {service_name:?} (never bind to 0.0.0.0 or ::)"
            );
        }
    }
    Ok(())
}

fn validate_manifest_bindings(manifest: &Manifest) -> Result<()> {
    for svc in &manifest.services {
        validate_env_and_args_bindings(&svc.name, &svc.env, &svc.args)?;
    }
    Ok(())
}

fn validate_upgrade_request_bindings(req: &UpgradeRequest) -> Result<()> {
    let empty_env = std::collections::BTreeMap::new();
    let empty_args: Vec<String> = Vec::new();
    validate_env_and_args_bindings(
        &req.name,
        req.env.as_ref().unwrap_or(&empty_env),
        req.args.as_deref().unwrap_or(&empty_args),
    )
}

fn apply_network_bindings(manifest: &mut Manifest, bind_ip: &str) {
    for svc in &mut manifest.services {
        match svc.name.as_str() {
            "dispatcher" => {
                svc.env
                    .entry("DISPATCHER_BIND_HOST".to_owned())
                    .or_insert_with(|| bind_ip.to_owned());
            }
            "broker" => {
                svc.env
                    .entry("BROKER_OPERATOR_BIND_HOST".to_owned())
                    .or_insert_with(|| bind_ip.to_owned());
                svc.env
                    .entry("BROKER_INTERNAL_BIND_HOST".to_owned())
                    .or_insert_with(|| DEFAULT_SINGLE_MACHINE_BIND.to_owned());
            }
            "provisioner" | "model-gateway" | "mcp-gateway" | "ap-runtime" => {
                svc.env
                    .entry("INTERNAL_BIND_HOST".to_owned())
                    .or_insert_with(|| DEFAULT_SINGLE_MACHINE_BIND.to_owned());
            }
            _ => {}
        }
    }
}
