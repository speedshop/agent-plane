use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs, io,
    os::unix::fs::PermissionsExt,
    path::{Component, Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::{Child, Command},
    time::sleep,
};

pub const DEFAULT_SETUP_PATH: &str = ".agents/setup";
pub const DEFAULT_RESUME_PATH: &str = ".agents/resume";
pub const DEFAULT_SERVICES_PATH: &str = ".agents/services.yaml";
pub const MAX_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_SERVICES_YAML_BYTES: u64 = 64 * 1024;
const BLOCKED_ENV_KEYS: &[&str] = &[
    "BASH_ENV",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "ENV",
    "IFS",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RestartPolicy {
    #[default]
    Always,
    OnFailure,
    No,
}

impl RestartPolicy {
    fn supervisor_autorestart(self) -> &'static str {
        match self {
            Self::Always => "true",
            Self::OnFailure => "unexpected",
            Self::No => "false",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: String,
    pub command: String,
    pub working_dir: PathBuf,
    pub env: BTreeMap<String, String>,
    pub restart: RestartPolicy,
    pub ready_cmd: Option<String>,
    pub ready_until: Option<String>,
}

/// Returns `true` when setup must run (either there is no warm snapshot commit,
/// no target commit was resolved, or the checked-out commit differs from the
/// snapshot's recorded commit). Returns `false` on an exact commit match.
pub fn should_rerun_setup(snapshot_commit: Option<&str>, target_commit: Option<&str>) -> bool {
    !matches!((snapshot_commit, target_commit), (Some(snap), Some(target)) if !snap.is_empty() && snap == target)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptSource<'a> {
    Repo,
    Catalog(&'a str),
    None,
}

/// Repo-first simple override: if the repository provides the hook script,
/// run ONLY the repository script (never compose both). Otherwise fall back
/// to the catalog-provided script, if any.
pub fn select_script<'a>(
    repo_has_script: bool,
    catalog_script: Option<&'a str>,
) -> ScriptSource<'a> {
    if repo_has_script {
        ScriptSource::Repo
    } else if let Some(script) = catalog_script {
        ScriptSource::Catalog(script)
    } else {
        ScriptSource::None
    }
}

/// POSIX shell snippet executed inside the guest sandbox with cwd `/workspace/repo`,
/// positional `$1` set to the repo-relative hook path (e.g. `.agents/setup` or `.agents/resume`),
/// and the catalog fallback script body piped on stdin.
///
/// Repo-first simple override:
/// - If `$1` exists as a regular file in the repo, drains stdin and runs ONLY `$1`.
/// - Otherwise writes stdin to a temporary file under `/tmp` (never touching `/workspace/repo`),
///   executes it with cwd `/workspace/repo`, removes the temp file on exit, and runs `sync`.
pub fn guest_hook_with_catalog_fallback() -> &'static str {
    r#"if test -f "$1"; then
  cat >/dev/null
  "$1" </dev/null
else
  tmp=$(mktemp /tmp/ap-catalog-script.XXXXXX)
  trap 'rm -f "$tmp"' EXIT
  cat >"$tmp"
  chmod 0700 "$tmp"
  IFS= read -r first_line <"$tmp" || true
  case "$first_line" in
    '#!'*) "$tmp" </dev/null ;;
    *) /bin/sh "$tmp" </dev/null ;;
  esac
fi
sync"#
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptPlan {
    pub setup: Option<PathBuf>,
    pub resume: Option<PathBuf>,
    pub services: Vec<ServiceSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServicesFile {
    services: BTreeMap<String, RawServiceSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServiceSpec {
    command: String,
    #[serde(default)]
    working_dir: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    restart: RestartPolicy,
    #[serde(default)]
    ready_cmd: Option<String>,
    #[serde(default, alias = "until")]
    ready_until: Option<String>,
}

impl ScriptPlan {
    pub fn discover(
        repo_root: &Path,
        setup_override: Option<&str>,
        resume_override: Option<&str>,
    ) -> Result<Self> {
        let root = canonical_repo_root(repo_root)?;
        let setup = match setup_override {
            Some(path) => resolve_script(&root, path, true)?,
            None => resolve_script(&root, DEFAULT_SETUP_PATH, false)?,
        };
        let resume = match resume_override {
            Some(path) => resolve_script(&root, path, true)?,
            None => resolve_script(&root, DEFAULT_RESUME_PATH, false)?,
        };
        let services = parse_services_file(&root, DEFAULT_SERVICES_PATH)?;
        Ok(Self {
            setup,
            resume,
            services,
        })
    }
}

pub fn validate_relative_script_path(candidate: &str) -> Result<&str> {
    let trimmed = candidate.trim();
    ensure!(!trimmed.is_empty(), "script path must not be empty");
    ensure!(
        trimmed == candidate,
        "script path must not have leading or trailing whitespace"
    );
    ensure!(
        !candidate.contains('\0') && !candidate.contains('\n') && !candidate.contains('\r'),
        "script path contains control characters"
    );
    let rel = Path::new(candidate);
    ensure!(!rel.is_absolute(), "script path must be relative: {candidate}");
    for component in rel.components() {
        match component {
            Component::Normal(_) | Component::CurDir => (),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("script path escapes workspace: {candidate}");
            }
        }
    }
    Ok(candidate)
}

pub fn snapshot_setup_command(setup_override: Option<&str>) -> Result<String> {
    match setup_override {
        None => Ok(r#"if test -f .agents/setup; then .agents/setup </dev/null; fi; sync"#.to_owned()),
        Some(path) => {
            let valid = validate_relative_script_path(path)?;
            let quoted = shell_single_quote(valid);
            Ok(format!(
                "test -f {quoted} && test -x {quoted} && {quoted} </dev/null; sync"
            ))
        }
    }
}

pub fn workspace_services_bootstrap() -> &'static str {
    r#"if test -f "$1" && command -v supervisord >/dev/null 2>&1; then
  if test -f /tmp/ap-supervisord.conf; then
    supervisord -c /tmp/ap-supervisord.conf
  fi
fi"#
}

fn canonical_repo_root(repo_root: &Path) -> Result<PathBuf> {
    let root = fs::canonicalize(repo_root)
        .with_context(|| format!("canonicalizing repo root {}", repo_root.display()))?;
    ensure!(root.is_dir(), "repo root is not a directory: {}", root.display());
    Ok(root)
}

fn resolve_confined_path(root: &Path, relative: &str) -> Result<Option<PathBuf>> {
    let valid = validate_relative_script_path(relative)?;
    let joined = root.join(valid);
    match fs::symlink_metadata(&joined) {
        Ok(_) => (),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    }
    let resolved = fs::canonicalize(&joined)
        .with_context(|| format!("resolving workspace path {relative}"))?;
    ensure!(
        resolved.starts_with(root),
        "path escapes workspace root: {relative}"
    );
    Ok(Some(resolved))
}

fn resolve_script(root: &Path, relative: &str, required: bool) -> Result<Option<PathBuf>> {
    let Some(resolved) = resolve_confined_path(root, relative)? else {
        if required {
            bail!("configured script not found: {relative}");
        }
        return Ok(None);
    };
    let meta = fs::metadata(&resolved)?;
    ensure!(meta.is_file(), "script is not a regular file: {relative}");
    ensure!(
        meta.permissions().mode() & 0o111 != 0,
        "script is not executable: {relative}"
    );
    Ok(Some(resolved))
}

fn parse_services_file(root: &Path, relative: &str) -> Result<Vec<ServiceSpec>> {
    let Some(path) = resolve_confined_path(root, relative)? else {
        return Ok(Vec::new());
    };
    let meta = fs::metadata(&path)?;
    ensure!(meta.is_file(), "services file is not a regular file");
    ensure!(
        meta.len() <= MAX_SERVICES_YAML_BYTES,
        "services file exceeds {} bytes",
        MAX_SERVICES_YAML_BYTES
    );
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("reading services file {}", path.display()))?;
    let parsed: ServicesFile =
        serde_yaml_ng::from_str(&raw).context("parsing .agents/services.yaml")?;

    let mut services = Vec::with_capacity(parsed.services.len());
    for (name, spec) in parsed.services {
        validate_service_name(&name)?;
        validate_service_command(&name, &spec.command)?;
        let working_dir = match spec.working_dir.as_deref() {
            Some(dir) => {
                let resolved = resolve_confined_path(root, dir)?
                    .with_context(|| format!("service {name} working_dir does not exist: {dir}"))?;
                ensure!(
                    resolved.is_dir(),
                    "service {name} working_dir is not a directory: {dir}"
                );
                resolved
            }
            None => root.to_path_buf(),
        };
        for (key, value) in &spec.env {
            validate_env_entry(&name, key, value)?;
        }
        services.push(ServiceSpec {
            name,
            command: spec.command,
            working_dir,
            env: spec.env,
            restart: spec.restart,
            ready_cmd: spec.ready_cmd,
            ready_until: spec.ready_until,
        });
    }
    Ok(services)
}

fn validate_service_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= 64,
        "invalid service name length: {name}"
    );
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        anyhow::bail!("invalid service name length: {name}");
    };
    ensure!(
        first.is_ascii_alphanumeric(),
        "service name must start with ASCII alphanumeric: {name}"
    );
    ensure!(
        bytes.all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "service name contains invalid characters: {name}"
    );
    Ok(())
}

fn validate_service_command(name: &str, command: &str) -> Result<()> {
    ensure!(
        !command.trim().is_empty(),
        "service {name} has an empty command"
    );
    ensure!(
        !command.contains('\0') && !command.contains('\n') && !command.contains('\r'),
        "service {name} command contains disallowed control characters"
    );
    Ok(())
}

fn validate_env_entry(service: &str, key: &str, value: &str) -> Result<()> {
    ensure!(
        !key.is_empty() && key.len() <= 128,
        "service {service} has invalid env key length"
    );
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        anyhow::bail!("service {service} has invalid env key length");
    };
    ensure!(
        (first.is_ascii_alphabetic() || first == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "service {service} has invalid env key: {key}"
    );
    ensure!(
        !BLOCKED_ENV_KEYS.contains(&key),
        "service {service} sets disallowed env key: {key}"
    );
    ensure!(
        !value.contains('\0') && !value.contains('\n') && !value.contains('\r'),
        "service {service} env {key} contains disallowed control characters"
    );
    Ok(())
}

pub async fn run_setup(
    repo_root: &Path,
    plan: &ScriptPlan,
    timeout: Duration,
) -> Result<Option<ScriptOutput>> {
    match &plan.setup {
        Some(path) => run_script(repo_root, path, "setup", timeout).await.map(Some),
        None => Ok(None),
    }
}

pub async fn run_resume(
    repo_root: &Path,
    plan: &ScriptPlan,
    timeout: Duration,
) -> Result<Option<ScriptOutput>> {
    match &plan.resume {
        Some(path) => run_script(repo_root, path, "resume", timeout).await.map(Some),
        None => Ok(None),
    }
}

async fn run_script(
    repo_root: &Path,
    script: &Path,
    phase: &str,
    timeout: Duration,
) -> Result<ScriptOutput> {
    ensure!(!timeout.is_zero(), "{phase} timeout must be positive");
    let root = canonical_repo_root(repo_root)?;
    let resolved = fs::canonicalize(script)
        .with_context(|| format!("resolving {phase} script {}", script.display()))?;
    ensure!(
        resolved.starts_with(&root),
        "{phase} script escapes workspace root: {}",
        script.display()
    );
    let meta = fs::metadata(&resolved)?;
    ensure!(
        meta.is_file() && meta.permissions().mode() & 0o111 != 0,
        "{phase} script must be an executable regular file: {}",
        script.display()
    );

    let mut child = spawn_script(&resolved, &root)
        .await
        .with_context(|| format!("spawning {phase} script {}", resolved.display()))?;

    let pgid = child.id().map(|pid| pid as i32);
    let stdout = child.stdout.take().context("missing script stdout")?;
    let stderr = child.stderr.take().context("missing script stderr")?;

    let execution = async {
        let (status, out, err) = tokio::join!(child.wait(), drain_bounded(stdout), drain_bounded(stderr));
        Ok::<_, anyhow::Error>((status?, out?, err?))
    };

    match tokio::time::timeout(timeout, execution).await {
        Ok(result) => {
            let (status, out, err) = result?;
            let exit_code = status.code().unwrap_or(125);
            let output = ScriptOutput {
                exit_code,
                stdout: String::from_utf8_lossy(&out).into_owned(),
                stderr: String::from_utf8_lossy(&err).into_owned(),
            };
            ensure!(
                output.exit_code == 0,
                "{phase} script failed with exit code {}: {}",
                output.exit_code,
                output.stderr.trim()
            );
            Ok(output)
        }
        Err(_) => {
            if let Some(pgid) = pgid {
                #[allow(unsafe_code)]
                // SAFETY: `pgid` is the positive process-group ID of the child we spawned with `process_group(0)`.
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            bail!("{phase} script timed out after {:?}", timeout);
        }
    }
}

async fn spawn_script(resolved: &Path, root: &Path) -> std::io::Result<tokio::process::Child> {
    // PLATFORM: On Linux, a concurrent fork() in another thread can briefly inherit a
    // freshly written script's writable FD before execve closes O_CLOEXEC FDs,
    // causing execve to fail transiently with ETXTBSY.
    let mut attempts = 0;
    loop {
        match Command::new(resolved)
            .current_dir(root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
        {
            Ok(child) => return Ok(child),
            Err(err)
                if err.raw_os_error() == Some(libc::ETXTBSY) && attempts < 10 =>
            {
                attempts += 1;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Err(err) => return Err(err),
        }
    }
}

async fn drain_bounded(mut stream: impl AsyncRead + Unpin) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut buf = [0u8; 8192];
    let mut truncated = false;
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(bytes);
        }
        let keep = n.min(MAX_OUTPUT_BYTES.saturating_sub(bytes.len()));
        bytes.extend_from_slice(&buf[..keep]);
        if keep < n && !truncated {
            truncated = true;
            bytes.extend_from_slice(b"\n[output truncated]\n");
        }
    }
}

pub struct SupervisorConfig;

impl SupervisorConfig {
    pub fn render(services: &[ServiceSpec]) -> Result<String> {
        let mut out = String::from(
            "[supervisord]\n\
             nodaemon=false\n\
             logfile=/tmp/ap-supervisord.log\n\
             pidfile=/tmp/ap-supervisord.pid\n\
             \n\
             [supervisorctl]\n\
             serverurl=unix:///tmp/ap-supervisor.sock\n\
             \n\
             [unix_http_server]\n\
             file=/tmp/ap-supervisor.sock\n\
             chmod=0700\n\
             \n\
             [rpcinterface:supervisor]\n\
             supervisor.rpcinterface_factory = supervisor.rpcinterface:make_main_rpcinterface\n",
        );

        for service in services {
            validate_service_name(&service.name)?;
            validate_service_command(&service.name, &service.command)?;
            let dir = service
                .working_dir
                .to_str()
                .context("service working_dir is not valid UTF-8")?;
            ensure!(
                !dir.contains('\n') && !dir.contains('\r') && !dir.contains('\0'),
                "service {} working_dir contains control characters",
                service.name
            );
            let escaped_cmd = supervisor_escape(&shell_single_quote(&service.command));
            out.push('\n');
            out.push_str(&format!("[program:{}]\n", service.name));
            out.push_str(&format!("command=/bin/sh -c {escaped_cmd}\n"));
            out.push_str(&format!("directory={}\n", supervisor_escape(dir)));
            out.push_str("autostart=true\n");
            out.push_str(&format!(
                "autorestart={}\n",
                service.restart.supervisor_autorestart()
            ));
            if !service.env.is_empty() {
                let mut pairs = Vec::with_capacity(service.env.len());
                for (key, value) in &service.env {
                    validate_env_entry(&service.name, key, value)?;
                    let escaped = supervisor_escape(&value.replace('\\', "\\\\").replace('"', "\\\""));
                    pairs.push(format!("{key}=\"{escaped}\""));
                }
                out.push_str(&format!("environment={}\n", pairs.join(",")));
            }
            out.push_str(&format!(
                "stdout_logfile=/tmp/ap-service-{}.stdout.log\n",
                service.name
            ));
            out.push_str(&format!(
                "stderr_logfile=/tmp/ap-service-{}.stderr.log\n",
                service.name
            ));
        }

        Ok(out)
    }
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn supervisor_escape(value: &str) -> String {
    value.replace('%', "%%")
}

struct ManagedService {
    name: String,
    pgid: i32,
    child: Child,
}

pub struct ServiceSupervisor {
    services: Vec<ManagedService>,
}

impl ServiceSupervisor {
    pub async fn start(repo_root: &Path, services: &[ServiceSpec]) -> Result<Self> {
        let root = canonical_repo_root(repo_root)?;
        let mut supervisor = Self {
            services: Vec::with_capacity(services.len()),
        };

        for spec in services {
            if let Err(err) = supervisor.spawn_one(&root, spec).await {
                let _ = supervisor.stop_all().await;
                return Err(err);
            }
        }
        Ok(supervisor)
    }

    async fn spawn_one(&mut self, root: &Path, spec: &ServiceSpec) -> Result<()> {
        validate_service_name(&spec.name)?;
        validate_service_command(&spec.name, &spec.command)?;
        let dir = fs::canonicalize(&spec.working_dir).with_context(|| {
            format!(
                "resolving working_dir {} for service {}",
                spec.working_dir.display(),
                spec.name
            )
        })?;
        ensure!(
            dir.starts_with(root) && dir.is_dir(),
            "service {} working_dir escapes workspace root",
            spec.name
        );

        let log_file = if spec.ready_until.is_some() {
            Some(tempfile::NamedTempFile::new().context("creating service readiness log")?)
        } else {
            None
        };

        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &spec.command])
            .current_dir(&dir)
            .stdin(Stdio::null())
            .process_group(0);
        if let Some(ref temp_log) = log_file {
            let out_handle = temp_log.as_file().try_clone()?;
            let err_handle = temp_log.as_file().try_clone()?;
            cmd.stdout(Stdio::from(out_handle))
                .stderr(Stdio::from(err_handle));
        } else {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
        for (key, value) in &spec.env {
            validate_env_entry(&spec.name, key, value)?;
            cmd.env(key, value);
        }
        let child = cmd
            .spawn()
            .with_context(|| format!("spawning service {}", spec.name))?;
        let pid = child.id().context("spawned service has no pid")?;
        self.services.push(ManagedService {
            name: spec.name.clone(),
            pgid: pid as i32,
            child,
        });

        if spec.ready_until.is_some() || spec.ready_cmd.is_some() {
            let idx = self.services.len() - 1;
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(status) = self.services[idx].child.try_wait()? {
                    bail!(
                        "service {} exited early ({status}) before becoming ready",
                        spec.name
                    );
                }
                let mut ready = true;
                if let (Some(pattern), Some(temp_log)) = (spec.ready_until.as_deref(), &log_file) {
                    let content = fs::read_to_string(temp_log.path()).unwrap_or_default();
                    if !content.contains(pattern) {
                        ready = false;
                    }
                }
                if ready && let Some(ready_cmd) = spec.ready_cmd.as_deref() {
                    let status = Command::new("/bin/sh")
                        .args(["-c", ready_cmd])
                        .current_dir(&dir)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .await?;
                    if !status.success() {
                        ready = false;
                    }
                }
                if ready {
                    break;
                }
                if Instant::now() >= deadline {
                    bail!("service {} did not become ready within 10s", spec.name);
                }
                sleep(Duration::from_millis(50)).await;
            }
        }
        Ok(())
    }

    pub fn running_pids(&self) -> Vec<(String, u32)> {
        self.services
            .iter()
            .filter_map(|svc| svc.child.id().map(|pid| (svc.name.clone(), pid)))
            .collect()
    }

    pub fn is_running(&mut self, name: &str) -> Result<bool> {
        let Some(svc) = self.services.iter_mut().find(|s| s.name == name) else {
            return Ok(false);
        };
        Ok(svc.child.try_wait()?.is_none())
    }

    pub async fn stop_all(&mut self) -> Result<()> {
        for svc in &self.services {
            #[allow(unsafe_code)]
            // SAFETY: `svc.pgid` is the positive process-group ID of a managed child process.
            unsafe {
                libc::kill(-svc.pgid, libc::SIGTERM);
            }
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut any_live = false;
            for svc in &mut self.services {
                if svc.child.try_wait()?.is_none() {
                    any_live = true;
                }
            }
            if !any_live || Instant::now() >= deadline {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }

        for svc in &mut self.services {
            if svc.child.try_wait()?.is_none() {
                #[allow(unsafe_code)]
                // SAFETY: `svc.pgid` is the positive process-group ID of a managed child process.
                unsafe {
                    libc::kill(-svc.pgid, libc::SIGKILL);
                }
                let _ = svc.child.kill().await;
            }
            let _ = svc.child.wait().await;
        }
        self.services.clear();
        Ok(())
    }
}

impl Drop for ServiceSupervisor {
    fn drop(&mut self) {
        for svc in &mut self.services {
            #[allow(unsafe_code)]
            // SAFETY: `svc.pgid` is the positive process-group ID of a managed child process.
            unsafe {
                libc::kill(-svc.pgid, libc::SIGKILL);
            }
            let _ = svc.child.start_kill();
        }
    }
}

pub struct WorkspaceLifecycleOutcome {
    pub setup_ran: bool,
    pub setup_output: Option<ScriptOutput>,
    pub resume_output: Option<ScriptOutput>,
    pub supervisor: ServiceSupervisor,
}

/// Runs the workspace startup lifecycle:
/// 1. Reruns `.agents/setup` only when `should_rerun_setup(snapshot_commit, target_commit)` is true.
/// 2. Starts declared background services from `.agents/services.yaml`.
/// 3. Runs `.agents/resume`.
pub async fn prepare_workspace_lifecycle(
    repo_root: &Path,
    snapshot_commit: Option<&str>,
    target_commit: Option<&str>,
    setup_override: Option<&str>,
    resume_override: Option<&str>,
    timeout: Duration,
) -> Result<WorkspaceLifecycleOutcome> {
    let plan = ScriptPlan::discover(repo_root, setup_override, resume_override)?;
    let setup_ran = should_rerun_setup(snapshot_commit, target_commit) && plan.setup.is_some();
    let setup_output = if setup_ran {
        run_setup(repo_root, &plan, timeout).await?
    } else {
        None
    };
    let mut supervisor = ServiceSupervisor::start(repo_root, &plan.services).await?;
    let resume_output = match run_resume(repo_root, &plan, timeout).await {
        Ok(output) => output,
        Err(err) => {
            let _ = supervisor.stop_all().await;
            return Err(err);
        }
    };
    Ok(WorkspaceLifecycleOutcome {
        setup_ran,
        setup_output,
        resume_output,
        supervisor,
    })
}

pub const DEFAULT_GIT_HOOKS_DIR: &str = "/etc/agent-plane/git-hooks";

/// POSIX shell script that configures Git author/committer identity and optional
/// `Co-authored-by:` `prepare-commit-msg` hook inside a sandbox guest.
///
/// Positional arguments:
///   $1: `--system` or path to a git config file
///   $2: hooks directory path (e.g. `/etc/agent-plane/git-hooks`)
///   $3: author name (or empty)
///   $4: author email (or empty)
///   $5: committer name (or empty)
///   $6: committer email (or empty)
///   $7: co-author name (or empty)
///   $8: co-author email (or empty)
pub fn git_identity_bootstrap() -> &'static str {
    r#"set -eu
cfg_target="$1"
hooks_dir="$2"
author_name="$3"
author_email="$4"
committer_name="$5"
committer_email="$6"
co_author_name="$7"
co_author_email="$8"

git_cfg() {
  if [ "$cfg_target" = "--system" ]; then
    git config --system "$@"
  else
    git config --file "$cfg_target" "$@"
  fi
}

if [ -n "$author_name" ] && [ -n "$author_email" ]; then
  if [ -n "$committer_name" ] && [ -n "$committer_email" ]; then
    git_cfg --unset-all user.name 2>/dev/null || true
    git_cfg --unset-all user.email 2>/dev/null || true
    git_cfg author.name "$author_name"
    git_cfg author.email "$author_email"
    git_cfg committer.name "$committer_name"
    git_cfg committer.email "$committer_email"
  else
    git_cfg --unset-all author.name 2>/dev/null || true
    git_cfg --unset-all author.email 2>/dev/null || true
    git_cfg --unset-all committer.name 2>/dev/null || true
    git_cfg --unset-all committer.email 2>/dev/null || true
    git_cfg user.name "$author_name"
    git_cfg user.email "$author_email"
  fi
fi

if [ -n "$co_author_name" ] && [ -n "$co_author_email" ]; then
  mkdir -p "$hooks_dir"
  cat > "$hooks_dir/prepare-commit-msg" <<'AP_HOOK'
#!/bin/sh
set -eu
msg_file="$1"
source="${2:-}"
sha="${3:-}"

git_dir=$(git rev-parse --git-dir 2>/dev/null || true)
if [ -n "$git_dir" ] && [ -x "$git_dir/hooks/prepare-commit-msg" ]; then
  "$git_dir/hooks/prepare-commit-msg" "$msg_file" "$source" "$sha"
fi

case "$source" in
  merge) exit 0 ;;
esac

co_name=$(git config --get agentplane.coAuthorName 2>/dev/null || true)
co_email=$(git config --get agentplane.coAuthorEmail 2>/dev/null || true)
if [ -z "$co_name" ] || [ -z "$co_email" ]; then
  exit 0
fi

if grep -i "^Co-authored-by:" "$msg_file" | grep -qiF "<${co_email}>"; then
  exit 0
fi

git interpret-trailers --in-place --trailer "Co-authored-by: ${co_name} <${co_email}>" "$msg_file"
AP_HOOK
  chmod 0755 "$hooks_dir/prepare-commit-msg"
  git_cfg agentplane.coAuthorName "$co_author_name"
  git_cfg agentplane.coAuthorEmail "$co_author_email"
  git_cfg core.hooksPath "$hooks_dir"
fi
"#
}
