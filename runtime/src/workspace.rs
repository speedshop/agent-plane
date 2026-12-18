use crate::{
    ApiResult, Launch, Runtime, engine, internal,
    lease::{Lease, LifecycleGrant, Workspace, valid_id},
    machine::{self, Output},
    reservations::{Claim, durable, ending, read_result, supervisor_live},
    status,
};
use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path as RoutePath, State},
    http::{HeaderMap, Request, StatusCode, header, header::AUTHORIZATION},
    response::Response,
    routing::post,
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, File},
    io,
    os::{
        fd::AsRawFd,
        unix::{fs::FileTypeExt, net::UnixStream},
    },
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tempfile::{NamedTempFile, TempDir};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpStream, UnixListener},
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::{Mutex, RwLock},
    time::{Instant, sleep, timeout},
};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, RootCertStore,
        crypto::aws_lc_rs::default_provider,
        pki_types::{CertificateDer, ServerName, pem::PemObject},
    },
};

const REPO: &str = "/workspace/repo";
const SCRIPT: &str = include_str!("tool.py");
const WORKER_SCRIPT: &str = include_str!("tool_worker.py");
const MAX_FAILURE_DETAIL_BYTES: usize = 2048;
const MAX_SCRATCH_BUNDLE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct PrepareFailure {
    pub stage: String,
    pub exit_code: i32,
    pub detail: String,
}

impl PrepareFailure {
    pub(crate) fn from_output(
        stage: impl Into<String>,
        output: &Output,
        redact: Option<&str>,
    ) -> Self {
        let raw = if !output.stderr.trim().is_empty() {
            output.stderr.as_str()
        } else {
            output.stdout.as_str()
        };
        let sanitized = match redact {
            Some(secret) if !secret.is_empty() => raw.replace(secret, "<redacted>"),
            _ => raw.to_owned(),
        };
        let trimmed = sanitized.trim();
        let detail = if trimmed.len() > MAX_FAILURE_DETAIL_BYTES {
            let mut start = trimmed.len() - MAX_FAILURE_DETAIL_BYTES;
            while !trimmed.is_char_boundary(start) {
                start += 1;
            }
            format!("...{}", trimmed[start..].trim_start())
        } else {
            trimmed.to_owned()
        };
        Self {
            stage: stage.into(),
            exit_code: output.exit_code,
            detail,
        }
    }
}

impl std::fmt::Display for PrepareFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.detail.is_empty() {
            write!(f, "{} failed (exit {})", self.stage, self.exit_code)
        } else {
            write!(
                f,
                "{} failed (exit {}): {}",
                self.stage, self.exit_code, self.detail
            )
        }
    }
}

impl std::error::Error for PrepareFailure {}

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "tool",
    content = "arguments",
    rename_all = "lowercase",
    deny_unknown_fields
)]
pub(crate) enum Tool {
    Bash {
        command: String,
    },
    Read {
        path: String,
    },
    Write {
        path: String,
        content: String,
    },
    Edit {
        path: String,
        #[serde(rename = "oldText")]
        old_text: String,
        #[serde(rename = "newText")]
        new_text: String,
    },
}

#[derive(Serialize, Deserialize, PartialEq)]
struct Owner {
    session_id: String,
    project: String,
    compartment: String,
    repository: String,
    cpus: u8,
    memory_mib: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Placement {
    id: String,
    previous: Option<String>,
    owner: Owner,
    disk: engine::State,
}

impl Placement {
    fn read(dir: &Path) -> Result<Self> {
        let placement: Self = serde_json::from_slice(&fs::read(dir.join("placement"))?)?;
        ensure!(
            valid_id(&placement.id) && placement.previous.as_deref().is_none_or(valid_id),
            "invalid workspace placement"
        );
        Ok(placement)
    }

    fn write(&self, dir: &Path, lock: &File) -> Result<()> {
        let mut file = NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut file, self)?;
        durable(file.as_file())?;
        file.persist(dir.join("placement"))?;
        durable(lock)?;
        Ok(())
    }
}

struct ToolWorker {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    expires_at: Instant,
}

#[derive(Deserialize)]
struct WorkerResponse {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

struct Guest {
    smolvm: PathBuf,
    state: PathBuf,
    job: PathBuf,
    token: Option<String>,
    env: Vec<(String, String)>,
    gh_tls_proxy: AtomicBool,
    deadline: SystemTime,
    busy: RwLock<()>,
    file_worker: Mutex<Option<ToolWorker>>,
    file_worker_disabled: AtomicBool,
}

fn cached_public_image() -> Option<String> {
    let cache = Path::new(engine::IMAGE_CACHE);
    let mut entries = fs::read_dir(cache.join("fetched")).ok()?;
    let first = entries.next()?.ok()?;
    if entries.next().is_some() {
        return None;
    }
    let raw = fs::read_to_string(first.path()).ok()?;
    let trimmed = raw.trim();
    let digest = trimmed.strip_prefix("local:")?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    if cache.join(digest).join("archive.tar").is_file() {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

pub async fn suspend(
    State(runtime): State<Arc<Runtime>>,
    RoutePath(id): RoutePath<String>,
    Json(body): Json<Launch>,
) -> ApiResult {
    LifecycleGrant::verify(
        &body.lease,
        &runtime.key,
        &runtime.config.host_id,
        &id,
        "ap-suspend+jwt",
    )
    .await
    .map_err(|_| StatusCode::FORBIDDEN)?;
    let job = Path::new("jobs").join(&id);
    if !job.join("workspace").is_file() {
        return Err(StatusCode::NOT_FOUND);
    }
    if read_result(&job)
        .map_err(internal)?
        .is_some_and(|r| r.suspended)
        && !job.join("archived").is_file()
    {
        return status(State(runtime), RoutePath(id)).await;
    }
    let claim = Claim::read(&job).map_err(internal)?;
    if !available(&job, &claim, &runtime.boot).map_err(internal)? {
        return Err(StatusCode::CONFLICT);
    }
    File::create(job.join("suspend")).map_err(internal)?;
    status(State(runtime), RoutePath(id)).await
}

pub fn available(job: &Path, claim: &Claim, boot: &str) -> Result<bool> {
    Ok(claim.boot == boot
        && crate::lease::now()? < claim.exp
        && supervisor_live(job)?
        && !ending(job)?)
}

pub async fn archive(
    State(runtime): State<Arc<Runtime>>,
    RoutePath(id): RoutePath<String>,
    Json(body): Json<Launch>,
) -> ApiResult {
    LifecycleGrant::verify(
        &body.lease,
        &runtime.key,
        &runtime.config.host_id,
        &id,
        "ap-archive+jwt",
    )
    .await
    .map_err(|_| StatusCode::FORBIDDEN)?;
    let job = Path::new("jobs").join(&id);
    if !job.join("workspace").is_file() {
        return Err(StatusCode::NOT_FOUND);
    }
    let Some(result) = read_result(&job).map_err(internal)? else {
        return Err(StatusCode::CONFLICT);
    };
    if !result.suspended && !job.join("ready").try_exists().map_err(internal)? {
        return Err(StatusCode::CONFLICT);
    }
    if job.join("archived").is_file() {
        return status(State(runtime), RoutePath(id)).await;
    }
    let placement = id.clone();
    tokio::task::spawn_blocking(move || discard(&job, &placement))
        .await
        .map_err(internal)??;
    status(State(runtime), RoutePath(id)).await
}

fn discard(job: &Path, id: &str) -> Result<(), StatusCode> {
    let dir = workspace_dir(job).map_err(internal)?;
    let lock = engine::open_directory(&dir).map_err(internal)?;
    lock.try_lock().map_err(|_| StatusCode::CONFLICT)?;
    if job.join("archived").is_file() {
        return Ok(());
    }
    let placement = Placement::read(&dir).map_err(internal)?;
    if placement.id != id {
        return Err(StatusCode::CONFLICT);
    }
    remove_disk(&dir, &lock, &placement.disk, &job.join("archiving")).map_err(internal)?;
    fs::rename(job.join("archiving"), job.join("archived")).map_err(internal)?;
    durable(&File::open(job).map_err(internal)?).map_err(internal)?;
    Ok(())
}

fn remove_disk(dir: &Path, lock: &File, state: &engine::State, intent: &Path) -> Result<()> {
    let vm = dir.join("vm");
    match state.open(&vm) {
        Ok(_owned) => {
            if !intent.try_exists()? {
                durable(&File::create_new(intent)?)?;
                durable(&File::open(
                    intent.parent().context("missing intent directory")?,
                )?)?;
            }
            fs::remove_dir_all(&vm)?;
        }
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
                && intent.try_exists()? => {}
        Err(error) => return Err(error),
    }
    durable(lock)?;
    Ok(())
}

fn guest_command(
    job: &Path,
    state: &Path,
    smolvm: &Path,
    operation: &str,
    preview: bool,
) -> Command {
    let mut cmd = Command::new(job.join(engine::ENTRY));
    if preview {
        cmd.arg(engine::PREVIEW_CLI);
    }
    cmd.env_clear()
        .env("PATH", engine::SYSTEM_PATH)
        .env("HOME", state)
        .env("SMOLVM_IMAGE_SEEDS", "0")
        .env("SMOLVM_BOOT_BINARY", job.join(engine::ENTRY))
        .env("AP_RUNTIME_SMOLVM", smolvm)
        .current_dir(state)
        .args(["machine", operation, "--name", "box", "--state-dir"])
        .arg(state)
        .process_group(0);
    cmd
}

impl Guest {
    fn temporary(
        job: &Path,
        config: &crate::Config,
        deadline: SystemTime,
        env: Vec<(String, String)>,
    ) -> Self {
        Self {
            smolvm: config.smolvm.clone(),
            state: engine::State::path(job),
            job: job.to_owned(),
            token: None,
            env,
            gh_tls_proxy: AtomicBool::new(false),
            deadline,
            busy: RwLock::new(()),
            file_worker: Mutex::new(None),
            file_worker_disabled: AtomicBool::new(false),
        }
    }

    fn command(&self, operation: &str) -> Command {
        guest_command(&self.job, &self.state, &self.smolvm, operation, false)
    }

    async fn manage(&self, op: &str, args: &[&str]) -> Result<()> {
        let output = self.command(op).args(args).output().await?;
        ensure!(
            output.status.success(),
            "machine {op} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    async fn exec(&self, dir: &str, args: &[&str], data: Vec<u8>) -> Result<Output> {
        let cap = if self.token.is_some() {
            engine::TOOL_EXEC_TIMEOUT_SECS
        } else {
            3600
        };
        self.exec_with_timeout(dir, args, data, cap).await
    }

    async fn exec_with_timeout(
        &self,
        dir: &str,
        args: &[&str],
        data: Vec<u8>,
        max_secs: u64,
    ) -> Result<Output> {
        let left = self
            .deadline
            .duration_since(SystemTime::now())?
            .as_secs()
            .min(max_secs);
        ensure!(left > 0, "workspace lease expiring");
        let mut cmd = self.command("exec");
        cmd.args(["-i", "-w", dir, "--timeout", &format!("{left}s")]);
        let gh_tls = self.gh_tls_proxy.load(Ordering::Acquire);
        for (key, value) in &self.env {
            if gh_tls && (key == "GH_TOKEN" || key == "GITHUB_TOKEN" || key == "GH_REPO") {
                continue;
            }
            cmd.args(["-e", &format!("{key}={value}")]);
        }
        if gh_tls {
            cmd.args(["-e", "GH_HOST=127.0.0.1"]);
            cmd.args(["-e", "SSL_CERT_FILE=/tmp/ap-gh-ca.pem"]);
            if let Some((_, repo)) = self.env.iter().find(|(k, _)| k == "GH_REPO")
                && !repo.starts_with("127.0.0.1/")
            {
                cmd.args(["-e", &format!("GH_REPO=127.0.0.1/{repo}")]);
            }
        }
        let mut child = cmd
            .arg("--")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut input = child.stdin.take().context("missing guest stdin")?;
        let stdout = child.stdout.take().context("missing guest stdout")?;
        let stderr = child.stderr.take().context("missing guest stderr")?;
        let send = async move { input.write_all(&data).await };
        let (exit, sent, out, err) = tokio::join!(
            child.wait(),
            send,
            machine::drain(stdout),
            machine::drain(stderr)
        );
        sent?;
        Ok(Output {
            exit_code: exit?.code().unwrap_or(125),
            stdout: String::from_utf8_lossy(&out?).into_owned(),
            stderr: String::from_utf8_lossy(&err?).into_owned(),
        })
    }

    async fn create(&self, config: &crate::Config, lease: &Lease, snapshot: bool) -> Result<()> {
        let (image, disks) = if config.sandbox_base {
            let digest = config.prepared_image_digest()?;
            let disks = crate::base::open(digest)?;
            (format!("local:{digest}"), (!snapshot).then_some(disks))
        } else if config.sandbox_sha256.is_none()
            && let Some(cached) = cached_public_image()
        {
            (cached, None)
        } else {
            (config.sandbox_image()?, None)
        };
        let mut args = vec!["--image".to_owned(), image];
        let needs_egress_gateway = lease.git_stand_in_token().is_some();
        args.extend(crate::lease::network_args(
            lease.network.as_ref(),
            if needs_egress_gateway {
                config.egress_gateway_url.as_deref()
            } else {
                None
            },
        ));
        args.extend([
            "--storage".to_owned(),
            "2".to_owned(),
            "--overlay".to_owned(),
            "2".to_owned(),
            "--cpus".to_owned(),
            lease.cpus.to_string(),
            "--mem".to_owned(),
            lease.memory_mib.to_string(),
            "--".to_owned(),
            "/bin/sleep".to_owned(),
            "infinity".to_owned(),
        ]);
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.manage("create", &arg_refs).await?;

        if snapshot || disks.is_some() {
            crate::snapshot::restore(&self.job, &self.state, lease, disks)?;
        }
        Ok(())
    }

    async fn checkout(&self, config: &crate::Config, lease: &Lease) -> Result<()> {
        if !lease.repository.contains('/') {
            let init = self
                .exec(
                    "/",
                    &["sh", "-c", "mkdir -p /workspace/repo && git -C /workspace/repo init --quiet"],
                    vec![],
                )
                .await?;
            if init.exit_code != 0 {
                return Err(PrepareFailure::from_output("checkout", &init, None).into());
            }
            return Ok(());
        }
        let clone_urls = lease.git_clone_urls(config.egress_gateway_url.as_deref())?;
        let redact_token = lease.git_stand_in_token();
        const RETRY_DELAYS_MS: [u64; 3] = [500, 1500, 3000];
        let mut attempt = 0usize;
        let checkout = loop {
            let out = self
                .exec(
                    "/",
                    &[
                        "git",
                        "clone",
                        "--quiet",
                        "--depth",
                        "1",
                        &clone_urls.clone_url,
                        REPO,
                    ],
                    vec![],
                )
                .await?;
            if out.exit_code == 0
                || attempt >= RETRY_DELAYS_MS.len()
                || !is_transient_git_error(&out.stderr)
            {
                break out;
            }
            let _ = self.exec("/", &["rm", "-rf", REPO], vec![]).await;
            sleep(Duration::from_millis(RETRY_DELAYS_MS[attempt])).await;
            attempt += 1;
        };
        if checkout.exit_code != 0 {
            return Err(PrepareFailure::from_output("checkout", &checkout, redact_token).into());
        }

        if let Some(base) = clone_urls.auth_base {
            let instead_of_key = format!("url.{base}/.insteadOf");
            let cfg = self
                .exec(
                    REPO,
                    &[
                        "git",
                        "-C",
                        REPO,
                        "config",
                        &instead_of_key,
                        "https://github.com/",
                    ],
                    vec![],
                )
                .await?;
            if cfg.exit_code != 0 {
                return Err(PrepareFailure::from_output("git insteadOf configuration", &cfg, redact_token).into());
            }

            let remote = self
                .exec(
                    REPO,
                    &[
                        "git",
                        "-C",
                        REPO,
                        "remote",
                        "set-url",
                        "origin",
                        &clone_urls.github_url,
                    ],
                    vec![],
                )
                .await?;
            if remote.exit_code != 0 {
                return Err(PrepareFailure::from_output("git remote set-url", &remote, redact_token).into());
            }
        }

        Ok(())
    }

    async fn checkout_scratch(
        &self,
        config: &crate::Config,
        lease: &Lease,
        scratch_url: &str,
        git_ref: &str,
        existing_repo: bool,
    ) -> Result<String> {
        let bundle = fetch_scratch_bundle(scratch_url)
            .await
            .context("fetching scratch git bundle")?;
        let script = if existing_repo {
            r#"tmp=/tmp/ap-scratch.bundle
cat > "$tmp"
trap 'rm -f "$tmp"' EXIT
git -C /workspace/repo fetch --quiet --force "$tmp" "$1"
git -C /workspace/repo checkout --quiet --force --detach FETCH_HEAD
git -C /workspace/repo clean -fd --quiet
git -C /workspace/repo rev-parse HEAD"#
        } else {
            r#"tmp=/tmp/ap-scratch.bundle
cat > "$tmp"
trap 'rm -f "$tmp"' EXIT
mkdir -p /workspace/repo
git -C /workspace/repo init --quiet
git -C /workspace/repo fetch --quiet --force "$tmp" "$1"
git -C /workspace/repo checkout --quiet --force --detach FETCH_HEAD
git -C /workspace/repo rev-parse HEAD"#
        };
        let out = self
            .exec("/", &["/bin/sh", "-ec", script, "sh", git_ref], bundle)
            .await?;
        if out.exit_code != 0 {
            return Err(PrepareFailure::from_output("scratch checkout", &out, None).into());
        }

        if lease.repository.contains('/') {
            let clone_urls = lease.git_clone_urls(config.egress_gateway_url.as_deref())?;
            let redact_token = lease.git_stand_in_token();
            let remote_script = r#"if git -C /workspace/repo remote get-url origin >/dev/null 2>&1; then
    git -C /workspace/repo remote set-url origin "$1"
else
    git -C /workspace/repo remote add origin "$1"
fi"#;
            let remote = self
                .exec(
                    REPO,
                    &["/bin/sh", "-ec", remote_script, "sh", &clone_urls.github_url],
                    vec![],
                )
                .await?;
            if remote.exit_code != 0 {
                return Err(
                    PrepareFailure::from_output("git remote origin", &remote, redact_token).into(),
                );
            }
            if let Some(base) = clone_urls.auth_base {
                let instead_of_key = format!("url.{base}/.insteadOf");
                let cfg = self
                    .exec(
                        REPO,
                        &[
                            "git",
                            "-C",
                            REPO,
                            "config",
                            &instead_of_key,
                            "https://github.com/",
                        ],
                        vec![],
                    )
                    .await?;
                if cfg.exit_code != 0 {
                    return Err(PrepareFailure::from_output(
                        "git insteadOf configuration",
                        &cfg,
                        redact_token,
                    )
                    .into());
                }
            }
        }

        checked_commit(out)
    }

    async fn close_file_worker(&self) {
        if let Some(mut worker) = self.file_worker.lock().await.take() {
            drop(worker.stdin);
            let _ = tokio::time::timeout(Duration::from_secs(2), worker.child.wait()).await;
            let _ = worker.child.kill().await;
            let _ = worker.child.wait().await;
        }
    }

    async fn spawn_file_worker(&self) -> Result<ToolWorker> {
        let left = self
            .deadline
            .duration_since(SystemTime::now())?
            .as_secs()
            .min(110);
        ensure!(left > 2, "workspace lease expiring");
        let mut cmd = self.command("exec");
        cmd.args([
            "-i",
            "-w",
            REPO,
            "--timeout",
            &format!("{left}s"),
            "--",
            "python3",
            "-I",
            "-S",
            "-u",
            "-c",
            WORKER_SCRIPT,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take().context("missing file worker stdin")?;
        let mut stdout = BufReader::new(child.stdout.take().context("missing file worker stdout")?);
        let mut ready = String::new();
        let ready_res = tokio::time::timeout(
            Duration::from_secs(2),
            stdout.read_line(&mut ready),
        )
        .await;
        match ready_res {
            Ok(Ok(n)) if n > 0 && ready.trim() == r#"{"ready":true}"# => {}
            _ => {
                drop(stdin);
                let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
                let _ = child.kill().await;
                let _ = child.wait().await;
                self.file_worker_disabled.store(true, Ordering::Release);
                anyhow::bail!("file worker did not send ready banner");
            }
        }
        let ttl = left.saturating_sub(15).max(1);
        Ok(ToolWorker {
            child,
            stdin,
            stdout,
            expires_at: Instant::now() + Duration::from_secs(ttl),
        })
    }

    async fn run_file_tool(&self, request: &Tool) -> Result<Output> {
        if self.file_worker_disabled.load(Ordering::Acquire) {
            anyhow::bail!("file worker disabled");
        }
        let mut line = serde_json::to_vec(request)?;
        line.push(b'\n');
        let Ok(mut guard) = self.file_worker.try_lock() else {
            anyhow::bail!("file worker busy");
        };
        let stale = guard
            .as_ref()
            .is_some_and(|w| Instant::now() >= w.expires_at);
        if stale && let Some(mut old) = guard.take() {
            drop(old.stdin);
            let _ = tokio::time::timeout(Duration::from_millis(500), old.child.wait()).await;
            let _ = old.child.kill().await;
        }
        if guard.is_none() {
            *guard = Some(self.spawn_file_worker().await?);
        }
        let worker = guard.as_mut().context("missing file worker")?;
        let io_res: Result<String> = async {
            worker.stdin.write_all(&line).await?;
            worker.stdin.flush().await?;
            let mut resp = String::new();
            let n = tokio::time::timeout(
                Duration::from_secs(30),
                worker.stdout.read_line(&mut resp),
            )
            .await
            .context("file worker timed out")??;
            ensure!(n > 0, "file worker closed stdout");
            Ok(resp)
        }
        .await;
        match io_res {
            Ok(resp) => {
                let parsed: WorkerResponse = serde_json::from_str(&resp)?;
                Ok(Output {
                    exit_code: parsed.exit_code,
                    stdout: parsed.stdout,
                    stderr: parsed.stderr,
                })
            }
            Err(err) => {
                if let Some(mut old) = guard.take() {
                    let _ = old.child.kill().await;
                    let _ = old.child.wait().await;
                }
                Err(err)
            }
        }
    }

    async fn refresh(
        &self,
        config: &crate::Config,
        lease: &Lease,
        prefetched: Option<(String, String)>,
    ) -> Result<String> {
        let (pre_branch, pre_sha) = prefetched.unwrap_or_default();
        let clone_urls = lease.git_clone_urls(config.egress_gateway_url.as_deref())?;
        if let Some(base) = clone_urls.auth_base {
            let instead_of_key = format!("url.{base}/.insteadOf");
            let redact_token = lease.git_stand_in_token();
            let cfg = self
                .exec(
                    REPO,
                    &[
                        "git",
                        "-C",
                        REPO,
                        "config",
                        &instead_of_key,
                        "https://github.com/",
                    ],
                    vec![],
                )
                .await?;
            if cfg.exit_code != 0 {
                return Err(
                    PrepareFailure::from_output("git insteadOf configuration", &cfg, redact_token)
                        .into(),
                );
            }
        }
        const REFRESH_RETRY_DELAYS_MS: [u64; 3] = [500, 1500, 3000];
        let mut refresh_attempt = 0usize;
        let result = loop {
            let out = self
                .exec(
                    REPO,
                    &[
                        "/bin/sh",
                        "-ec",
                        r#"pre_branch="$1"
pre_sha="$2"
repo_url="$3"
if test -n "$pre_branch" && test -n "$pre_sha" && test "$(git branch --show-current 2>/dev/null || true)" = "$pre_branch" && test "$(git rev-parse HEAD 2>/dev/null || true)" = "$pre_sha"; then
    printf '%s\n' "$pre_sha"
    exit 0
fi
head=$(git ls-remote --symref "$repo_url" HEAD)
branch=$(printf '%s\n' "$head" | awk '$1 == "ref:" && $3 == "HEAD" && sub("^refs/heads/", "", $2) { print $2 }')
remote_sha=$(printf '%s\n' "$head" | awk '$2 == "HEAD" { print $1; exit }')
git check-ref-format --branch "$branch" >/dev/null
previous=$(git branch --show-current)
if test -n "$remote_sha" && test "$previous" = "$branch" && test "$(git rev-parse HEAD 2>/dev/null || true)" = "$remote_sha"; then
    printf '%s\n' "$remote_sha"
    exit 0
fi
if test -n "$previous" && test "$previous" != "$branch"; then
    git update-ref -d "refs/remotes/origin/$previous"
    git branch -M "$branch"
fi
tracking="refs/remotes/origin/$branch"
refspec="+refs/heads/$branch:$tracking"
git fetch --quiet --no-tags --depth 1 "$repo_url" "$refspec"
new=$(git rev-parse --verify "$tracking^{commit}")
git config --replace-all remote.origin.fetch "$refspec"
git symbolic-ref refs/remotes/origin/HEAD "$tracking"
if test "$(git branch --show-current)" != "$branch" || test "$(git rev-parse HEAD)" != "$new"; then
    git checkout --quiet --force -B "$branch" "$new" --
fi
git branch --set-upstream-to="$tracking" "$branch" >/dev/null
printf '%s\n' "$new""#,
                        "sh",
                        &pre_branch,
                        &pre_sha,
                        &clone_urls.clone_url,
                    ],
                    vec![],
                )
                .await?;
            if out.exit_code == 0
                || refresh_attempt >= REFRESH_RETRY_DELAYS_MS.len()
                || !is_transient_git_error(&out.stderr)
            {
                break out;
            }
            sleep(Duration::from_millis(REFRESH_RETRY_DELAYS_MS[refresh_attempt])).await;
            refresh_attempt += 1;
        };
        checked_commit(result)
    }

    async fn prepare(
        &self,
        config: &crate::Config,
        lease: &Lease,
        space: &Workspace,
        scope: &str,
    ) -> Result<()> {
        let fresh = space.resume_from.is_none();
        let base = if fresh {
            let base = crate::snapshot::pin(&self.job, &self.state, scope, lease)?;
            self.create(config, lease, base.is_some()).await?;
            base
        } else {
            None
        };
        let scratch_git = lease.effective_scratch_git();
        let prefetched = if fresh && base.is_some() && scratch_git.is_none() {
            let ls_url = lease
                .git_clone_urls(config.egress_gateway_url.as_deref())
                .ok()
                .map(|urls| urls.clone_url);
            let (start_res, ls_res) = tokio::join!(
                self.manage("start", &[]),
                host_ls_remote(&lease.repository, ls_url.as_deref()),
            );
            start_res?;
            ls_res
        } else {
            self.manage("start", &[]).await?;
            None
        };
        if fresh {
            let changed = if let Some((scratch_url, git_ref)) = scratch_git {
                if let Some(commit) = base {
                    let target = self
                        .checkout_scratch(config, lease, scratch_url, git_ref, true)
                        .await?;
                    crate::scripts::should_rerun_setup(Some(&commit), Some(&target))
                } else {
                    self.checkout_scratch(config, lease, scratch_url, git_ref, false)
                        .await?;
                    true
                }
            } else if let Some(commit) = base {
                let target = self.refresh(config, lease, prefetched).await?;
                crate::scripts::should_rerun_setup(Some(&commit), Some(&target))
            } else {
                self.checkout(config, lease).await?;
                true
            };
            if changed && !lease.skip_setup.unwrap_or(false) {
                self.hook(
                    crate::scripts::DEFAULT_SETUP_PATH,
                    lease.setup_script.as_deref(),
                )
                .await?;
            }
        }
        let git_cfg = space
            .git
            .as_ref()
            .filter(|g| g.author.is_some() || g.co_author.is_some());
        let (git_res, svc_res, ()) = tokio::join!(
            async {
                if let Some(git) = git_cfg {
                    self.configure_git(git).await
                } else {
                    Ok(())
                }
            },
            self.start_services(),
            self.start_gh_tls_proxy(config),
        );
        git_res?;
        svc_res?;
        self.hook(
            crate::scripts::DEFAULT_RESUME_PATH,
            lease.resume_script.as_deref(),
        )
        .await
    }

    async fn configure_git(&self, git: &crate::lease::GitConfig) -> Result<()> {
        let author_name = git.author.as_ref().map(|a| a.name.as_str()).unwrap_or("");
        let author_email = git.author.as_ref().map(|a| a.email.as_str()).unwrap_or("");
        let committer_name = git
            .committer
            .as_ref()
            .map(|c| c.name.as_str())
            .unwrap_or("");
        let committer_email = git
            .committer
            .as_ref()
            .map(|c| c.email.as_str())
            .unwrap_or("");
        let co_author_name = git
            .co_author
            .as_ref()
            .map(|c| c.name.as_str())
            .unwrap_or("");
        let co_author_email = git
            .co_author
            .as_ref()
            .map(|c| c.email.as_str())
            .unwrap_or("");

        let result = self
            .exec(
                REPO,
                &[
                    "/bin/sh",
                    "-ec",
                    crate::scripts::git_identity_bootstrap(),
                    "sh",
                    "--system",
                    crate::scripts::DEFAULT_GIT_HOOKS_DIR,
                    author_name,
                    author_email,
                    committer_name,
                    committer_email,
                    co_author_name,
                    co_author_email,
                ],
                vec![],
            )
            .await?;
        if result.exit_code != 0 {
            return Err(PrepareFailure::from_output("git identity configuration", &result, None).into());
        }
        Ok(())
    }

    async fn start_services(&self) -> Result<()> {
        let result = self
            .exec(
                REPO,
                &[
                    "/bin/sh",
                    "-ec",
                    crate::scripts::workspace_services_bootstrap(),
                    "sh",
                    crate::scripts::DEFAULT_SERVICES_PATH,
                ],
                vec![],
            )
            .await?;
        if result.exit_code != 0 {
            return Err(PrepareFailure::from_output("workspace services", &result, None).into());
        }
        Ok(())
    }

    async fn start_gh_tls_proxy(&self, config: &crate::Config) {
        if !self.env.iter().any(|(k, _)| k == "GH_TOKEN") {
            return;
        }
        let Some(gateway_url) = config.egress_gateway_url.as_deref() else {
            return;
        };
        let Some(rest) = gateway_url.strip_prefix("http://") else {
            return;
        };
        let authority = rest.split('/').next().unwrap_or("");
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() && !p.is_empty() => (h, p),
            _ if !authority.is_empty() => (authority, "80"),
            _ => return,
        };
        let repo_slug = self
            .env
            .iter()
            .find(|(k, _)| k == "GH_REPO")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let script = r#"
command -v openssl >/dev/null 2>&1 || exit 1
openssl ecparam -name prime256v1 -genkey -noout -out /tmp/ap-gh-proxy.key >/dev/null 2>&1
openssl req -new -x509 -key /tmp/ap-gh-proxy.key -out /tmp/ap-gh-proxy.crt \
  -days 2 -subj /CN=127.0.0.1 \
  -addext subjectAltName=IP:127.0.0.1,DNS:localhost >/dev/null 2>&1
if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
  cat /etc/ssl/certs/ca-certificates.crt /tmp/ap-gh-proxy.crt > /tmp/ap-gh-ca.pem
else
  cp /tmp/ap-gh-proxy.crt /tmp/ap-gh-ca.pem
fi
if [ -n "${3:-}" ] && [ -d /workspace/repo/.git ]; then
  git -C /workspace/repo remote add gh-standin "https://127.0.0.1/${3}.git" 2>/dev/null || \
    git -C /workspace/repo remote set-url gh-standin "https://127.0.0.1/${3}.git" 2>/dev/null || true
  git -C /workspace/repo config --local remote.gh-standin.gh-resolved base 2>/dev/null || true
fi
if command -v ruby >/dev/null 2>&1; then
cat > /tmp/ap-gh-proxy.rb <<'RUBY'
require "socket"
require "openssl"
ctx = OpenSSL::SSL::SSLContext.new
ctx.cert = OpenSSL::X509::Certificate.new(File.read("/tmp/ap-gh-proxy.crt"))
ctx.key = OpenSSL::PKey.read(File.read("/tmp/ap-gh-proxy.key"))
srv = OpenSSL::SSL::SSLServer.new(TCPServer.new("127.0.0.1", 443), ctx)
Process.daemon(true, false)
loop do
  c = srv.accept rescue next
  Thread.new(c) do |cli|
    up = nil
    begin
      up = TCPSocket.new(ARGV[0], ARGV[1].to_i)
      t1 = Thread.new { IO.copy_stream(cli, up) rescue nil; up.close_write rescue nil }
      t2 = Thread.new { IO.copy_stream(up, cli) rescue nil; cli.close_write rescue nil }
      t1.join
      t2.join
    rescue StandardError
      nil
    ensure
      up&.close rescue nil
      cli.close rescue nil
    end
  end
end
RUBY
ruby /tmp/ap-gh-proxy.rb "$1" "$2"
elif command -v python3 >/dev/null 2>&1; then
cat > /tmp/ap-gh-proxy.py <<'PY'
import os, socket, ssl, sys, threading
host, port = sys.argv[1], int(sys.argv[2])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/tmp/ap-gh-proxy.crt", "/tmp/ap-gh-proxy.key")
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 443))
srv.listen(32)
if os.fork() > 0:
    os._exit(0)
os.setsid()
if os.fork() > 0:
    os._exit(0)
devnull = os.open(os.devnull, os.O_RDWR)
for fd in (0, 1, 2):
    os.dup2(devnull, fd)
def pipe(src, dst):
    try:
        while True:
            buf = src.recv(16384)
            if not buf:
                break
            dst.sendall(buf)
    except Exception:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except Exception:
            pass
def handle(raw):
    cli = up = None
    try:
        cli = ctx.wrap_socket(raw, server_side=True)
        up = socket.create_connection((host, port), timeout=15)
        t1 = threading.Thread(target=pipe, args=(cli, up), daemon=True)
        t2 = threading.Thread(target=pipe, args=(up, cli), daemon=True)
        t1.start(); t2.start(); t1.join(); t2.join()
    except Exception:
        pass
    finally:
        for s in (up, cli, raw):
            try:
                if s: s.close()
            except Exception:
                pass
while True:
    try:
        raw, _ = srv.accept()
        threading.Thread(target=handle, args=(raw,), daemon=True).start()
    except Exception:
        pass
PY
python3 /tmp/ap-gh-proxy.py "$1" "$2"
else
  exit 1
fi
"#;
        if let Ok(out) = self
            .exec_with_timeout(
                "/",
                &["/bin/sh", "-ec", script, "sh", host, port, repo_slug],
                vec![],
                15,
            )
            .await
            && out.exit_code == 0
        {
            self.gh_tls_proxy.store(true, Ordering::Release);
        }
    }

    async fn stop(&self) -> Result<()> {
        self.close_file_worker().await;
        if engine::vm_live(&self.job)? {
            self.manage("stop", &[]).await?;
            while engine::vm_live(&self.job)? {
                sleep(Duration::from_millis(25)).await;
            }
        }
        Ok(())
    }

    async fn hook(&self, path: &str, catalog_script: Option<&str>) -> Result<()> {
        let path = crate::scripts::validate_relative_script_path(path)?;
        let (script, stdin) = match catalog_script {
            Some(body) => (
                crate::scripts::guest_hook_with_catalog_fallback(),
                body.as_bytes().to_vec(),
            ),
            None => (
                r#"if test -f "$1"; then "$1" </dev/null; fi; sync"#,
                Vec::new(),
            ),
        };
        let result = self
            .exec(REPO, &["/bin/sh", "-ec", script, "sh", path], stdin)
            .await?;
        if result.exit_code != 0 {
            return Err(PrepareFailure::from_output(path, &result, None).into());
        }
        Ok(())
    }
}

async fn execute_tool(guest: &Arc<Guest>, request: Tool) -> Result<Json<Output>, StatusCode> {
    let _lock = guest.busy.try_read().map_err(|_| StatusCode::CONFLICT)?;
    if SystemTime::now() >= guest.deadline
        || guest.job.join("suspend").try_exists().map_err(internal)?
    {
        return Err(StatusCode::GONE);
    }
    if matches!(
        request,
        Tool::Read { .. } | Tool::Write { .. } | Tool::Edit { .. }
    ) && let Ok(output) = guest.run_file_tool(&request).await
    {
        return Ok(Json(output));
    }
    let data = serde_json::to_vec(&request).map_err(internal)?;
    let output = guest
        .exec_with_timeout(
            REPO,
            &["python3", "-I", "-S", "-c", SCRIPT],
            data,
            engine::TOOL_EXEC_TIMEOUT_SECS,
        )
        .await
        .map_err(internal)?;
    Ok(Json(output))
}

async fn tool(
    State(guest): State<Arc<Guest>>,
    headers: HeaderMap,
    Json(request): Json<Tool>,
) -> Result<Json<Output>, StatusCode> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let token = values
        .next()
        .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let hash = format!("{:x}", Sha256::digest(token));
    let expected = guest.token.as_ref().ok_or(StatusCode::UNAUTHORIZED)?;
    if values.next().is_some() || !bool::from(hash.as_bytes().ct_eq(expected.as_bytes())) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    execute_tool(&guest, request).await
}

async fn internal_tool(
    State(guest): State<Arc<Guest>>,
    Json(request): Json<Tool>,
) -> Result<Json<Output>, StatusCode> {
    execute_tool(&guest, request).await
}

const INSPECT_TIMEOUT_SECS: u64 = 15;
const MAX_INSPECT_TREE_ENTRIES: usize = 500;
const MAX_INSPECT_READ_BYTES: usize = 128 * 1024;
const MAX_INSPECT_DIFF_BYTES: usize = 256 * 1024;

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum InspectRequest {
    Tree,
    Read { path: String },
    GitStatus,
    GitDiff { path: Option<String> },
}

fn valid_inspect_rel_path(raw: &str) -> Option<&str> {
    if raw.is_empty() || raw.len() > 1024 || raw.starts_with('/') || raw.contains('\0') {
        return None;
    }
    let path = Path::new(raw);
    for comp in path.components() {
        match comp {
            std::path::Component::Normal(_) => {}
            _ => return None,
        }
    }
    Some(raw)
}

fn truncate_utf8(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    (input[..end].to_owned(), true)
}

async fn inspect_tool(
    State(guest): State<Arc<Guest>>,
    Json(request): Json<InspectRequest>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let _lock = guest.busy.try_read().map_err(|_| StatusCode::CONFLICT)?;
    if SystemTime::now() >= guest.deadline
        || guest.job.join("suspend").try_exists().map_err(internal)?
    {
        return Err(StatusCode::GONE);
    }
    match request {
        InspectRequest::Tree => {
            let script = "if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then \
                git ls-files --cached --others --exclude-standard; \
                else find . -maxdepth 4 -not -path '*/.git*' -type f | sed 's|^\\./||'; fi";
            let output = guest
                .exec_with_timeout(REPO, &["/bin/sh", "-c", script], Vec::new(), INSPECT_TIMEOUT_SECS)
                .await
                .map_err(internal)?;
            let mut files: Vec<String> = output
                .stdout
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect();
            files.sort();
            files.dedup();
            let truncated = files.len() > MAX_INSPECT_TREE_ENTRIES;
            if truncated {
                files.truncate(MAX_INSPECT_TREE_ENTRIES);
            }
            Ok(Json(serde_json::json!({
                "files": files,
                "truncated": truncated,
            })))
        }
        InspectRequest::Read { path } => {
            let rel = valid_inspect_rel_path(&path).ok_or(StatusCode::BAD_REQUEST)?;
            let full = format!("{REPO}/{rel}");
            let read_req = Tool::Read { path: full };
            let output = match guest.run_file_tool(&read_req).await {
                Ok(out) => out,
                Err(_) => {
                    let data = serde_json::to_vec(&read_req).map_err(internal)?;
                    guest
                        .exec_with_timeout(
                            REPO,
                            &["python3", "-I", "-S", "-c", SCRIPT],
                            data,
                            INSPECT_TIMEOUT_SECS,
                        )
                        .await
                        .map_err(internal)?
                }
            };
            if output.exit_code != 0 {
                return Ok(Json(serde_json::json!({
                    "path": rel,
                    "error": output.stderr.trim(),
                })));
            }
            let (content, truncated) = truncate_utf8(&output.stdout, MAX_INSPECT_READ_BYTES);
            Ok(Json(serde_json::json!({
                "path": rel,
                "content": content,
                "truncated": truncated,
            })))
        }
        InspectRequest::GitStatus => {
            let output = guest
                .exec_with_timeout(
                    REPO,
                    &["git", "status", "--porcelain=v1", "-b"],
                    Vec::new(),
                    INSPECT_TIMEOUT_SECS,
                )
                .await
                .map_err(internal)?;
            if output.exit_code != 0 {
                return Ok(Json(serde_json::json!({
                    "git": false,
                    "branch": serde_json::Value::Null,
                    "entries": [],
                    "error": output.stderr.trim(),
                })));
            }
            let mut branch: Option<String> = None;
            let mut entries = Vec::new();
            for line in output.stdout.lines() {
                if let Some(rest) = line.strip_prefix("## ") {
                    branch = Some(rest.trim().to_owned());
                } else if line.len() >= 4 {
                    entries.push(serde_json::json!({
                        "status": &line[..2],
                        "path": line[3..].trim(),
                    }));
                }
            }
            Ok(Json(serde_json::json!({
                "git": true,
                "branch": branch,
                "entries": entries,
            })))
        }
        InspectRequest::GitDiff { path } => {
            let args: Vec<&str> = match path.as_deref() {
                Some(raw) => {
                    let rel = valid_inspect_rel_path(raw).ok_or(StatusCode::BAD_REQUEST)?;
                    vec!["git", "diff", "HEAD", "--", rel]
                }
                None => vec!["git", "diff", "HEAD"],
            };
            let output = guest
                .exec_with_timeout(REPO, &args, Vec::new(), INSPECT_TIMEOUT_SECS)
                .await
                .map_err(internal)?;
            let raw_diff = if output.exit_code == 0 {
                output.stdout
            } else {
                let fallback_args: Vec<&str> = match path.as_deref() {
                    Some(raw) => {
                        let rel = valid_inspect_rel_path(raw).ok_or(StatusCode::BAD_REQUEST)?;
                        vec!["git", "diff", "--", rel]
                    }
                    None => vec!["git", "diff"],
                };
                guest
                    .exec_with_timeout(REPO, &fallback_args, Vec::new(), INSPECT_TIMEOUT_SECS)
                    .await
                    .map_err(internal)?
                    .stdout
            };
            let (diff, truncated) = truncate_utf8(&raw_diff, MAX_INSPECT_DIFF_BYTES);
            Ok(Json(serde_json::json!({
                "diff": diff,
                "truncated": truncated,
            })))
        }
    }
}

pub async fn inspect(
    RoutePath(id): RoutePath<String>,
    body: Bytes,
) -> Result<Response, StatusCode> {
    relay_workspace_endpoint(&id, "/v1/inspect", body).await
}

pub async fn tools_relay(
    RoutePath(id): RoutePath<String>,
    body: Bytes,
) -> Result<Response, StatusCode> {
    relay_workspace_endpoint(&id, "/v1/internal_tools", body).await
}

async fn relay_workspace_endpoint(
    id: &str,
    path: &str,
    body: Bytes,
) -> Result<Response, StatusCode> {
    if !valid_id(id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let job = Path::new("jobs").join(id);
    if !job.is_dir() {
        return Err(StatusCode::NOT_FOUND);
    }
    let claim = Claim::read(&job).map_err(|_| StatusCode::CONFLICT)?;
    if crate::lease::now().map_err(internal)? >= claim.exp
        || ending(&job).map_err(internal)?
        || job.join("suspend").is_file()
        || !job.join("ready").is_file()
    {
        return Err(StatusCode::CONFLICT);
    }
    let socket = tool_socket(&job).map_err(internal)?;
    crate::harness::relay_send(&socket, path, "internal", body).await
}

fn runtime_dir(job: &Path) -> Result<&Path> {
    job.parent()
        .and_then(Path::parent)
        .context("missing runtime directory")
}

fn workspace_dir(job: &Path) -> Result<PathBuf> {
    let id = fs::read_to_string(job.join("workspace"))?;
    ensure!(valid_id(&id), "invalid workspace ID");
    Ok(runtime_dir(job)?.join("spaces").join(id))
}

pub struct Binding {
    directory: PathBuf,
    original: Placement,
}

impl Binding {
    pub fn current(&self) -> Result<(PathBuf, Option<String>)> {
        let placement = Placement::read(&self.directory)?;
        let job = Path::new("jobs").join(&placement.id);
        ensure!(
            placement.owner == self.original.owner
                && workspace_dir(&job)? == self.directory
                && job.join("ready").is_file()
                && !job.join("suspend").try_exists()?
                && available(&job, &Claim::read(&job)?, &engine::boot_id()?)?,
            "unavailable workspace"
        );
        self.original.disk.open(&self.directory.join("vm"))?;
        let successor = (placement.id != self.original.id).then_some(placement.id);
        Ok((tool_socket(&job)?, successor))
    }
}

pub fn bind(id: &str, session: &str, project: &str, compartment: &str) -> Result<Binding> {
    ensure!(valid_id(id), "invalid workspace placement");
    let job = Path::new("jobs").join(id);
    let directory = workspace_dir(&job)?;
    let placement = Placement::read(&directory)?;
    ensure!(
        placement.id == id
            && placement.owner.session_id == session
            && placement.owner.project == project
            && placement.owner.compartment == compartment,
        "unavailable workspace"
    );
    let binding = Binding {
        directory,
        original: placement,
    };
    ensure!(
        binding.current()?.1.is_none(),
        "workspace changed during binding"
    );
    Ok(binding)
}

pub struct PreviewTarget {
    binding: Binding,
    job: PathBuf,
}

impl PreviewTarget {
    pub fn bind(id: &str, session: &str, project: &str, compartment: &str) -> Result<Self> {
        let binding = bind(id, session, project, compartment)?;
        let job = env::current_dir()?.join("jobs").join(id);
        Ok(Self { binding, job })
    }

    pub fn check(&self, boot: &str, exp: u64) -> Result<()> {
        let placement = Placement::read(&self.binding.directory)?;
        let claim = Claim::read(&self.job)?;
        ensure!(
            placement.id == self.binding.original.id
                && placement.owner == self.binding.original.owner
                && workspace_dir(&self.job)? == env::current_dir()?.join(&self.binding.directory)
                && self.job.join("ready").is_file()
                && !self.job.join("suspend").try_exists()?
                && crate::lease::now()? < exp
                && exp <= claim.exp
                && available(&self.job, &claim, boot)?
                && engine::vm_live(&self.job)?,
            "workspace unavailable for preview"
        );
        self.binding
            .original
            .disk
            .open(&self.binding.directory.join("vm"))?;
        Ok(())
    }

    pub fn exec(&self, runtime: &Runtime, exp: u64, port: u16) -> Result<(Child, UnixStream)> {
        self.check(&runtime.boot, exp)?;
        let left = exp
            .checked_sub(crate::lease::now()?)
            .filter(|&left| left > 0)
            .context("preview expired")?;
        let state = env::current_dir()?.join(self.binding.directory.join("vm"));
        let (cancel, guard) = UnixStream::pair()?;
        let mut cmd = guest_command(&self.job, &state, &runtime.config.smolvm, "exec", true);
        cmd.args([
            "-i",
            "--timeout",
            &format!("{left}s"),
            "--",
            "/usr/bin/python3",
            "-I",
            "-S",
            "-u",
            "-c",
            include_str!("preview_relay.py"),
            &port.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        // SAFETY: The `pre_exec` closure only calls async-signal-safe `dup2` and `fcntl` on `guard`,
        // which is moved into the closure and remains open until `exec`.
        #[allow(unsafe_code)]
        unsafe {
            cmd.pre_exec(move || {
                let fd = engine::PREVIEW_CANCEL_FD;
                if libc::dup2(guard.as_raw_fd(), fd) < 0 || libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok((cmd.spawn()?, cancel))
    }
}

fn tool_socket(job: &Path) -> Result<PathBuf> {
    Ok(Path::new("tools").join(job.file_name().context("missing placement ID")?))
}

pub fn open_vm(job: &Path) -> Result<PathBuf> {
    let dir = workspace_dir(job)?;
    let _directory = engine::open_directory(&dir)?;
    let placement = Placement::read(&dir)?;
    ensure!(
        job.file_name()
            .is_some_and(|id| id == placement.id.as_str()),
        "workspace placement changed"
    );
    let vm = dir.join("vm");
    placement.disk.open(&vm)?;
    Ok(vm)
}

fn mark(job: &Path, name: &str) -> Result<()> {
    durable(&File::create_new(job.join(name))?)?;
    durable(&File::open(job)?)?;
    Ok(())
}

fn acquire(job: &Path, lease: &Lease, space: &Workspace, _prepared: bool) -> Result<PathBuf> {
    let _gate = engine::try_gate(job)?.context("workspace finalization in progress")?;
    ensure!(
        !ending(job)? && crate::lease::now()? < lease.exp,
        "workspace lease ended"
    );
    let dir = workspace_dir(job)?;
    ensure!(
        dir.file_name().is_some_and(|id| id == space.id.as_str()),
        "workspace claim mismatch"
    );
    let root = dir.parent().context("missing spaces directory")?;
    let spaces = engine::open_directory(root)?;
    let owner = Owner {
        session_id: space.session_id.clone(),
        project: space.project.clone(),
        compartment: space.compartment.clone(),
        repository: lease.repository.clone(),
        cpus: lease.cpus,
        memory_mib: lease.memory_mib,
    };
    if let Some(previous) = &space.resume_from {
        let lock = engine::open_directory(&dir)?;
        lock.try_lock()?;
        let mut placement = Placement::read(&dir)?;
        ensure!(placement.owner == owner, "workspace owner mismatch");
        let prior = job.with_file_name(previous);
        ensure!(
            placement.id == *previous
                && read_result(&prior)?.is_some()
                && prior.join("ready").is_file()
                && !prior.join("archiving").try_exists()?
                && !prior.join("archived").try_exists()?,
            "stale or unavailable placement"
        );
        placement.disk.open(&dir.join("vm"))?;
        placement.id.clone_from(&lease.sub);
        placement.previous = Some(previous.clone());
        mark(job, "acquiring")?;
        placement.write(&dir, &lock)?;
    } else {
        match fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
            Ok(_) => anyhow::bail!("workspace already exists"),
        }
        let pending = TempDir::new_in(root)?;
        let vm = pending.path().join("vm");
        fs::create_dir(&vm)?;
        engine::link_image_cache(&vm)?;
        let placement = Placement {
            id: lease.sub.clone(),
            previous: None,
            owner,
            disk: engine::State::record(&vm)?,
        };
        placement.write(pending.path(), &File::open(pending.path())?)?;
        mark(job, "acquiring")?;
        fs::rename(pending.path(), &dir)?;
        durable(&spaces)?;
    }
    Ok(dir.join("vm"))
}

pub fn cleanup(job: &Path) -> Result<bool> {
    let endpoint = runtime_dir(job)?.join(tool_socket(job)?);
    match fs::symlink_metadata(&endpoint) {
        Ok(meta) => {
            ensure!(
                meta.file_type().is_socket(),
                "unexpected workspace endpoint"
            );
            fs::remove_file(&endpoint)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    if !job.join("acquiring").try_exists()? || job.join("ready").try_exists()? {
        return Ok(true);
    }
    let dir = workspace_dir(job)?;
    let lock = match engine::open_directory(&dir) {
        Ok(lock) => lock,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e.into()),
    };
    match lock.try_lock() {
        Ok(()) => (),
        Err(fs::TryLockError::WouldBlock) => return Ok(false),
        Err(fs::TryLockError::Error(e)) => return Err(e.into()),
    }
    let mut placement = Placement::read(&dir)?;
    if !job
        .file_name()
        .is_some_and(|id| id == placement.id.as_str())
    {
        return Ok(true);
    }
    if let Some(previous) = placement.previous.take() {
        placement.id = previous;
        placement.write(&dir, &lock)?;
    } else {
        remove_disk(&dir, &lock, &placement.disk, &job.join("discarding"))?;
    }
    Ok(true)
}

fn checked_commit(output: Output) -> Result<String> {
    let commit = output.stdout.trim();
    ensure!(
        output.exit_code == 0 && crate::snapshot::valid_commit(commit),
        "cannot resolve repository commit"
    );
    Ok(commit.to_owned())
}

async fn host_ls_remote(repository: &str, url: Option<&str>) -> Option<(String, String)> {
    if !repository.contains('/') {
        return None;
    }
    let url = url?;
    let mut cmd = Command::new("git");
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .args(["ls-remote", "--symref", url, "HEAD"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(5), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    let mut branch = None;
    let mut sha = None;
    for line in stdout.lines() {
        let mut cols = line.split_whitespace();
        let first = cols.next()?;
        let second = cols.next()?;
        if first == "ref:" && cols.next() == Some("HEAD") {
            if let Some(b) = second.strip_prefix("refs/heads/") {
                branch = Some(b.to_owned());
            }
        } else if second == "HEAD" && crate::snapshot::valid_commit(first) {
            sha = Some(first.to_owned());
        }
    }
    match (branch, sha) {
        (Some(b), Some(s)) if !b.is_empty() => Some((b, s)),
        _ => None,
    }
}

pub async fn build_base(job: &Path, config: &crate::Config, digest: &str, exp: u64) -> Result<()> {
    let deadline = UNIX_EPOCH + Duration::from_secs(exp);
    let guest = Guest::temporary(job, config, deadline, Vec::new());
    let build = async {
        guest
            .manage(
                "create",
                &[
                    "--image",
                    &format!("local:{digest}"),
                    "--storage",
                    "2",
                    "--overlay",
                    "2",
                    "--cpus",
                    "1",
                    "--mem",
                    "512",
                    "--stop-on-exit",
                    "--",
                    "/bin/sleep",
                    "180",
                ],
            )
            .await?;

        guest.manage("start", &[]).await?;
        guest
            .manage(
                "exec",
                &[
                    "--timeout",
                    "30s",
                    "--",
                    "/bin/sh",
                    "-ec",
                    "test ! -e /workspace/repo; test ! -L /workspace/repo; git --version; sync",
                ],
            )
            .await?;
        ensure!(engine::vm_live(job)?, "base stopped before shutdown");
        guest.stop().await
    };
    tokio::select! {
        biased;
        _ = machine::expiry(deadline) => anyhow::bail!("base preparation timed out"),
        result = build => result,
    }
}

pub async fn standalone(
    job: &Path,
    config: &crate::Config,
    lease: &Lease,
    scope: Option<&str>,
    base: Option<String>,
) -> Result<Output> {
    let deadline = UNIX_EPOCH + Duration::from_secs(lease.exp);
    let guest_env = lease.git_stand_in_env(config.egress_gateway_url.as_deref());
    let guest = Guest::temporary(job, config, deadline, guest_env);
    let run = async {
        guest.create(config, lease, base.is_some()).await?;
        guest.manage("start", &[]).await?;
        let work = async {
            let commit = if base.is_some() {
                Some(guest.refresh(config, lease, None).await?)
            } else {
                guest.checkout(config, lease).await?;
                if lease.command.is_some() {
                    None
                } else {
                    Some(checked_commit(
                        guest
                            .exec(REPO, &["git", "rev-parse", "HEAD"], vec![])
                            .await?,
                    )?)
                }
            };
            let output = if let Some(command) = &lease.command {
                guest.start_gh_tls_proxy(config).await;
                let run_setup = !lease.skip_setup.unwrap_or(false)
                    && crate::scripts::should_rerun_setup(base.as_deref(), commit.as_deref());
                if lease.setup_script.is_some() || lease.resume_script.is_some() {
                    if run_setup {
                        guest
                            .hook(
                                crate::scripts::DEFAULT_SETUP_PATH,
                                lease.setup_script.as_deref(),
                            )
                            .await?;
                    }
                    guest
                        .hook(
                            crate::scripts::DEFAULT_RESUME_PATH,
                            lease.resume_script.as_deref(),
                        )
                        .await?;
                    guest
                        .exec(
                            REPO,
                            &[
                                "/bin/sh",
                                "-ec",
                                r#"cat >/tmp/ap-command
test "$(wc -c </tmp/ap-command)" = "$1"
exec /bin/sh /tmp/ap-command </dev/null"#,
                                "sh",
                                &command.len().to_string(),
                            ],
                            command.as_bytes().to_vec(),
                        )
                        .await?
                } else {
                    let setup = if run_setup {
                        crate::scripts::DEFAULT_SETUP_PATH
                    } else {
                        ""
                    };
                    guest
                        .exec(
                            REPO,
                            &[
                                "/bin/sh",
                                "-ec",
                                machine::START,
                                "sh",
                                "",
                                &command.len().to_string(),
                                setup,
                            ],
                            command.as_bytes().to_vec(),
                        )
                        .await?
                }
            } else if let Some(catalog_setup) = lease.setup_script.as_deref() {
                guest
                    .exec(
                        REPO,
                        &[
                            "/bin/sh",
                            "-ec",
                            crate::snapshot::catalog_setup_command(),
                            "sh",
                            crate::scripts::DEFAULT_SETUP_PATH,
                        ],
                        catalog_setup.as_bytes().to_vec(),
                    )
                    .await?
            } else {
                let setup_cmd = crate::snapshot::setup_command(None)?;
                guest
                    .exec(REPO, &["/bin/sh", "-ec", &setup_cmd], vec![])
                    .await?
            };
            Ok::<_, anyhow::Error>((commit, output))
        }
        .await;
        ensure!(engine::vm_live(job)?, "sandbox stopped before shutdown");
        guest.stop().await?;
        let (commit, output) = work?;
        if lease.command.is_none() && output.exit_code == 0 {
            crate::snapshot::seal(
                job,
                lease,
                scope.context("missing build scope")?,
                &commit.context("missing build commit")?,
            )?;
        }
        Ok(output)
    };
    tokio::select! {
        biased;
        _=machine::expiry(deadline)=>Ok(Output::failure("compute lease expired")),
        result=run=>result,
    }
}

pub async fn run(
    job: &Path,
    config: &crate::Config,
    lease: &Lease,
    space: &Workspace,
    scope: &str,
) -> Result<()> {
    let state = acquire(job, lease, space, config.sandbox_base)?;
    let deadline = UNIX_EPOCH + Duration::from_secs(lease.exp);
    let guest_env = lease.git_stand_in_env(config.egress_gateway_url.as_deref());
    let guest = Arc::new(Guest {
        smolvm: config.smolvm.clone(),
        state,
        job: job.to_owned(),
        token: Some(space.token_sha256.clone()),
        env: guest_env,
        gh_tls_proxy: AtomicBool::new(false),
        deadline,
        busy: RwLock::new(()),
        file_worker: Mutex::new(None),
        file_worker_disabled: AtomicBool::new(false),
    });
    let serve = async {
        guest.prepare(config, lease, space, scope).await?;
        let endpoint = tool_socket(job)?;
        fs::create_dir_all(endpoint.parent().context("missing tools directory")?)?;
        let listener = UnixListener::bind(&endpoint)?;
        let app = Router::new()
            .route("/v1/tools", post(tool))
            .route("/v1/internal_tools", post(internal_tool))
            .route("/v1/inspect", post(inspect_tool))
            .layer(DefaultBodyLimit::max(512 * 1024))
            .with_state(guest.clone());
        {
            let _gate = engine::try_gate(job)?.context("workspace finalization in progress")?;
            ensure!(
                !ending(job)? && SystemTime::now() < deadline,
                "workspace lease ended"
            );
            ensure!(
                engine::vm_live(job)?,
                "workspace VM stopped before readiness"
            );
            mark(job, "ready")?;
        }
        tokio::select! {
            result=axum::serve(listener,app)=>{result?;anyhow::bail!("tool listener stopped")},
            result=wait_for_suspend(&guest)=>result,
        }
    };
    let run = async {
        let result = serve.await;
        guest.stop().await?;
        result
    };
    tokio::select! {
        biased;
        _=machine::expiry(deadline)=>anyhow::bail!("compute lease expired"),
        result=run=>result,
    }
}

async fn wait_for_suspend(guest: &Guest) -> Result<()> {
    loop {
        sleep(Duration::from_millis(250)).await;
        ensure!(
            engine::vm_live(&guest.job)?,
            "workspace VM stopped unexpectedly"
        );
        if guest.job.join("suspend").try_exists()? {
            let _idle = guest.busy.write().await;
            return Ok(());
        }
    }
}

async fn fetch_scratch_bundle(url: &str) -> Result<Vec<u8>> {
    let (use_tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("unsupported scratch_git_url scheme");
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        let end = h
            .find(']')
            .context("invalid IPv6 host in scratch_git_url")?;
        let host = &h[..end];
        let port = h[end + 1..]
            .strip_prefix(':')
            .map(str::parse::<u16>)
            .transpose()
            .context("invalid port in scratch_git_url")?
            .unwrap_or(if use_tls { 443 } else { 80 });
        (host.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (
            h.to_owned(),
            p.parse::<u16>()
                .context("invalid port in scratch_git_url")?,
        )
    } else {
        (authority.to_owned(), if use_tls { 443 } else { 80 })
    };

    let req = Request::builder()
        .method("GET")
        .uri(path_and_query)
        .header(header::HOST, authority)
        .header(header::ACCEPT, "application/octet-stream")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))?;

    let tcp = timeout(
        Duration::from_secs(10),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    .context("scratch git connect timeout")??;

    let (status, body) = if use_tls {
        let mut roots = RootCertStore::empty();
        for ca_path in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/ssl/cert.pem",
            "/etc/pki/tls/certs/ca-bundle.crt",
        ] {
            if let Ok(iter) = CertificateDer::pem_file_iter(ca_path) {
                for cert in iter.flatten() {
                    let _ = roots.add(cert);
                }
                if !roots.is_empty() {
                    break;
                }
            }
        }
        ensure!(
            !roots.is_empty(),
            "no system CA certificates found for https scratch_git_url"
        );
        let tls_cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(host)
            .map_err(|_| anyhow::anyhow!("invalid TLS server name in scratch_git_url"))?;
        let tls = timeout(Duration::from_secs(10), connector.connect(server_name, tcp))
            .await
            .context("scratch git TLS handshake timeout")??;
        let (mut sender, conn) = http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = timeout(Duration::from_secs(30), sender.send_request(req))
            .await
            .context("scratch git request timeout")??;
        let status = resp.status();
        let collected = timeout(
            Duration::from_secs(30),
            Limited::new(resp.into_body(), MAX_SCRATCH_BUNDLE_BYTES).collect(),
        )
        .await
        .context("scratch git body read timeout")?
        .map_err(|e| anyhow::anyhow!("scratch git body read failed: {e}"))?;
        (status, collected.to_bytes())
    } else {
        let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = timeout(Duration::from_secs(30), sender.send_request(req))
            .await
            .context("scratch git request timeout")??;
        let status = resp.status();
        let collected = timeout(
            Duration::from_secs(30),
            Limited::new(resp.into_body(), MAX_SCRATCH_BUNDLE_BYTES).collect(),
        )
        .await
        .context("scratch git body read timeout")?
        .map_err(|e| anyhow::anyhow!("scratch git body read failed: {e}"))?;
        (status, collected.to_bytes())
    };

    ensure!(
        status == StatusCode::OK,
        "scratch git bundle fetch returned HTTP {}",
        status.as_u16()
    );
    ensure!(
        body.starts_with(b"# v2 git bundle\n") || body.starts_with(b"# v3 git bundle\n"),
        "scratch git endpoint did not return a valid git bundle"
    );
    Ok(body.to_vec())
}

fn is_transient_git_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    [
        "returned error: 502",
        "returned error: 503",
        "returned error: 504",
        "502 bad gateway",
        "503 service unavailable",
        "504 gateway timeout",
        "connection reset by peer",
        "failed to connect",
        "empty reply from server",
        "remote end hung up unexpectedly",
    ]
    .iter()
    .any(|pattern| lower.contains(pattern))
}
