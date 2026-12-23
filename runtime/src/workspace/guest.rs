use super::{GUEST_BIN, PrepareFailure, REPO, Tool};
use crate::{
    engine,
    lease::Lease,
    machine::{self, Output},
};
use anyhow::{Context, Result, ensure};
use std::{
    env,
    fs,
    os::unix::fs::FileTypeExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::{Mutex, RwLock},
    time::{Instant, sleep},
};

#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;

pub(super) struct ToolWorker {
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

use serde::Deserialize;

pub(super) struct Guest {
    pub(super) smolvm: PathBuf,
    pub(super) state: PathBuf,
    pub(super) job: PathBuf,
    pub(super) token: Option<String>,
    pub(super) env: Vec<(String, String)>,
    pub(super) gh_tls_proxy: AtomicBool,
    pub(super) fixed_deadline: Option<SystemTime>,
    pub(super) busy: RwLock<()>,
    pub(super) file_worker: Mutex<Option<ToolWorker>>,
    pub(super) file_worker_disabled: AtomicBool,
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

pub(super) fn guest_command(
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
    pub(super) fn temporary(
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
            fixed_deadline: Some(deadline),
            busy: RwLock::new(()),
            file_worker: Mutex::new(None),
            file_worker_disabled: AtomicBool::new(false),
        }
    }

    pub(super) fn lease_deadline(&self) -> Result<SystemTime> {
        if let Some(deadline) = self.fixed_deadline {
            return Ok(deadline);
        }
        Ok(std::time::UNIX_EPOCH
            + Duration::from_secs(crate::reservations::Claim::read(&self.job)?.exp))
    }

    fn command_timeout(&self, max_secs: u64) -> Result<u64> {
        let left = self.lease_deadline()?.duration_since(SystemTime::now())?;
        if self.token.is_some() && self.job.join("renewable").is_file() {
            return Ok(max_secs);
        }
        Ok(left.as_secs().min(max_secs))
    }

    fn command(&self, operation: &str) -> Command {
        guest_command(&self.job, &self.state, &self.smolvm, operation, false)
    }

    pub(super) async fn manage(&self, op: &str, args: &[&str]) -> Result<()> {
        let output = self.command(op).args(args).output().await?;
        ensure!(
            output.status.success(),
            "machine {op} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    pub(super) async fn exec(&self, dir: &str, args: &[&str], data: Vec<u8>) -> Result<Output> {
        let cap = if self.token.is_some() {
            engine::TOOL_EXEC_TIMEOUT_SECS
        } else {
            3600
        };
        self.exec_with_timeout(dir, args, data, cap).await
    }

    pub(super) async fn exec_with_timeout(
        &self,
        dir: &str,
        args: &[&str],
        data: Vec<u8>,
        max_secs: u64,
    ) -> Result<Output> {
        let left = self.command_timeout(max_secs)?;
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

    pub(super) async fn create(
        &self,
        config: &crate::Config,
        lease: &Lease,
        snapshot: bool,
    ) -> Result<()> {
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
            machine::STORAGE_GIB.to_string(),
            "--overlay".to_owned(),
            machine::OVERLAY_GIB.to_string(),
            "--cpus".to_owned(),
            lease.cpus.to_string(),
            "--mem".to_owned(),
            lease.memory_mib.to_string(),
        ]);
        let boot = env::current_dir()?.join("harnesses/boot");
        if boot.join("ap-harness-guest").is_file() {
            ensure!(
                !boot.as_os_str().as_encoded_bytes().contains(&b':'),
                "invalid harness boot mount path"
            );
            args.extend(["-v".to_owned(), format!("{}:/boot-ap:ro", boot.display())]);
        }
        args.extend([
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

    async fn close_file_worker(&self) {
        if let Some(mut worker) = self.file_worker.lock().await.take() {
            drop(worker.stdin);
            let _ = tokio::time::timeout(Duration::from_secs(2), worker.child.wait()).await;
            let _ = worker.child.kill().await;
            let _ = worker.child.wait().await;
        }
    }

    async fn spawn_file_worker(&self) -> Result<ToolWorker> {
        let left = self.command_timeout(110)?;
        ensure!(left > 2, "workspace lease expiring");
        let mut cmd = self.command("exec");
        cmd.args([
            "-i",
            "-w",
            REPO,
            "--timeout",
            &format!("{left}s"),
            "--",
            GUEST_BIN,
            "sandbox-tool-worker",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take().context("missing file worker stdin")?;
        let mut stdout = BufReader::new(child.stdout.take().context("missing file worker stdout")?);
        let mut ready = String::new();
        let ready_res =
            tokio::time::timeout(Duration::from_secs(2), stdout.read_line(&mut ready)).await;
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

    pub(super) async fn run_file_tool(&self, request: &Tool) -> Result<Output> {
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
            let n = tokio::time::timeout(Duration::from_secs(30), worker.stdout.read_line(&mut resp))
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

    pub(super) async fn trim(&self) -> Result<()> {
        let path = crate::snapshot::machine_dir(&self.state)?.join("agent.sock");
        #[cfg(target_os = "linux")]
        let socket = rustix::fs::open(
            &path,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        )?;
        #[cfg(target_os = "linux")]
        let path = PathBuf::from(format!("/proc/self/fd/{}", socket.as_raw_fd()));
        ensure!(
            fs::metadata(&path)?.file_type().is_socket(),
            "invalid guest socket"
        );
        let mut agent = tokio::net::UnixStream::connect(path).await?;
        let request = br#"{"method":"vm_exec","command":["fstrim","-a"],"timeout_ms":4000}"#;
        agent.write_u32(request.len().try_into()?).await?;
        agent.write_all(request).await?;
        let len = agent.read_u32().await?;
        ensure!(len <= 4096, "oversized trim response");
        let mut buf = vec![0; len as usize];
        agent.read_exact(&mut buf).await?;
        let response: serde_json::Value = serde_json::from_slice(&buf)?;
        ensure!(
            response["status"] == "completed" && response["exit_code"] == 0,
            "guest trim failed"
        );
        Ok(())
    }

    pub(super) async fn stop(&self) -> Result<()> {
        self.close_file_worker().await;
        if engine::vm_live(&self.job)? {
            self.manage("stop", &[]).await?;
            while engine::vm_live(&self.job)? {
                sleep(Duration::from_millis(25)).await;
            }
        }
        Ok(())
    }

    pub(super) async fn hook(&self, path: &str, catalog_script: Option<&str>) -> Result<()> {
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
