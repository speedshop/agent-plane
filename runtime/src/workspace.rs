mod git;
mod guest;
mod placement;
mod tools;

pub use placement::{Binding, PreviewTarget, bind, cleanup, open_vm};
pub use tools::tools_relay;

use crate::{
    ApiResult, Launch, Runtime, engine, internal,
    lease::{Lease, LifecycleGrant, Workspace},
    machine::{self, Output},
    reservations::{Claim, ending, read_result, supervisor_live},
    status,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path as RoutePath, State},
    http::StatusCode,
    routing::post,
};
use git::checked_commit;
use guest::Guest;
use placement::{acquire, discard, mark, tool_socket};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    path::Path,
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::UnixListener,
    sync::{Mutex, RwLock},
    time::{sleep, timeout},
};
use tools::{internal_tool, tool};

const REPO: &str = "/workspace/repo";
const GUEST_BIN: &str = "/boot-ap/ap-harness-guest";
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

#[derive(Debug)]
pub(crate) struct VmFailure(pub(crate) String);

impl std::fmt::Display for VmFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for VmFailure {}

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
        #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
        env: std::collections::BTreeMap<String, String>,
    },
    Read {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offset: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u64>,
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
                    &machine::STORAGE_GIB.to_string(),
                    "--overlay",
                    &machine::OVERLAY_GIB.to_string(),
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
            guest.configure_git_egress(config, lease, false).await?;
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
                                crate::scripts::guest_exec_command_script(),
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
        if !engine::vm_live(job)? {
            return Err(VmFailure("sandbox VM stopped unexpectedly".to_owned()).into());
        }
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
        fixed_deadline: None,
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
            .layer(DefaultBodyLimit::max(512 * 1024))
            .with_state(guest.clone());
        {
            let _gate = engine::try_gate(job)?.context("workspace finalization in progress")?;
            ensure!(
                !ending(job)? && SystemTime::now() < deadline,
                "workspace lease ended"
            );
            if !engine::vm_live(job)? {
                return Err(VmFailure("workspace VM stopped before readiness".to_owned()).into());
            }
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
        _=crate::renewal::expiry(job, lease.exp)=>anyhow::bail!("compute lease expired"),
        result=run=>result,
    }
}

async fn wait_for_suspend(guest: &Guest) -> Result<()> {
    loop {
        sleep(Duration::from_millis(250)).await;
        if !engine::vm_live(&guest.job)? {
            return Err(VmFailure("workspace VM stopped unexpectedly".to_owned()).into());
        }
        if guest.job.join("suspend").try_exists()? {
            let _idle = guest.busy.write().await;
            match timeout(Duration::from_secs(5), guest.trim()).await {
                Ok(Ok(())) => (),
                Ok(Err(error)) => eprintln!("workspace trim skipped: {error}"),
                Err(_) => eprintln!("workspace trim timed out"),
            }
            return Ok(());
        }
    }
}
