mod base;
mod engine;
mod harness;
mod machine;
mod nomad;
mod preview;
mod renewal;
mod reservations;
mod snapshot;
mod workspace;

use ap_runtime::{cgroup, egress, harness_adapter, lease, scripts};

use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ed25519_dalek::{VerifyingKey, pkcs8::DecodePublicKey};
use lease::{Lease, valid_id};
use machine::Output;
use reservations::{
    Allocation, Claim, Completion, Kind, MAX_CPUS, MAX_MEMORY_MIB, Reservations, durable, finish,
    read_result, reconcile,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, File},
    io::{self, Read},
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Path as FsPath, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{io::AsyncWriteExt, net::UnixListener, process::Command};

pub(crate) const MAX_LEASE_BODY_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    host_id: String,
    smolvm: PathBuf,
    max_cpus: Option<u32>,
    max_memory_mib: Option<u32>,
    sandbox_sha256: Option<String>,
    docker: Option<harness::docker::Docker>,
    #[serde(default)]
    sandbox_base: bool,
    #[serde(default)]
    nomad: bool,
    #[serde(default)]
    mcp_gateway_url: Option<String>,
    #[serde(default)]
    broker_url: Option<String>,
    #[serde(default)]
    egress_gateway_url: Option<String>,
    #[serde(default)]
    egress_bind_cidr: Option<String>,
    #[serde(default)]
    preview_tunnel_addr: Option<String>,
    #[serde(default)]
    agy_home: Option<PathBuf>,
    #[serde(default)]
    harness_pool: bool,
}

impl Config {
    fn use_harness_pool(&self) -> bool {
        self.harness_pool && !self.nomad && self.docker.is_none()
    }

    fn sandbox_identity(&self) -> &str {
        self.sandbox_sha256.as_deref().unwrap_or(machine::IMAGE)
    }

    fn prepared_image_digest(&self) -> Result<&str> {
        ensure!(self.sandbox_base, "sandbox_base is not enabled");
        self.sandbox_sha256
            .as_deref()
            .context("sandbox_base requires sandbox_sha256")
    }

    fn sandbox_image(&self) -> Result<String> {
        let path = env::current_dir()?.join("sandbox.tar");
        let Some(expected) = &self.sandbox_sha256 else {
            match fs::symlink_metadata(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(machine::IMAGE.into()),
                Err(e) => return Err(e).context("checking sandbox.tar"),
                Ok(_) => anyhow::bail!("sandbox.tar has no configured digest"),
            }
        };
        let mut archive = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .context("opening sandbox.tar")?;
        let meta = archive.metadata()?;
        ensure!(meta.is_file() && meta.len() > 0, "invalid sandbox.tar");
        let mut hash = Sha256::new();
        io::copy(&mut archive, &mut hash)?;
        ensure!(
            &format!("{:x}", hash.finalize()) == expected,
            "sandbox.tar digest mismatch"
        );
        Ok(path
            .to_str()
            .context("invalid sandbox image path")?
            .to_owned())
    }
}

struct Runtime {
    config: Config,
    key: VerifyingKey,
    authorization: [u8; 32],
    boot: String,
    executable: PathBuf,
    reservations: Mutex<Reservations>,
    previews: preview::Registry,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Launch {
    lease: String,
}

#[derive(Serialize)]
struct Sandbox {
    sandbox_id: String,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_ready: Option<bool>,
    #[serde(flatten)]
    output: Option<Output>,
}

pub(crate) enum ApiError {
    Status(StatusCode),
    CapacityExhausted,
}

impl From<StatusCode> for ApiError {
    fn from(status: StatusCode) -> Self {
        Self::Status(status)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            Self::Status(status) => status.into_response(),
            Self::CapacityExhausted => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error": "capacity_exhausted"})),
            )
                .into_response(),
        }
    }
}

type ApiResult = Result<Json<Sandbox>, StatusCode>;

fn internal(error: impl std::fmt::Display) -> StatusCode {
    eprintln!("runtime: {error:#}");
    StatusCode::INTERNAL_SERVER_ERROR
}

async fn authenticate(
    State(runtime): State<Arc<Runtime>>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let mut headers = req.headers().get_all(AUTHORIZATION).iter();
    let actual = headers.next().ok_or(StatusCode::UNAUTHORIZED)?;
    let hash = Sha256::digest(actual.as_bytes());
    if headers.next().is_some() || !bool::from(runtime.authorization.ct_eq(&hash)) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(next.run(req).await)
}

async fn status(State(runtime): State<Arc<Runtime>>, Path(id): Path<String>) -> ApiResult {
    if !valid_id(&id) {
        return Err(StatusCode::NOT_FOUND);
    }
    let job = FsPath::new("jobs").join(&id);
    if !job.try_exists().map_err(internal)? || job.join("harness").try_exists().map_err(internal)? {
        return Err(StatusCode::NOT_FOUND);
    }
    let claim = Claim::read(&job).map_err(internal)?;
    let is_workspace = job.join("workspace").is_file();
    let mut result = reconcile(&job, &claim, &runtime.boot).map_err(internal)?;
    if is_workspace
        && result.is_none()
        && !workspace::available(&job, &claim, &runtime.boot).map_err(internal)?
    {
        result = read_result(&job).map_err(internal)?;
        if result.is_none() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    if result.is_none() && claim.nomad && !job.join("allocation").try_exists().map_err(internal)? {
        return Err(StatusCode::ACCEPTED);
    }
    let status = match &result {
        Some(_) if is_workspace && job.join("archived").is_file() => "archived",
        Some(result) if result.suspended => "suspended",
        Some(_) => "exited",
        None if is_workspace && !job.join("ready").is_file() => "starting",
        None => "running",
    };
    Ok(Json(Sandbox {
        sandbox_id: id,
        status,
        workspace_ready: if is_workspace && status == "exited" {
            Some(job.join("ready").try_exists().map_err(internal)?)
        } else {
            None
        },
        output: result.map(|r| r.output),
    }))
}

async fn cancel(
    State(runtime): State<Arc<Runtime>>,
    Path(id): Path<String>,
    Json(body): Json<Launch>,
) -> ApiResult {
    lease::LifecycleGrant::verify(
        &body.lease,
        &runtime.key,
        &runtime.config.host_id,
        &id,
        "ap-cancel+jwt",
    )
    .await
    .map_err(|_| StatusCode::FORBIDDEN)?;
    reservations::cancel_command(&FsPath::new("jobs").join(&id), &runtime.boot)?;
    let mut response = status(State(runtime), Path(id)).await?;
    response.0.output = None;
    Ok(response)
}

async fn launch(
    State(runtime): State<Arc<Runtime>>,
    Json(body): Json<Launch>,
) -> Result<Json<Sandbox>, ApiError> {
    let lease = Lease::verify(&body.lease, &runtime.key, &runtime.config.host_id)
        .await
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let scope = snapshot::scope(&lease, &runtime.key, runtime.config.sandbox_identity())
        .map_err(internal)?;
    let allocation = Allocation {
        nomad: runtime.config.nomad,
        sub: &lease.sub,
        jti: &lease.jti,
        exp: lease.exp,
        cpus: lease.cpus,
        memory_mib: lease.memory_mib,
        kind: match (&lease.workspace, &lease.snapshot, &scope) {
            (Some(w), _, _) => Kind::Workspace(&w.id),
            (_, Some(s), Some(scope)) if s.build => Kind::Snapshot(scope),
            (_, Some(_), _) => Kind::ManagedCommand,
            _ if runtime.config.sandbox_base => Kind::ManagedCommand,
            _ => Kind::Command,
        },
    };
    start(&runtime, allocation, body)?;
    let mut response = status(State(runtime), Path(lease.sub)).await?;
    response.0.output = None;
    Ok(response)
}

fn start(runtime: &Runtime, allocation: Allocation<'_>, body: Launch) -> Result<(), ApiError> {
    let id = allocation.sub;
    let exp = allocation.exp;
    let lock = runtime.reservations.lock().map_err(internal)?.reserve(
        allocation,
        &body.lease,
        runtime.config.max_cpus.unwrap_or(MAX_CPUS),
        runtime.config.max_memory_mib.unwrap_or(MAX_MEMORY_MIB),
        &runtime.executable,
    )?;
    if let Some(lock) = lock {
        if runtime.config.nomad {
            return nomad::queue(id, lock, body.lease, exp)
                .map_err(internal)
                .map_err(Into::into);
        }
        let mut cmd = Command::new(&runtime.executable);
        cmd.args([".", "supervise", id])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::from(lock))
            .process_group(0);
        if let Some(cgroup_events) = env::var_os("AP_RUNTIME_CGROUP_MEMORY_EVENTS") {
            cmd.env("AP_RUNTIME_CGROUP_MEMORY_EVENTS", cgroup_events);
        }
        let mut child = cmd.spawn().map_err(internal)?;
        let mut input = child
            .stdin
            .take()
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        tokio::spawn(async move {
            if let Err(error) = input.write_all(body.lease.as_bytes()).await {
                internal(error);
            }
            drop(input);
            match child.wait().await {
                Ok(exit) if exit.success() => (),
                Ok(exit) => {
                    internal(exit);
                }
                Err(e) => {
                    internal(e);
                }
            }
        });
    }
    Ok(())
}

async fn supervise(mut config: Config, key: VerifyingKey, id: &str, signed: String) -> Result<()> {
    ensure!(valid_id(id), "invalid sandbox ID");
    let runtime_dir = env::current_dir()?;
    let job = runtime_dir.join("jobs").join(id);
    let claim = Claim::read(&job)?;
    let oom_baseline = cgroup::OomBaseline::capture();
    let mut lease_memory_mib: Option<u32> = None;
    let start = async {
        ensure!(claim.matches(&signed), "lease does not match its claim");
        if cfg!(target_os = "linux")
            && config.docker.is_none()
            && (job.join("harness").is_file() || job.join("workspace").is_file())
        {
            File::create_new(job.join("renewable"))?;
        }
        if job.join("harness").try_exists()? {
            return harness::supervise(&job, &config, &key, &signed).await;
        }
        let lease = Lease::verify(&signed, &key, &config.host_id).await?;
        ensure!(lease.sub == id, "lease does not match job");
        lease_memory_mib = Some(lease.memory_mib);
        let _sandbox_egress = if let (Some(upstream_url), Some(attestation)) = (
            config.egress_gateway_url.as_deref(),
            lease.egress_attestation.as_deref(),
        ) {
            let seed_id = lease
                .workspace
                .as_ref()
                .map(|w| w.id.as_str())
                .unwrap_or(lease.sub.as_str());
            let bind_cidr = config.egress_bind_cidr.clone().or_else(|| {
                env::var("AP_EGRESS_BIND_CIDR")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            });
            let forwarder = egress::SandboxEgress::start_with_renewal(
                &runtime_dir.join("egress-ips"),
                bind_cidr.as_deref(),
                seed_id,
                upstream_url,
                attestation,
                lease
                    .workspace
                    .as_ref()
                    .map(|_| job.join("egress-attestation")),
            )
            .await?;
            config.egress_gateway_url = Some(forwarder.url().to_owned());
            Some(forwarder)
        } else {
            None
        };
        let scope = snapshot::scope(&lease, &key, config.sandbox_identity())?;
        if let Some(space) = &lease.workspace {
            workspace::run(
                &job,
                &config,
                &lease,
                space,
                scope.as_deref().context("missing workspace scope")?,
            )
            .await?;
            return Ok(Completion::suspended());
        }
        let pinned_commit = if let Some(scope) = &scope {
            snapshot::pin(&job, &engine::State::path(&job), scope, &lease)?
        } else {
            None
        };
        if config.sandbox_base || lease.requires_standalone() || pinned_commit.is_some() {
            return Ok(Completion::exited(
                workspace::standalone(&job, &config, &lease, scope.as_deref(), pinned_commit)
                    .await?,
            ));
        }
        Ok(Completion::exited(
            machine::run(&job, &config, lease).await?,
        ))
    };
    let result = match start.await {
        Ok::<_, anyhow::Error>(result) => result,
        Err(error) => {
            eprintln!("workload {id}: {error}");
            if lease::now()? >= Claim::read(&job)?.exp {
                Completion::exited(Output::failure("compute lease expired"))
            } else if oom_baseline
                .as_ref()
                .is_some_and(cgroup::OomBaseline::oom_killed)
            {
                let reason = match lease_memory_mib {
                    Some(mib) => cgroup::oom_message(mib),
                    None => "sandbox killed by out-of-memory (cgroup oom_kill)".to_owned(),
                };
                Completion::exited(Output::failure(&reason))
            } else if let Some(failure) = error.downcast_ref::<workspace::PrepareFailure>() {
                Completion::exited(Output::failure(&failure.to_string()))
            } else if let Some(failure) = error.downcast_ref::<workspace::VmFailure>() {
                Completion::exited(Output::failure(&failure.to_string()))
            } else {
                Completion::exited(Output::failure("sandbox failed to start"))
            }
        }
    };
    while !finish(&job, &claim, true, &result)? {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut args = env::args_os();
    let executable = PathBuf::from(args.next().context("missing executable")?);
    if executable
        .file_name()
        .is_some_and(|name| name == engine::ENTRY)
    {
        return engine::enter(&executable, args);
    }
    serve(args)
}

#[tokio::main(flavor = "current_thread")]
async fn serve(mut args: impl Iterator<Item = std::ffi::OsString>) -> Result<()> {
    let dir = args
        .next()
        .context("usage: ap-runtime <private directory>")?;
    env::set_current_dir(&dir)?;
    let meta = fs::metadata(".")?;
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    #[allow(unsafe_code)]
    let uid = unsafe { libc::geteuid() };
    ensure!(
        uid != 0 && meta.uid() == uid && meta.mode() & 0o077 == 0,
        "use a private directory owned by a non-root user"
    );
    let config: Config = serde_json::from_slice(&fs::read("runtime.json")?)?;
    ensure!(
        config.smolvm.is_absolute()
            && config.smolvm.is_file()
            && !config.host_id.is_empty()
            && (1..=64).contains(&config.max_cpus.unwrap_or(MAX_CPUS))
            && (1..=128 * 1024).contains(&config.max_memory_mib.unwrap_or(MAX_MEMORY_MIB))
            && config
                .mcp_gateway_url
                .as_deref()
                .is_none_or(|url| url.starts_with("http://") || url.starts_with("unix:///"))
            && config
                .broker_url
                .as_deref()
                .is_none_or(|url| {
                    url.starts_with("http://")
                        || url.starts_with("https://")
                        || url.starts_with("unix:///")
                })
            && config
                .egress_gateway_url
                .as_deref()
                .is_none_or(|url| url.starts_with("http://") || url.starts_with("https://"))
            && config
                .preview_tunnel_addr
                .as_deref()
                .is_none_or(|addr| !addr.trim().is_empty())
            && config
                .agy_home
                .as_ref()
                .is_none_or(|path| path.is_absolute() && path.is_dir()),
        "invalid runtime configuration"
    );
    let mode = args.next();
    if let Some(action @ ("prepare-sandbox-base" | "seal-sandbox-base")) =
        mode.as_deref().and_then(|s| s.to_str())
    {
        ensure!(args.next().is_none(), "unexpected {action} arguments");
        let lock = File::create("runtime.lock")?;
        lock.try_lock()
            .context("another runtime owns this directory")?;
        engine::check_version(&config.smolvm)?;
        let digest = config.prepared_image_digest()?;
        if action == "prepare-sandbox-base" {
            base::prepare(&config, digest).await?;
        }
        return base::seal(digest);
    }
    let key = VerifyingKey::from_public_key_pem(&fs::read_to_string("broker.pem")?)?;
    if let Some(mode) = mode {
        let id = args.next().context("missing sandbox ID")?;
        let id = id.to_str().context("invalid sandbox ID")?;
        if mode == "allocated" && config.nomad {
            let alloc = args.next().context("missing allocation ID")?;
            ensure!(args.next().is_none(), "unexpected allocation arguments");
            let (_lock, signed) =
                nomad::receive(id, alloc.to_str().context("invalid allocation ID")?)?;
            let sink = File::options().write(true).open("/dev/null")?;
            rustix::stdio::dup2_stdout(&sink)?;
            rustix::stdio::dup2_stderr(&sink)?;
            return supervise(config, key, id, signed).await;
        }
        ensure!(
            mode == "supervise" && !config.nomad && args.next().is_none(),
            "unknown arguments"
        );
        let mut signed = String::new();
        io::stdin()
            .take((MAX_LEASE_BODY_BYTES + 1) as u64)
            .read_to_string(&mut signed)?;
        return supervise(config, key, id, signed).await;
    }
    let lock = File::create("runtime.lock")?;
    lock.try_lock()
        .context("another runtime owns this directory")?;
    for dir in [
        "jobs",
        "pending",
        "spaces",
        "sessions",
        "snapshots",
        engine::IMAGE_CACHE,
        engine::IMAGE_SEEDS,
    ] {
        fs::create_dir_all(dir)?;
        ensure!(
            fs::symlink_metadata(dir)?.is_dir(),
            "unexpected runtime directory at {dir}"
        );
    }
    engine::check_version(&config.smolvm)?;
    if config.sandbox_base {
        base::open(config.prepared_image_digest()?)?;
    } else {
        config.sandbox_image()?;
    }
    if let Some(docker) = &config.docker {
        docker.preflight().await?;
    }
    let boot = engine::boot_id()?;
    let executable = env::current_exe()?;
    durable(&File::open(".")?)?;
    let reservations = Mutex::new(Reservations::open(boot.clone())?);
    let token = fs::read_to_string("provisioner.token")?;
    let token = token.trim();
    ensure!(
        token.len() >= 32 && token.bytes().all(|b| b.is_ascii_graphic()),
        "invalid provisioner token"
    );
    let authorization = Sha256::digest(format!("Bearer {token}")).into();
    let runtime = Arc::new(Runtime {
        config,
        key,
        authorization,
        boot,
        executable,
        reservations,
        previews: preview::Registry::default(),
    });
    let reaper = runtime.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            match reaper.reservations.lock() {
                Ok(mut reservations) => reservations.reap(),
                Err(error) => {
                    internal(error);
                    return;
                }
            }
        }
    });
    if runtime.config.docker.is_none() {
        let smolvm = runtime.config.smolvm.clone();
        let agy_home = runtime.config.agy_home.clone();
        let enable_pool = runtime.config.use_harness_pool();
        tokio::spawn(async move {
            harness::prewarm_image_seeds(smolvm.clone()).await;
            if enable_pool {
                harness::pool::run(smolvm, agy_home).await;
            }
        });
    }
    let (harnesses, sandboxes) = if runtime.config.nomad {
        ("/v1/nomad/harnesses", "/v1/nomad/sandboxes")
    } else {
        ("/v1/harnesses", "/v1/sandboxes")
    };
    let routes = Router::new()
        .route("/v1/{kind}/{id}/renew", post(renewal::renew))
        .route(harnesses, post(harness::launch))
        .route("/v1/harnesses/{id}", get(harness::status))
        .route("/v1/harnesses/{id}/suspend", post(harness::suspend))
        .route(sandboxes, post(launch))
        .route("/v1/sandboxes/{id}", get(status))
        .route("/v1/sandboxes/{id}/cancel", post(cancel))
        .route("/v1/sandboxes/{id}/suspend", post(workspace::suspend))
        .route("/v1/sandboxes/{id}/archive", post(workspace::archive))
        .route("/v1/sandboxes/{id}/tools", post(workspace::tools_relay))
        .route("/v1/previews", post(preview::register))
        .layer(middleware::from_fn_with_state(
            runtime.clone(),
            authenticate,
        ))
        .route("/v1/harnesses/{id}/pane", post(harness::pane::forward))
        .layer(DefaultBodyLimit::max(MAX_LEASE_BODY_BYTES))
        .with_state(runtime);
    if fs::exists("runtime.sock")? {
        ensure!(
            fs::symlink_metadata("runtime.sock")?
                .file_type()
                .is_socket(),
            "unexpected file at runtime.sock"
        );
        fs::remove_file("runtime.sock")?;
    }
    let listener = UnixListener::bind("runtime.sock")?;
    axum::serve(listener, routes).await?;
    Ok(())
}
