mod demand;
pub(crate) mod docker;
pub(crate) mod pane;
pub mod pool;
mod relay;
pub(crate) use relay::send as relay_send;

use crate::{
    Config, Launch, Runtime, engine, internal,
    lease::{self, LifecycleGrant, valid_id},
    machine::{self, Output},
    reservations::{Allocation, Claim, Completion, Kind, durable, ending, read_result, reconcile},
    start, workspace,
};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json,
    extract::{Path as RoutePath, State},
    http::StatusCode,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, File},
    io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tempfile::{NamedTempFile, TempDir};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    time::{sleep, timeout},
};

const GUEST_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    aud: String,
    jti: String,
    sub: String,
    session_id: String,
    project: String,
    compartment: String,
    iat: u64,
    exp: u64,
    harness: String,
    interface: String,
    model_id: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    sandbox_id: Option<String>,
    cpus: u8,
    memory_mib: u32,
    sealed: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bootstrap {
    generation: u64,
    pane_token: String,
    model_token: String,
    tool_token: Option<String>,
    workspace_token: Option<String>,
    handoff_key: Option<String>,
    demand_key: Option<String>,
    current_sandbox: Option<String>,
    #[serde(default)]
    mcp_token: Option<String>,
    #[serde(default)]
    mcp_tokens: BTreeMap<String, String>,
    #[serde(default)]
    mcp_servers: Vec<String>,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    thinking_level: Option<String>,
    #[serde(default)]
    model_profiles: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    files: BTreeMap<String, String>,
}

const MAX_CONFIG_FILES_BYTES: usize = 512 * 1024;

fn valid_config_files(files: &BTreeMap<String, String>) -> bool {
    let mut total_bytes: usize = 0;
    for (path, content) in files {
        if path != ap_catalog::types::RUNTIME_BRIEF
            && !ap_catalog::types::valid_config_file_dest_path(path)
        {
            return false;
        }
        let Some(next) = total_bytes.checked_add(content.len()) else {
            return false;
        };
        if next > MAX_CONFIG_FILES_BYTES {
            return false;
        }
        total_bytes = next;
    }
    let mut parent_dirs = std::collections::BTreeSet::new();
    for path in files.keys() {
        let mut prefix = path.as_str();
        while let Some((dir, _)) = prefix.rsplit_once('/') {
            parent_dirs.insert(dir);
            prefix = dir;
        }
    }
    !files.keys().any(|k| parent_dirs.contains(k.as_str()))
}

fn write_config_files(config_dir: &Path, files: &BTreeMap<String, String>) -> Result<()> {
    ensure!(valid_config_files(files), "invalid config files");
    let mut created_dirs = std::collections::BTreeSet::new();
    for (rel_path, content) in files {
        let dest = config_dir.join(rel_path);
        if let Some(parent) = dest.parent()
            && parent != config_dir
        {
            fs::create_dir_all(parent)?;
            let mut cur = parent;
            while cur != config_dir {
                created_dirs.insert(cur.to_path_buf());
                let Some(next) = cur.parent() else {
                    break;
                };
                cur = next;
            }
        }
        fs::write(&dest, content)?;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o444))?;
    }
    let mut dirs: Vec<PathBuf> = created_dirs.into_iter().collect();
    dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for dir in dirs {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555))?;
    }
    Ok(())
}

fn valid_mcp_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 128
        && slug.as_bytes()[0].is_ascii_alphanumeric()
        && slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_mcp_token(token: &str) -> bool {
    token.starts_with("ap_mcp_")
        && token.len() > "ap_mcp_".len()
        && token.len() <= 256
        && token.bytes().all(|b| b.is_ascii_graphic())
}

impl Grant {
    async fn verify(signed: &str, key: &VerifyingKey, host: &str) -> Result<Self> {
        let grant: Self = lease::signed(signed, key, "ap-harness+jwt")?;
        ensure!(
            grant.aud == host
                && valid_id(&grant.jti)
                && valid_id(&grant.sub)
                && valid_id(&grant.session_id)
                && grant.sandbox_id.as_deref().is_none_or(valid_id)
                && [&grant.project, &grant.compartment]
                    .iter()
                    .all(|s| !s.trim().is_empty() && s.len() <= 256),
            "invalid placement binding"
        );
        ensure!(
            crate::harness_adapter::validate_harness_interface(&grant.harness, &grant.interface)
                .is_ok()
                && (1..=200).contains(&grant.model_id.len())
                && grant.model_id.bytes().all(|b| b.is_ascii_graphic())
                && grant.cpus == ap_catalog::harnesses::CPUS
                && grant.memory_mib == ap_catalog::harnesses::MEMORY_MIB
                && (80..=786_432).contains(&grant.sealed.len())
                && grant.exp > grant.iat
                && grant.exp - grant.iat <= 3600,
            "invalid harness grant"
        );
        lease::wait_for_issue(grant.iat).await?;
        Ok(grant)
    }

    fn open(&self) -> Result<Bootstrap> {
        let raw = fs::read_to_string("harnesses/host.key")?;
        let hex = raw.strip_suffix('\n').unwrap_or(&raw);
        ensure!(
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "invalid host key"
        );
        let mut key = [0u8; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)?;
        }
        let bytes = URL_SAFE_NO_PAD.decode(&self.sealed)?;
        let (nonce, msg) = bytes.split_at(12);
        let aad = format!("ap-harness-v1:{}:{}", self.aud, self.sub);
        let clear = Aes256Gcm::new(&key.into())
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("invalid bootstrap"))?;
        let identity: Bootstrap =
            serde_json::from_slice(&clear).context("invalid bootstrap fields")?;
        let lazy = identity.demand_key.is_some();
        let bound = self.sandbox_id.is_some() || lazy;
        let original = self.sandbox_id.is_some() || identity.current_sandbox.is_some();
        let mut tokens = vec![&identity.pane_token, &identity.model_token];
        tokens.extend(identity.tool_token.iter());
        tokens.extend(identity.workspace_token.iter());
        tokens.extend(identity.handoff_key.iter());
        tokens.extend(identity.demand_key.iter());
        ensure!(
            identity.generation > 0
                && identity.tool_token.is_some() == bound
                && (!lazy || self.sandbox_id.is_none())
                && identity
                    .current_sandbox
                    .as_deref()
                    .is_none_or(|id| lazy && valid_id(id))
                && identity.workspace_token.is_some() == original
                && identity.handoff_key.is_some() == bound
                && tokens
                    .iter()
                    .all(|s| s.len() == 86 && URL_SAFE_NO_PAD.decode(s).is_ok())
                && identity.mcp_token.as_deref().is_none_or(valid_mcp_token)
                && identity
                    .mcp_tokens
                    .iter()
                    .all(|(k, v)| valid_mcp_slug(k) && valid_mcp_token(v))
                && identity.mcp_servers.iter().all(|s| valid_mcp_slug(s))
                && valid_config_files(&identity.files),
            "invalid session credentials"
        );
        let count = tokens.len();
        tokens.sort_unstable();
        tokens.dedup();
        ensure!(tokens.len() == count, "overlapping session credentials");
        Ok(identity)
    }

    fn uuid(&self) -> String {
        let id = &self.session_id;
        format!(
            "{}-{}-{}-{}-{}",
            &id[..8],
            &id[8..12],
            &id[12..16],
            &id[16..20],
            &id[20..]
        )
    }
}

#[derive(Serialize)]
pub struct Receipt {
    harness_id: String,
    status: &'static str,
}

type ApiResult = Result<Json<Receipt>, StatusCode>;

pub async fn launch(
    State(runtime): State<Arc<Runtime>>,
    Json(body): Json<Launch>,
) -> Result<Json<Receipt>, crate::ApiError> {
    let grant = Grant::verify(&body.lease, &runtime.key, &runtime.config.host_id)
        .await
        .map_err(|_| StatusCode::FORBIDDEN)?;
    grant.open().map_err(|_| StatusCode::FORBIDDEN)?;
    let allocation = Allocation {
        nomad: runtime.config.nomad,
        sub: &grant.sub,
        jti: &grant.jti,
        cpus: grant.cpus,
        memory_mib: grant.memory_mib,
        exp: grant.exp,
        kind: Kind::Harness(&grant.session_id),
    };
    start(&runtime, allocation, body)?;
    status(State(runtime), RoutePath(grant.sub))
        .await
        .map_err(Into::into)
}

fn job_for(id: &str) -> Result<PathBuf, StatusCode> {
    let job = Path::new("jobs").join(id);
    if !valid_id(id) || !job.join("harness").is_file() {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(job)
}

pub async fn status(
    State(runtime): State<Arc<Runtime>>,
    RoutePath(id): RoutePath<String>,
) -> ApiResult {
    let job = job_for(&id)?;
    let claim = Claim::read(&job).map_err(internal)?;
    let status = match reconcile(&job, &claim, &runtime.boot).map_err(internal)? {
        Some(r) if r.suspended => "suspended",
        Some(_) => "exited",
        None if !workspace::available(&job, &claim, &runtime.boot).map_err(internal)? => {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        None if claim.nomad && !job.join("allocation").try_exists().map_err(internal)? => {
            return Err(StatusCode::ACCEPTED);
        }
        None if job.join("ready").is_file() => "running",
        None => "starting",
    };
    Ok(Json(Receipt {
        harness_id: id,
        status,
    }))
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
        "ap-harness-suspend+jwt",
    )
    .await
    .map_err(|_| StatusCode::FORBIDDEN)?;
    let job = job_for(&id)?;
    if !ending(&job).map_err(internal)? {
        let marker = File::options()
            .create(true)
            .append(true)
            .open(job.join("suspend"))
            .map_err(internal)?;
        durable(&marker).map_err(internal)?;
        durable(&File::open(&job).map_err(internal)?).map_err(internal)?;
    }
    status(State(runtime), RoutePath(id)).await
}

#[derive(Serialize, Deserialize, PartialEq)]
struct Owner {
    session_id: String,
    project: String,
    compartment: String,
    harness: String,
    model_id: String,
    sandbox: bool,
}

impl Owner {
    fn same_session(&self, other: &Self) -> bool {
        self.session_id == other.session_id
            && self.project == other.project
            && self.compartment == other.compartment
            && self.harness == other.harness
            && self.sandbox == other.sandbox
    }
}

#[derive(Serialize, Deserialize)]
struct Transcript {
    owner: Owner,
    generation: u64,
    placement: String,
    data: engine::State,
}

async fn acquire(job: &Path, grant: &Grant, identity: &Bootstrap) -> Result<PathBuf> {
    let generation = identity.generation;
    let sessions = env::current_dir()?.join("sessions");
    let root = engine::open_directory(&sessions)?;
    loop {
        match root.try_lock() {
            Ok(()) => break,
            Err(fs::TryLockError::WouldBlock) => sleep(Duration::from_millis(10)).await,
            Err(fs::TryLockError::Error(error)) => return Err(error.into()),
        }
    }
    let _gate = engine::try_gate(job)?.context("placement finalizing")?;
    ensure!(
        !ending(job)? && lease::now()? < grant.exp,
        "placement ended"
    );
    let dir = sessions.join(&grant.session_id);
    let owner = Owner {
        session_id: grant.session_id.clone(),
        project: grant.project.clone(),
        compartment: grant.compartment.clone(),
        harness: grant.harness.clone(),
        model_id: grant.model_id.clone(),
        sandbox: identity.tool_token.is_some(),
    };
    let data = dir.join("data");
    match engine::open_directory(&dir) {
        Ok(lock) => {
            let mut record: Transcript = serde_json::from_slice(&fs::read(dir.join("placement"))?)?;
            ensure!(
                record.owner.same_session(&owner)
                    && record.generation < generation
                    && valid_id(&record.placement)
                    && read_result(&job.with_file_name(&record.placement))?.is_some(),
                "busy or superseded transcript"
            );
            let volume = record.data.open(&data)?;
            volume.set_permissions(fs::Permissions::from_mode(0o700))?;
            durable(&volume)?;
            record.owner.model_id = owner.model_id;
            record.generation = generation;
            record.placement.clone_from(&grant.sub);
            let mut file = NamedTempFile::new_in(&dir)?;
            serde_json::to_writer(&mut file, &record)?;
            durable(file.as_file())?;
            file.persist(dir.join("placement"))?;
            durable(&lock)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let pending = TempDir::new_in(&sessions)?;
            let volume = pending.path().join("data");
            fs::create_dir(&volume)?;
            fs::set_permissions(&volume, fs::Permissions::from_mode(0o700))?;
            let record = Transcript {
                owner,
                generation,
                placement: grant.sub.clone(),
                data: engine::State::record(&volume)?,
            };
            let file = File::create_new(pending.path().join("placement"))?;
            serde_json::to_writer(&file, &record)?;
            durable(&file)?;
            durable(&File::open(pending.path())?)?;
            fs::rename(pending.path(), &dir)?;
            durable(&root)?;
        }
        Err(e) => return Err(e.into()),
    }
    Ok(data)
}

pub async fn supervise(
    job: &Path,
    config: &Config,
    key: &VerifyingKey,
    signed: &str,
) -> Result<Completion> {
    let grant = Grant::verify(signed, key, &config.host_id).await?;
    ensure!(
        job.ends_with(&grant.sub) && fs::read_to_string(job.join("harness"))? == grant.session_id,
        "mismatched harness placement"
    );
    let identity = grant
        .open()
        .map_err(|_| anyhow::anyhow!("invalid harness identity"))?;
    tokio::select! {
        _ = crate::renewal::expiry(job, grant.exp) => Ok(Completion::exited(crate::machine::Output::failure("compute lease expired"))),
        result = run(job, config, &grant, identity) => result,
    }
}

async fn wait_for_suspend(job: &Path) -> Result<()> {
    while !job.join("suspend").try_exists()? {
        sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}

enum Process {
    Vm(tokio::process::Child),
    Container(docker::Running),
}

impl Process {
    async fn wait(&mut self) -> Result<i32> {
        match self {
            Self::Vm(child) => Ok(child.wait().await?.code().unwrap_or(125)),
            Self::Container(container) => container.wait().await,
        }
    }
}

async fn run(
    job: &Path,
    config: &Config,
    grant: &Grant,
    identity: Bootstrap,
) -> Result<Completion> {
    let root = env::current_dir()?;
    let bundle = root.join("harnesses");
    let image = bundle.join(format!("{}.tar", grant.harness));
    let boot = bundle.join("boot");
    ensure!(
        boot.join("ap-harness-guest").is_file() && (config.docker.is_some() || image.is_file()),
        "missing trusted harness bundle"
    );
    ensure!(
        !root.as_os_str().as_encoded_bytes().contains(&b':'),
        "invalid harness mount path"
    );
    let home = engine::State::path(job);
    let data = tokio::select! {
        biased;
        result = wait_for_suspend(job) => {
            result?;
            return Ok(Completion::suspended());
        }
        data = acquire(job, grant, &identity) => data?,
    };
    let settings = home.join("config");
    fs::create_dir(&settings)?;
    let has_sandbox_mcp =
        config.mcp_gateway_url.is_some() && identity.mcp_tokens.contains_key("sandbox");
    let mcp_servers: Vec<String> = if !identity.mcp_servers.is_empty() {
        identity.mcp_servers.clone()
    } else {
        identity
            .mcp_tokens
            .keys()
            .filter(|k| k.as_str() != "sandbox")
            .cloned()
            .collect()
    };
    let has_non_sandbox_mcp = config.mcp_gateway_url.is_some()
        && (!mcp_servers.is_empty() || identity.mcp_token.is_some());
    let adapter_spec = crate::harness_adapter::build_adapter_launch_spec(
        &grant.harness,
        &grant.interface,
        &grant.uuid(),
        &grant.model_id,
        None,
        if has_sandbox_mcp {
            None
        } else {
            identity
                .tool_token
                .as_ref()
                .map(|_| "/run/agent-plane/sandbox.sock")
        },
        has_non_sandbox_mcp.then_some("http://127.0.0.1:18268/mcp"),
        &mcp_servers,
    )?
    .with_sandbox_mcp_url(has_sandbox_mcp.then_some("http://127.0.0.1:18268/mcp/sandbox"))
    .with_context(
        Some(&grant.project),
        identity.repository.as_deref(),
        identity.thinking_level.as_deref(),
    );
    let mut session = adapter_spec.session_config_json();
    if grant.harness == "pi" && !identity.model_profiles.is_empty() {
        session["model_profiles"] = serde_json::to_value(&identity.model_profiles)?;
    }
    if job.join("suspend").try_exists()? {
        return Ok(Completion::suspended());
    }
    if config.use_harness_pool()
        && let Some(slot) = pool::try_claim(&root, &grant.harness, &grant.interface, &grant.sub)
    {
        return run_pooled(job, config, grant, identity, &data, &session, slot).await;
    }
    fs::write(settings.join("session.json"), serde_json::to_vec(&session)?)?;
    write_config_files(&settings, &identity.files)?;
    let permissions = fs::Permissions::from_mode(0o700);
    let relative = Path::new("jobs").join(&grant.sub);
    let builder = &mut tempfile::Builder::new();
    builder
        .prefix("ap-harness-")
        .permissions(permissions.clone());
    let sockets = if config.docker.is_some() {
        builder.tempdir_in(engine::State::path(&relative))?
    } else {
        builder.tempdir_in("/tmp")?
    };
    fs::set_permissions(sockets.path(), permissions)?;
    let socket_dir = if config.docker.is_some() {
        sockets.path().strip_prefix(&root)?
    } else {
        sockets.path()
    };
    let socket = |name: &str| {
        if config.docker.is_some() {
            socket_dir.join(format!("{name}.sock"))
        } else {
            socket_dir.join(name)
        }
    };
    let control = UnixListener::bind(socket("control"))?;
    let (tools, workspace_prewarm) = if has_sandbox_mcp {
        (None, None)
    } else if let Some(token) = &identity.tool_token {
        let workspace = Arc::new(demand::Workspace::new(
            grant,
            &identity,
            config.broker_url.as_deref(),
        )?);
        fs::write(settings.join("session.token"), token)?;
        let listener = relay::tools(
            &socket("sandbox"),
            job,
            Arc::clone(&workspace),
            token.clone(),
        )?;
        (Some(listener), Some(workspace))
    } else {
        (None, None)
    };
    let model = relay::model(
        &socket("model"),
        job,
        grant,
        identity.model_token,
        workspace_prewarm.clone(),
    )?;
    let mcp = if let Some(gateway_url) = config.mcp_gateway_url.as_deref()
        && (!identity.mcp_tokens.is_empty() || identity.mcp_token.is_some())
    {
        Some(relay::mcp(
            &socket("mcp"),
            job,
            gateway_url,
            identity.mcp_tokens,
            identity.mcp_token,
        )?)
    } else {
        None
    };
    if job.join("suspend").try_exists()? {
        return Ok(Completion::suspended());
    }
    let (mut process, mut pane) = if let Some(docker) = &config.docker {
        let (container, pane) = timeout(
            docker::LIMIT,
            docker.launch(job, grant, &data, sockets.path(), identity.pane_token),
        )
        .await??;
        (Process::Container(container), pane)
    } else {
        let mut vm = machine::command(job, &config.smolvm);
        vm.env("SMOLVM_IMAGE_SEEDS", "1")
            .args(["machine", "run", "--image"])
            .arg(image)
            .args([
                "--cpus",
                &ap_catalog::harnesses::CPUS.to_string(),
                "--mem",
                &ap_catalog::harnesses::MEMORY_MIB.to_string(),
                "--storage",
                "2",
                "--overlay",
                "2",
                "--user",
                "0",
                "-i",
            ])
            .args([
                "-v",
                &format!("{}:/boot-ap:ro", boot.display()),
                "-v",
                &format!("{}:/config:ro", settings.display()),
                "-v",
                &format!("{}:/data:rw", data.display()),
            ]);
        if grant.harness == "agy" {
            vm.arg("--net");
            if let Some(agy_home) = &config.agy_home {
                vm.args(["-v", &format!("{}:/agy-auth:ro", agy_home.display())]);
            }
        }
        if grant.interface == "tui" {
            vm.arg("-t");
        }
        for name in ["control", "model", "sandbox", "mcp"] {
            let include = match name {
                "sandbox" => tools.is_some(),
                "mcp" => mcp.is_some(),
                _ => true,
            };
            if include {
                vm.args([
                    "--mount-socket",
                    &format!("{}:/run/agent-plane/{name}.sock", socket(name).display()),
                ]);
            }
        }
        let mut child = vm
            .args([
                "--",
                "/boot-ap/ap-harness-guest",
                &grant.harness,
                &grant.interface,
            ])
            .spawn()?;
        let stderr = child.stderr.take().context("missing harness stderr")?;
        tokio::spawn(machine::drain(stderr));
        let pane = pane::Pane::start(&mut child, &relative, identity.pane_token)?;
        (Process::Vm(child), pane)
    };
    let exited = process.wait();
    tokio::pin!(exited);
    let handshake = async {
        let (mut guest, _) = control.accept().await?;
        ensure!(guest.read_u8().await? == 1, "guest readiness failed");
        Ok::<_, anyhow::Error>(guest)
    };
    let mut guest = tokio::select! {
        biased;
        result = wait_for_suspend(job) => {
            result?;
            return Ok(Completion::suspended());
        }
        status = &mut exited => bail!("harness boot failed: {}",status?),
        result = handshake => result?,
    };
    {
        let _gate = engine::try_gate(job)?.context("placement finalizing")?;
        if job.join("suspend").try_exists()? {
            return Ok(Completion::suspended());
        }
        ensure!(
            (config.docker.is_some() || engine::vm_live(job)?) && !ending(job)?,
            "guest stopped"
        );
        durable(&File::create_new(job.join("ready"))?)?;
    }
    if grant.harness == "agy"
        && let Some(ws) = &workspace_prewarm
    {
        ws.prewarm();
    }
    tokio::select! {
        biased;
        result = wait_for_suspend(job) => result?,
        status = &mut exited => {
            drop(mcp);
            drop(model);
            drop(tools);
            let code = status?;
            pane.finish().await?;
            return Ok(Completion::exited(Output{exit_code:code,stdout:String::new(),stderr:String::new()}));
        }
    }
    drop(mcp);
    drop(model);
    drop(tools);
    let shutdown = async {
        guest.write_u8(0).await?;
        ensure!(exited.await? == 0, "guest failed to suspend");
        Ok::<_, anyhow::Error>(())
    };
    match timeout(GUEST_SHUTDOWN_GRACE, shutdown).await {
        Ok(Ok(())) => (),
        Ok(Err(error)) => eprintln!("harness cooperative shutdown: {error}"),
        Err(_) => eprintln!("harness cooperative shutdown timed out"),
    }
    Ok(Completion::suspended())
}

fn copy_dir_contents(src: &Path, dst: &Path) -> Result<()> {
    if !src.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        let ty = entry.file_type()?;
        if ty.is_dir() {
            fs::create_dir_all(&target)?;
            copy_dir_contents(&path, &target)?;
        } else if ty.is_file() {
            let _ = fs::copy(&path, &target);
        }
    }
    Ok(())
}

async fn run_pooled(
    job: &Path,
    config: &Config,
    grant: &Grant,
    identity: Bootstrap,
    data: &Path,
    session: &serde_json::Value,
    slot: pool::ClaimedSlot,
) -> Result<Completion> {
    fs::write(
        slot.config_dir.join("session.json"),
        serde_json::to_vec(session)?,
    )?;
    write_config_files(&slot.config_dir, &identity.files)?;
    let _ = copy_dir_contents(data, &slot.data_dir);

    let relative = Path::new("jobs").join(&grant.sub);
    let sock = |name: &str| slot.sockets_dir.join(name);
    let session_control = UnixListener::bind(sock("session-control"))?;
    let pane_listener = UnixListener::bind(sock("pane"))?;

    let has_sandbox_mcp =
        config.mcp_gateway_url.is_some() && identity.mcp_tokens.contains_key("sandbox");
    let (tools, workspace_prewarm) = if has_sandbox_mcp {
        (None, None)
    } else if let Some(token) = &identity.tool_token {
        let workspace = Arc::new(demand::Workspace::new(
            grant,
            &identity,
            config.broker_url.as_deref(),
        )?);
        fs::write(slot.config_dir.join("session.token"), token)?;
        let listener = relay::tools(&sock("sandbox"), job, Arc::clone(&workspace), token.clone())?;
        (Some(listener), Some(workspace))
    } else {
        (None, None)
    };
    let model = relay::model(
        &sock("model"),
        job,
        grant,
        identity.model_token,
        workspace_prewarm.clone(),
    )?;
    let mcp = if let Some(gateway_url) = config.mcp_gateway_url.as_deref()
        && (!identity.mcp_tokens.is_empty() || identity.mcp_token.is_some())
    {
        Some(relay::mcp(
            &sock("mcp"),
            job,
            gateway_url,
            identity.mcp_tokens,
            identity.mcp_token,
        )?)
    } else {
        None
    };

    if job.join("suspend").try_exists()? {
        return Ok(Completion::suspended());
    }

    let mut claim = tokio::net::UnixStream::connect(&slot.claim_sock)
        .await
        .context("waking pooled blank harness VM")?;
    claim
        .write_u8(1)
        .await
        .context("signaling pooled blank harness VM")?;
    drop(claim);

    let handshake = timeout(Duration::from_secs(30), async {
        let ((mut guest, _), (pane_stream, _)) =
            tokio::try_join!(session_control.accept(), pane_listener.accept())?;
        ensure!(guest.read_u8().await? == 1, "pooled guest readiness failed");
        Ok::<_, anyhow::Error>((guest, pane_stream))
    });

    let (mut guest, pane_stream) = tokio::select! {
        biased;
        result = wait_for_suspend(job) => {
            result?;
            return Ok(Completion::suspended());
        }
        result = handshake => result.context("pooled harness handshake timeout")??,
    };

    let (pane_rx, pane_tx) = pane_stream.into_split();
    let mut pane = pane::Pane::open(pane_tx, pane_rx, &relative, identity.pane_token)?;

    {
        let _gate = engine::try_gate(job)?.context("placement finalizing")?;
        if job.join("suspend").try_exists()? {
            return Ok(Completion::suspended());
        }
        ensure!(!ending(job)?, "guest stopped");
        durable(&File::create_new(job.join("ready"))?)?;
    }
    if grant.harness == "agy"
        && let Some(ws) = &workspace_prewarm
    {
        ws.prewarm();
    }

    let exited = async {
        let mut buf = [0u8; 1];
        let _ = guest.read(&mut buf).await;
    };
    tokio::select! {
        biased;
        result = wait_for_suspend(job) => {
            result?;
            drop(mcp);
            drop(model);
            drop(tools);
            let shutdown = async {
                guest.write_u8(0).await?;
                let mut buf = [0u8; 1];
                let _ = guest.read(&mut buf).await;
                Ok::<_, anyhow::Error>(())
            };
            let _ = timeout(GUEST_SHUTDOWN_GRACE, shutdown).await;
            let _ = copy_dir_contents(&slot.data_dir, data);
            Ok(Completion::suspended())
        }
        () = exited => {
            drop(mcp);
            drop(model);
            drop(tools);
            let _ = copy_dir_contents(&slot.data_dir, data);
            pane.finish().await?;
            Ok(Completion::exited(Output {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }))
        }
    }
}

pub async fn prewarm_image_seeds(smolvm: PathBuf) {
    let Ok(root) = env::current_dir() else {
        return;
    };
    let bundle = root.join("harnesses");
    let Ok(entries) = fs::read_dir(&bundle) else {
        return;
    };
    let mut images: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path.extension().is_some_and(|ext| ext == "tar")
                && fs::metadata(path).is_ok_and(|m| m.len() >= 1024 * 1024)
        })
        .collect();
    images.sort();
    let seed_work_dir = root.join("image-seeds-tmp");
    if fs::create_dir_all(&seed_work_dir).is_err() {
        return;
    }
    for image in images {
        let Ok(tmp) = TempDir::new_in(&seed_work_dir) else {
            continue;
        };
        if engine::link_image_cache(tmp.path()).is_err() {
            continue;
        }
        let mut cmd = tokio::process::Command::new(&smolvm);
        cmd.env_clear()
            .env("PATH", engine::SYSTEM_PATH)
            .env("HOME", tmp.path())
            .env("SMOLVM_IMAGE_SEEDS", "1")
            .current_dir(tmp.path())
            .args(["machine", "run", "--image"])
            .arg(&image)
            .args([
                "--cpus",
                &ap_catalog::harnesses::CPUS.to_string(),
                "--mem",
                &ap_catalog::harnesses::MEMORY_MIB.to_string(),
                "--storage",
                "2",
                "--overlay",
                "2",
                "--user",
                "0",
                "--",
                "/bin/true",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let _ = timeout(Duration::from_secs(60), cmd.status()).await;
    }
}
