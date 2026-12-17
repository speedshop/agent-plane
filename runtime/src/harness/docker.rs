use super::{Grant, pane::Pane};
use crate::{
    engine, lease,
    reservations::{durable, ending},
};
use anyhow::{Context, Result, bail, ensure};
use axum::body::Body;
use http_body_util::{BodyExt, Limited};
use hyper::{Method, Request, Response, StatusCode, body::Incoming, client::conn::http1};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    time::Duration,
};
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    net::UnixStream,
    time::timeout,
};

const RECEIPT: &str = "container";
pub(super) const LIMIT: Duration = Duration::from_secs(30);

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Docker {
    socket: PathBuf,
    daemon_id: String,
    pi: Option<String>,
    claude: Option<String>,
    #[serde(default)]
    codex: Option<String>,
    #[serde(default)]
    agy: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Container {
    engine: Docker,
    name: String,
    id: Option<String>,
    creator: engine::ProcessIdentity,
}

pub(super) struct Running {
    container: Container,
    attachment: tokio::task::JoinHandle<Result<()>>,
}

impl Running {
    pub(super) async fn wait(&mut self) -> Result<i32> {
        let exited = self.container.wait();
        tokio::pin!(exited);
        tokio::select! {
            status = &mut exited => status,
            output = &mut self.attachment => {
                output??;
                timeout(Duration::from_secs(2), exited).await.context("Docker attachment lost")?
            }
        }
    }
}

fn digest(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn mapped(pid: i32, kind: &str, host: u32) -> Result<u32> {
    let mut mapped = None;
    for row in fs::read_to_string(format!("/proc/{pid}/{kind}_map"))?.lines() {
        let fields = row
            .split_ascii_whitespace()
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()?;
        let [inside, outside, count] = fields[..] else {
            bail!("invalid Docker user namespace")
        };
        ensure!(outside != 0, "Docker must not map host root");
        if let Some(offset) = host.checked_sub(outside).filter(|offset| *offset < count) {
            mapped = inside.checked_add(offset);
        }
    }
    mapped
        .filter(|id| *id > 0)
        .context("worker requires a non-root mapping inside Docker")
}

impl Docker {
    fn image(&self, harness: &str) -> Result<&str> {
        let id = match harness {
            "pi" => &self.pi,
            "claude" => &self.claude,
            "codex" => &self.codex,
            "agy" => &self.agy,
            _ => bail!("unsupported harness"),
        };
        id.as_deref()
            .filter(|id| id.strip_prefix("sha256:").is_some_and(digest))
            .context("missing immutable Docker image ID")
    }

    async fn connect(&self) -> Result<(UnixStream, String, i32)> {
        ensure!(
            cfg!(target_os = "linux")
                && self.socket.is_absolute()
                && engine::valid_uuid(&self.daemon_id),
            "Docker requires an isolated Linux worker and a pinned daemon"
        );
        let stream = UnixStream::connect(&self.socket).await?;
        let peer = stream.peer_cred()?;
        let pid = peer
            .pid()
            .filter(|pid| *pid > 0)
            .context("missing Docker peer PID")?;
        ensure!(peer.uid() != 0, "refusing a host-root Docker engine");
        // SAFETY: `geteuid` and `getegid` have no preconditions and cannot fail.
        #[allow(unsafe_code)]
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let uid = mapped(pid, "uid", euid)?;
        let gid = mapped(pid, "gid", egid)?;
        Ok((stream, format!("{uid}:{gid}"), pid))
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Value,
        upgrade: bool,
    ) -> Result<Response<Incoming>> {
        let (stream, _, _) = self.connect().await?;
        Self::send(stream, method, path, body, upgrade).await
    }

    async fn send(
        stream: UnixStream,
        method: Method,
        path: &str,
        body: Value,
        upgrade: bool,
    ) -> Result<Response<Incoming>> {
        let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection.with_upgrades());
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/v1.47/{path}"))
            .header("Host", "localhost")
            .header("Content-Type", "application/json");
        if upgrade {
            request = request
                .header("Connection", "Upgrade")
                .header("Upgrade", "tcp");
        } else {
            request = request.header("Connection", "close");
        }
        let body = if body.is_null() {
            Body::empty()
        } else {
            Body::from(serde_json::to_vec(&body)?)
        };
        Ok(sender.send_request(request.body(body)?).await?)
    }

    async fn json(
        &self,
        method: Method,
        path: &str,
        body: Value,
        status: StatusCode,
    ) -> Result<Value> {
        let response = self.request(method, path, body, false).await?;
        ensure!(
            response.status() == status,
            "Docker returned HTTP {} for {path}",
            response.status()
        );
        Self::decode(response).await
    }

    async fn decode(response: Response<Incoming>) -> Result<Value> {
        let bytes = Limited::new(response.into_body(), 1024 * 1024)
            .collect()
            .await
            .map_err(|error| anyhow::anyhow!("Docker response: {error}"))?
            .to_bytes();
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn verify(&self) -> Result<()> {
        let info = self
            .json(Method::GET, "info", Value::Null, StatusCode::OK)
            .await?;
        ensure!(
            info["ID"] == self.daemon_id
                && info["OSType"] == "linux"
                && info["CgroupVersion"] == "2"
                && matches!(info["CgroupDriver"].as_str(), Some("systemd" | "cgroupfs"))
                && ["MemoryLimit", "CpuCfsQuota", "CpuCfsPeriod", "PidsLimit"]
                    .iter()
                    .all(|key| info[key] == true),
            "Docker identity or resource controls unavailable"
        );
        Ok(())
    }

    pub(crate) async fn preflight(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{StatVfsMountFlags as Flags, statvfs};
            ensure!(
                statvfs("sessions")?
                    .f_flag
                    .contains(Flags::NOEXEC | Flags::NODEV | Flags::NOSUID),
                "Docker sessions require a noexec,nodev,nosuid mount"
            );
        }
        timeout(LIMIT, async {
            self.verify().await?;
            ensure!(
                self.pi.is_some()
                    || self.claude.is_some()
                    || self.codex.is_some()
                    || self.agy.is_some(),
                "no Docker harness images"
            );
            for (harness, image_id) in [
                ("pi", &self.pi),
                ("claude", &self.claude),
                ("codex", &self.codex),
                ("agy", &self.agy),
            ] {
                if image_id.is_none() {
                    continue;
                }
                let id = self.image(harness)?;
                let image = self
                    .json(
                        Method::GET,
                        &format!("images/{id}/json"),
                        Value::Null,
                        StatusCode::OK,
                    )
                    .await?;
                ensure!(
                    image["Id"] == id && image["Config"]["Volumes"].is_null(),
                    "invalid prepared {harness} image"
                );
            }
            Ok(())
        })
        .await?
    }

    pub(super) async fn launch(
        &self,
        job: &Path,
        grant: &Grant,
        data: &Path,
        sockets: &Path,
        token: String,
    ) -> Result<(Running, Pane)> {
        let _gate = engine::try_gate(job)?.context("placement finalizing")?;
        ensure!(
            !ending(job)? && lease::now()? < grant.exp,
            "placement ended"
        );
        let home = engine::State::path(job);
        let root = std::env::current_dir()?;
        self.verify().await?;
        let (stream, user, pid) = self.connect().await?;
        let (uid, gid) = user.split_once(':').context("invalid worker identity")?;
        let image = self.image(&grant.harness)?;
        let tty = grant.interface == "tui";
        let bind = |source: &Path, target: &str, ro: bool| {
            json!({
                "Type":"bind", "Source":source, "Target":target, "ReadOnly":ro,
                "BindOptions":{"NonRecursive":true,"Propagation":"rprivate"}
            })
        };
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)
            .map_err(|error| anyhow::anyhow!("container identity: {error}"))?;
        let name = format!(
            "ap-{}",
            nonce.iter().map(|x| format!("{x:02x}")).collect::<String>()
        );
        let mut container = Container {
            engine: self.clone(),
            name,
            id: None,
            creator: engine::ProcessIdentity::get(pid)?.context("Docker daemon exited")?,
        };
        let body = json!({
            "Image":image,"User":user,"Tty":tty,"OpenStdin":true,"StdinOnce":true,
            "AttachStdin":true,"AttachStdout":true,"AttachStderr":true,
            "Entrypoint":["/boot-ap/ap-harness-guest"],"Cmd":["container",grant.harness,grant.interface,grant.exp.to_string()],
            "Healthcheck":{"Test":["NONE"]},"Labels":{"agent-plane.instance":container.name},
            "HostConfig":{
                "NetworkMode":"none","ReadonlyRootfs":true,"CapDrop":["ALL"],
                "SecurityOpt":["no-new-privileges=true"],"LogConfig":{"Type":"none"},
                "NanoCpus":u64::from(grant.cpus)*1_000_000_000,"Memory":u64::from(grant.memory_mib)*1024*1024,"PidsLimit":128,
                "Tmpfs":{"/tmp":format!("rw,nosuid,nodev,noexec,uid={uid},gid={gid},mode=0700,size=128m")},
                "Mounts":[bind(&root.join("harnesses/boot"),"/boot-ap",true),
                    bind(&home.join("config"),"/config",true),bind(&root.join(sockets),"/run/agent-plane",true),
                    bind(data,"/data",false)]
            }
        });
        container.save(job)?;
        let response = Self::send(
            stream,
            Method::POST,
            &format!("containers/create?name={}", container.name),
            body,
            false,
        )
        .await?;
        if response.status().is_client_error() {
            fs::remove_file(job.join(RECEIPT))?;
            durable(&File::open(job)?)?;
            bail!("Docker rejected creation: {}", response.status());
        }
        ensure!(
            response.status() == StatusCode::CREATED,
            "Docker creation unconfirmed: {}",
            response.status()
        );
        let result = Self::decode(response).await?;
        let id = result["Id"]
            .as_str()
            .filter(|id| digest(id))
            .context("invalid Docker container ID")?;
        container.id = Some(id.to_owned());
        container.save(job)?;
        let attach = self
            .request(
                Method::POST,
                &format!("containers/{id}/attach?stdin=1&stdout=1&stderr=1&stream=1&detachKeys=ctrl-%40,a,p,-,d,e,t,a,c,h"),
                Value::Null,
                true,
            )
            .await?;
        ensure!(
            attach.status() == StatusCode::SWITCHING_PROTOCOLS,
            "Docker attach failed: {}",
            attach.status()
        );
        let upgraded = hyper::upgrade::on(attach).await?;
        let parts = upgraded
            .downcast::<TokioIo<UnixStream>>()
            .map_err(|_| anyhow::anyhow!("unexpected Docker transport"))?;
        let (reader, writer) = parts.io.into_inner().into_split();
        let output = AsyncReadExt::chain(io::Cursor::new(parts.read_buf), reader);
        let (mut sink, source) = tokio::io::duplex(65536);
        let pane = Pane::open(writer, source, &Path::new("jobs").join(&grant.sub), token)?;
        let attachment = tokio::spawn(async move { copy_output(output, &mut sink, tty).await });
        ensure!(
            !job.join("suspend").try_exists()? && lease::now()? < grant.exp,
            "placement no longer available"
        );
        let start = self
            .request(
                Method::POST,
                &format!("containers/{id}/start"),
                Value::Null,
                false,
            )
            .await?;
        ensure!(
            start.status() == StatusCode::NO_CONTENT,
            "Docker start failed: {}",
            start.status()
        );
        Ok((
            Running {
                container,
                attachment,
            },
            pane,
        ))
    }
}

async fn copy_output(
    mut input: impl AsyncRead + Unpin,
    sink: &mut tokio::io::DuplexStream,
    tty: bool,
) -> Result<()> {
    if tty {
        tokio::io::copy(&mut input, sink).await?;
        return Ok(());
    }
    let mut header = [0u8; 8];
    while input.read(&mut header[..1]).await? == 1 {
        input.read_exact(&mut header[1..]).await?;
        ensure!(
            matches!(header[0], 1 | 2) && header[1..4] == [0; 3],
            "invalid Docker output frame"
        );
        let size = u32::from_be_bytes(header[4..].try_into()?) as u64;
        let mut frame = (&mut input).take(size);
        let copied = if header[0] == 1 {
            tokio::io::copy(&mut frame, sink).await?
        } else {
            tokio::io::copy(&mut frame, &mut tokio::io::sink()).await?
        };
        ensure!(copied == size, "truncated Docker output");
    }
    Ok(())
}

impl Container {
    fn save(&self, job: &Path) -> Result<()> {
        let mut file = NamedTempFile::new_in(job)?;
        serde_json::to_writer(file.as_file_mut(), self)?;
        durable(file.as_file())?;
        file.persist(job.join(RECEIPT))?;
        durable(&File::open(job)?)?;
        Ok(())
    }

    pub(super) async fn wait(&self) -> Result<i32> {
        let id = self.id.as_ref().context("missing Docker ID")?;
        let response = self
            .engine
            .json(
                Method::POST,
                &format!("containers/{id}/wait?condition=not-running"),
                Value::Null,
                StatusCode::OK,
            )
            .await?;
        ensure!(response["Error"].is_null(), "Docker wait failed");
        Ok(response["StatusCode"]
            .as_i64()
            .context("missing Docker status")?
            .try_into()?)
    }

    async fn remove(&mut self, job: &Path, same_boot: bool) -> Result<()> {
        let uncertain = self.id.is_none() && same_boot && self.creator.present()?;
        self.engine.verify().await?;
        ensure!(
            self.name.strip_prefix("ap-").is_some_and(lease::valid_id),
            "invalid Docker receipt"
        );
        let lookup = self.id.as_deref().unwrap_or(&self.name);
        ensure!(self.id.is_none() || digest(lookup), "invalid Docker ID");
        let path = format!("containers/{lookup}/json");
        let response = self
            .engine
            .request(Method::GET, &path, Value::Null, false)
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            ensure!(!uncertain, "Docker creation still unconfirmed");
            return Ok(());
        }
        ensure!(response.status() == StatusCode::OK, "Docker lookup failed");
        let result = Docker::decode(response).await?;
        let id = result["Id"]
            .as_str()
            .filter(|id| digest(id))
            .context("missing Docker ID")?;
        ensure!(
            result["Config"]["Labels"]["agent-plane.instance"] == self.name
                && self.id.as_deref().is_none_or(|expected| expected == id),
            "Docker container ownership mismatch"
        );
        if self.id.is_none() {
            self.id = Some(id.to_owned());
            self.save(job)?;
        }
        let response = self
            .engine
            .request(
                Method::DELETE,
                &format!("containers/{id}?force=1&v=1"),
                Value::Null,
                false,
            )
            .await?;
        ensure!(
            matches!(
                response.status(),
                StatusCode::NO_CONTENT | StatusCode::NOT_FOUND
            ),
            "Docker removal failed"
        );
        Ok(())
    }
}

pub(crate) fn cleaned(job: &Path, same_boot: bool) -> Result<bool> {
    let path = job.join(RECEIPT);
    if !path.try_exists()? {
        return Ok(true);
    }
    let lock = File::open(job)?;
    match lock.try_lock() {
        Ok(()) => (),
        Err(fs::TryLockError::WouldBlock) => return Ok(false),
        Err(fs::TryLockError::Error(e)) => return Err(e.into()),
    }
    let file = match File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e.into()),
    };
    let mut receipt: Container = serde_json::from_reader(file)?;
    let job = job.to_owned();
    tokio::spawn(async move {
        let result = async {
            timeout(LIMIT, receipt.remove(&job, same_boot)).await??;
            fs::rename(path, job.join("removed-container"))?;
            durable(&File::open(job)?)?;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(e) = result {
            eprintln!("Docker cleanup unconfirmed: {e}");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        drop(lock);
    });
    Ok(false)
}
