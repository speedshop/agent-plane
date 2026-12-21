use crate::{Launch, Runtime, engine, internal, lease, workspace::PreviewTarget};
use anyhow::{Context, Result, ensure};
use axum::{
    Json,
    extract::State,
    http::{Method, Response, StatusCode},
};
use bytes::Bytes;
use futures_util::{StreamExt, stream::FuturesUnordered};
use h2::{Reason, RecvStream, SendStream, server::SendResponse};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    env, fs,
    future::poll_fn,
    io,
    net::SocketAddr,
    os::unix::fs::FileTypeExt,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpStream, UnixStream},
    sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
    time::{Instant, interval, sleep_until, timeout},
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        ClientConfig, RootCertStore,
        crypto::aws_lc_rs::default_provider,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, pem::PemObject},
        version::TLS13,
    },
};

const LEASE_MAX: usize = 8192;
const PULSE_MAX: usize = 4096;
const ROUTE_LIMIT: usize = 16;
const REPLAY_LIMIT: usize = 128;
const STREAMS_PER_ROUTE: usize = 8;
const UPLOAD_MAX: usize = 64 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const PULSE_TIMEOUT: Duration = Duration::from_secs(3);
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(10);
const LIVENESS_CHECK: Duration = Duration::from_millis(250);
const ALPN: &[u8] = b"ap-preview/1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    aud: String,
    jti: String,
    sub: String,
    session_id: String,
    project: String,
    compartment: String,
    port: u16,
    audience: String,
    iat: u64,
    exp: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pulse {
    aud: String,
    sub: String,
    lease_sha256: String,
    iat: u64,
    exp: u64,
}

#[derive(Clone, Copy)]
struct Deadline {
    wall: SystemTime,
    monotonic: Instant,
}

impl Deadline {
    fn at(exp: u64) -> Result<Self> {
        let wall = UNIX_EPOCH
            .checked_add(Duration::from_secs(exp))
            .context("invalid expiry")?;
        Ok(Self {
            wall,
            monotonic: Instant::now() + wall.duration_since(SystemTime::now())?,
        })
    }

    fn live(self) -> bool {
        Instant::now() < self.monotonic && SystemTime::now() < self.wall
    }
}

fn compact(bytes: &[u8], max: usize) -> Result<&str> {
    ensure!(
        !bytes.is_empty()
            && bytes.len() <= max
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b)),
        "invalid compact JWS"
    );
    Ok(std::str::from_utf8(bytes)?)
}

impl Grant {
    async fn verify(token: &str, key: &ed25519_dalek::VerifyingKey, host: &str) -> Result<Self> {
        let grant: Self =
            lease::signed(compact(token.as_bytes(), LEASE_MAX)?, key, "ap-preview+jwt")?;
        ensure!(
            grant.aud == host
                && grant.audience == "operator"
                && [&grant.jti, &grant.sub, &grant.session_id]
                    .iter()
                    .all(|id| lease::valid_id(id))
                && [&grant.project, &grant.compartment]
                    .iter()
                    .all(|s| !s.trim().is_empty() && s.len() <= 256)
                && grant.port >= 1024
                && grant.exp > grant.iat
                && grant.exp - grant.iat <= 3600,
            "invalid preview grant"
        );
        lease::wait_for_issue(grant.iat).await?;
        ensure!(lease::now()? < grant.exp, "preview grant expired");
        Ok(grant)
    }

    async fn pulse(
        &self,
        body: &[u8],
        digest: &str,
        key: &ed25519_dalek::VerifyingKey,
    ) -> Result<Deadline> {
        let pulse: Pulse = lease::signed(compact(body, PULSE_MAX)?, key, "ap-preview-pulse+jwt")?;
        ensure!(
            pulse.aud == self.aud
                && pulse.sub == self.jti
                && pulse.lease_sha256 == digest
                && self.iat <= pulse.iat
                && pulse.iat < pulse.exp
                && pulse.exp <= self.exp
                && pulse.exp - pulse.iat <= 15,
            "invalid preview pulse"
        );
        lease::wait_for_issue(pulse.iat).await?;
        Deadline::at(pulse.exp)
    }
}

pub struct Registry {
    entries: Mutex<HashMap<String, Arc<Entry>>>,
    routes: Arc<Semaphore>,
    streams: Arc<Semaphore>,
}

struct Entry {
    digest: String,
    exp: u64,
    route: AsyncMutex<Option<Route>>,
}

struct Route {
    grant_deadline: Deadline,
    pulse: Arc<Mutex<Deadline>>,
    task: JoinHandle<()>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            entries: Mutex::default(),
            routes: Arc::new(Semaphore::new(ROUTE_LIMIT)),
            streams: Arc::new(Semaphore::new(engine::PREVIEW_SLOTS)),
        }
    }
}

impl Registry {
    fn entry(&self, grant: &Grant, digest: &str) -> Result<Arc<Entry>, StatusCode> {
        let now = lease::now().map_err(internal)?;
        let mut entries = self.entries.lock().map_err(internal)?;
        entries.retain(|_, entry| now < entry.exp);
        if let Some(entry) = entries.get(&grant.jti) {
            if entry.digest != digest {
                return Err(StatusCode::CONFLICT);
            }
            return Ok(entry.clone());
        }
        if entries.len() >= REPLAY_LIMIT {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let entry = Arc::new(Entry {
            digest: digest.into(),
            exp: grant.exp,
            route: AsyncMutex::default(),
        });
        entries.insert(grant.jti.clone(), entry.clone());
        Ok(entry)
    }
}

#[derive(Serialize)]
pub struct Connected {
    preview_id: String,
    status: &'static str,
}

pub async fn register(
    State(runtime): State<Arc<Runtime>>,
    Json(body): Json<Launch>,
) -> Result<Json<Connected>, StatusCode> {
    let grant = Grant::verify(&body.lease, &runtime.key, &runtime.config.host_id)
        .await
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let digest = format!("{:x}", Sha256::digest(body.lease.as_bytes()));
    let entry = runtime.previews.entry(&grant, &digest)?;
    let mut route = timeout(HANDSHAKE_TIMEOUT, entry.route.lock())
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let grant_deadline = Deadline::at(grant.exp).map_err(|_| StatusCode::GONE)?;
    let target = PreviewTarget::bind(
        &grant.sub,
        &grant.session_id,
        &grant.project,
        &grant.compartment,
    )
    .map_err(|_| StatusCode::CONFLICT)?;
    target
        .check(&runtime.boot, grant.exp)
        .map_err(|_| StatusCode::CONFLICT)?;
    let connected = Json(Connected {
        preview_id: grant.jti.clone(),
        status: "connected",
    });
    if route.as_ref().is_some_and(|r| {
        !r.task.is_finished()
            && r.grant_deadline.live()
            && r.pulse.lock().is_ok_and(|pulse| pulse.live())
    }) {
        return Ok(connected);
    }
    if let Some(previous) = route.take() {
        previous.task.abort();
        let _ = previous.task.await;
    }
    let permit = runtime
        .previews
        .routes
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let (connection, initial) = timeout(
        HANDSHAKE_TIMEOUT,
        connect(&runtime, &grant, &body.lease, &digest),
    )
    .await
    .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
    .map_err(|error| {
        eprintln!("runtime: preview gateway registration failed: {error}");
        StatusCode::BAD_GATEWAY
    })?;
    let active = Active {
        grant,
        digest,
        target,
        grant_deadline,
        pulse: Arc::new(Mutex::new(initial)),
    };
    active.check(&runtime)?;
    let pulse = active.pulse.clone();
    let task = tokio::spawn(async move {
        let _permit = permit;
        let mut current = connection;
        loop {
            if let Err(error) = active.serve(&runtime, current).await {
                eprintln!("runtime: preview tunnel closed: {error}");
            }
            if !matches!(tunnel_endpoint(&runtime.config), Ok(TunnelEndpoint::Tcp(_))) {
                return;
            }
            loop {
                tokio::time::sleep(LIVENESS_CHECK).await;
                if active.check(&runtime).is_err() {
                    return;
                }
                let handshake = connect(&runtime, &active.grant, &body.lease, &active.digest);
                if let Ok(Ok((next, renewed))) = timeout(HANDSHAKE_TIMEOUT, handshake).await {
                    if active.check(&runtime).is_err() || !renewed.live() {
                        return;
                    }
                    let Ok(mut deadline) = active.pulse.lock() else { return };
                    *deadline = renewed;
                    current = next;
                    break;
                }
            }
        }
    });
    *route = Some(Route {
        grant_deadline,
        pulse,
        task,
    });
    Ok(connected)
}

fn tls_config() -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for ca in CertificateDer::pem_file_iter("preview/ca.pem")? {
        roots.add(ca?)?;
    }
    ensure!(!roots.is_empty(), "missing preview CA");
    let certs =
        CertificateDer::pem_file_iter("preview/client.pem")?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivatePkcs8KeyDer::from_pem_file("preview/client.key")?;
    let mut config = ClientConfig::builder_with_provider(default_provider().into())
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key.into())?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(config)
}

async fn framed_read(io: &mut (impl AsyncRead + Unpin), limit: usize) -> Result<Vec<u8>> {
    let len = io.read_u32().await? as usize;
    ensure!(len > 0 && len <= limit, "invalid preview frame length");
    let mut body = vec![0; len];
    io.read_exact(&mut body).await?;
    Ok(body)
}

enum TunnelStream {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

enum TunnelEndpoint {
    Unix(PathBuf),
    Tcp(String),
}

fn valid_tcp_host_port(addr: &str) -> bool {
    if addr.parse::<SocketAddr>().is_ok() {
        return true;
    }
    let Some((host, port)) = addr.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && !host.contains('/')
        && !host.bytes().any(|b| b.is_ascii_whitespace())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

fn tunnel_endpoint(config: &crate::Config) -> Result<TunnelEndpoint> {
    let raw = env::var("AP_PREVIEW_TUNNEL_ADDR")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            config
                .preview_tunnel_addr
                .as_deref()
                .filter(|value| !value.trim().is_empty())
                .map(str::to_owned)
        });
    let Some(raw) = raw else {
        return Ok(TunnelEndpoint::Unix(PathBuf::from("preview.sock")));
    };
    let trimmed = raw.trim();
    if let Some(path) = trimmed.strip_prefix("unix://") {
        ensure!(!path.is_empty(), "invalid preview unix socket path");
        return Ok(TunnelEndpoint::Unix(PathBuf::from(path)));
    }
    if let Some(addr) = trimmed.strip_prefix("tcp://") {
        ensure!(valid_tcp_host_port(addr), "invalid preview TCP address");
        return Ok(TunnelEndpoint::Tcp(addr.to_owned()));
    }
    if trimmed.contains(':') && !trimmed.contains('/') {
        ensure!(valid_tcp_host_port(trimmed), "invalid preview TCP address");
        return Ok(TunnelEndpoint::Tcp(trimmed.to_owned()));
    }
    Ok(TunnelEndpoint::Unix(PathBuf::from(trimmed)))
}

type Connection = h2::server::Connection<TlsStream<TunnelStream>, Bytes>;

impl TunnelEndpoint {
    async fn connect(&self) -> Result<TunnelStream> {
        match self {
            Self::Unix(path) => {
                ensure!(
                    fs::symlink_metadata(path)?.file_type().is_socket(),
                    "invalid preview socket"
                );
                Ok(TunnelStream::Unix(UnixStream::connect(path).await?))
            }
            Self::Tcp(addr) => {
                let tcp = TcpStream::connect(addr).await?;
                let _ = tcp.set_nodelay(true);
                Ok(TunnelStream::Tcp(tcp))
            }
        }
    }
}

async fn connect(
    runtime: &Runtime,
    grant: &Grant,
    token: &str,
    digest: &str,
) -> Result<(Connection, Deadline)> {
    let stream = tunnel_endpoint(&runtime.config)?.connect().await?;
    let connector = TlsConnector::from(Arc::new(tls_config()?));
    let mut io = connector
        .connect(ServerName::try_from("preview.internal")?, stream)
        .await?;
    ensure!(
        io.get_ref().1.alpn_protocol() == Some(ALPN),
        "wrong preview ALPN"
    );
    io.write_u32(token.len().try_into()?).await?;
    io.write_all(token.as_bytes()).await?;
    io.flush().await?;
    let pulse = grant
        .pulse(
            &framed_read(&mut io, PULSE_MAX).await?,
            digest,
            &runtime.key,
        )
        .await?;
    let connection = h2::server::Builder::new()
        .max_concurrent_streams((STREAMS_PER_ROUTE + 2) as u32)
        .initial_window_size(64 * 1024)
        .initial_connection_window_size((STREAMS_PER_ROUTE as u32 + 1) * 128 * 1024)
        .max_header_list_size(4096)
        .max_send_buffer_size(32 * 1024)
        .max_concurrent_reset_streams(16)
        .max_pending_accept_reset_streams(16)
        .max_local_error_reset_streams(Some(16))
        .handshake(io)
        .await?;
    Ok((connection, pulse))
}

struct Active {
    grant: Grant,
    digest: String,
    target: PreviewTarget,
    grant_deadline: Deadline,
    pulse: Arc<Mutex<Deadline>>,
}

impl Active {
    fn check(&self, runtime: &Runtime) -> Result<Deadline, StatusCode> {
        let pulse = *self.pulse.lock().map_err(internal)?;
        if !self.grant_deadline.live() || !pulse.live() {
            return Err(StatusCode::GONE);
        }
        self.target
            .check(&runtime.boot, self.grant.exp)
            .map_err(|_| StatusCode::GONE)?;
        Ok(pulse)
    }

    async fn serve(&self, runtime: &Runtime, mut connection: Connection) -> Result<()> {
        let mut check = interval(LIVENESS_CHECK);
        let mut streams = FuturesUnordered::new();
        let mut pulses = FuturesUnordered::new();
        loop {
            let pulse = *self
                .pulse
                .lock()
                .map_err(|_| anyhow::anyhow!("preview deadline lock poisoned"))?;
            let expiry = pulse.monotonic.min(self.grant_deadline.monotonic);
            tokio::select! {
                biased;
                _ = sleep_until(expiry) => return Ok(()),
                _ = check.tick() => if self.check(runtime).is_err() { return Ok(()); },
                Some(result) = pulses.next(), if !pulses.is_empty() => {
                    let (verified, mut response): (Result<Deadline>, SendResponse<Bytes>) = result;
                    let Ok(old) = self.check(runtime) else { return Ok(()); };
                    let status = match verified {
                        Ok(next) if next.live() => {
                            if next.wall > old.wall {
                                *self.pulse.lock().map_err(|_| anyhow::anyhow!("preview deadline lock poisoned"))? = next;
                            }
                            StatusCode::NO_CONTENT
                        }
                        _ => StatusCode::FORBIDDEN,
                    };
                    let _ = reply(&mut response, status, true);
                }
                Some(()) = streams.next(), if !streams.is_empty() => (),
                incoming = connection.accept() => {
                    let Some(request) = incoming else { return Ok(()); };
                    let (request, mut response) = request?;
                    if self.check(runtime).is_err() { return Ok(()); }
                    if request.method() != Method::POST {
                        let _ = reply(&mut response, StatusCode::METHOD_NOT_ALLOWED, true);
                        continue;
                    }
                    match request.uri().path_and_query().map(|path| path.as_str()) {
                        Some("/v1/pulse") if pulses.is_empty() => {
                            pulses.push(self.refresh(runtime, request.into_body(), response));
                        }
                        Some("/v1/stream") if streams.len() < STREAMS_PER_ROUTE => {
                            match runtime.previews.streams.clone().try_acquire_owned() {
                                Ok(permit) => streams.push(self.stream(runtime, request.into_body(), response, permit)),
                                Err(_) => { let _ = reply(&mut response, StatusCode::SERVICE_UNAVAILABLE, true); }
                            }
                        }
                        Some("/v1/pulse" | "/v1/stream") => { let _ = reply(&mut response, StatusCode::SERVICE_UNAVAILABLE, true); }
                        _ => { let _ = reply(&mut response, StatusCode::NOT_FOUND, true); }
                    }
                }
            }
        }
    }

    async fn refresh(
        &self,
        runtime: &Runtime,
        body: RecvStream,
        response: SendResponse<Bytes>,
    ) -> (Result<Deadline>, SendResponse<Bytes>) {
        let result = timeout(PULSE_TIMEOUT, async {
            self.grant
                .pulse(&pulse_body(body).await?, &self.digest, &runtime.key)
                .await
        })
        .await
        .context("preview pulse timed out")
        .and_then(|result| result);
        (result, response)
    }

    async fn stream(
        &self,
        runtime: &Runtime,
        body: RecvStream,
        mut response: SendResponse<Bytes>,
        permit: OwnedSemaphorePermit,
    ) {
        let Ok(mut out) = reply(&mut response, StatusCode::OK, false) else {
            return;
        };
        if self.check(runtime).is_err()
            || self.relay(runtime, body, &mut out, permit).await.is_err()
        {
            out.send_reset(Reason::CANCEL);
        }
    }

    async fn relay(
        &self,
        runtime: &Runtime,
        body: RecvStream,
        out: &mut SendStream<Bytes>,
        permit: OwnedSemaphorePermit,
    ) -> Result<()> {
        let (mut child, _cancel) = self.target.exec(runtime, self.grant.exp, self.grant.port)?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let reap = tokio::spawn(async move {
            let _permit = permit;
            child.wait().await
        });
        relay_io(
            body,
            out,
            stdin.context("missing preview stdin")?,
            stdout.context("missing preview stdout")?,
        )
        .await?;
        let exit = tokio::select! {
            biased;
            reset = poll_fn(|cx| out.poll_reset(cx)) => anyhow::bail!("preview stream reset: {:?}", reset?),
            exit = timeout(UPLOAD_TIMEOUT, reap) => exit???,
        };
        ensure!(exit.success(), "preview guest relay failed");
        out.send_data(Bytes::new(), true)?;
        Ok(())
    }
}

fn reply(
    response: &mut SendResponse<Bytes>,
    status: StatusCode,
    end: bool,
) -> Result<SendStream<Bytes>> {
    Ok(response.send_response(Response::builder().status(status).body(())?, end)?)
}

async fn pulse_body(mut input: RecvStream) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(bytes) = input.data().await {
        let bytes = bytes?;
        ensure!(
            body.len() + bytes.len() <= PULSE_MAX,
            "preview pulse too large"
        );
        body.extend_from_slice(&bytes);
        input.flow_control().release_capacity(bytes.len())?;
    }
    Ok(body)
}

async fn relay_io(
    body: RecvStream,
    out: &mut SendStream<Bytes>,
    stdin: impl AsyncWrite + Unpin,
    stdout: impl AsyncRead + Unpin,
) -> Result<()> {
    let upload = upload(body, stdin);
    let download = download(out, stdout);
    tokio::pin!(upload, download);
    tokio::select! {
        sent = &mut upload => { sent?; download.await }
        received = &mut download => received,
    }
}

async fn upload(mut body: RecvStream, mut stdin: impl AsyncWrite + Unpin) -> Result<()> {
    let mut uploaded = 0;
    while let Some(bytes) = body.data().await {
        let bytes = bytes?;
        uploaded += bytes.len();
        ensure!(uploaded <= UPLOAD_MAX, "preview upload too large");
        timeout(UPLOAD_TIMEOUT, stdin.write_all(&bytes)).await??;
        body.flow_control().release_capacity(bytes.len())?;
    }
    stdin.shutdown().await?;
    Ok(())
}

async fn download(out: &mut SendStream<Bytes>, mut stdout: impl AsyncRead + Unpin) -> Result<()> {
    let mut buf = [0; 16384];
    loop {
        let n = tokio::select! {
            biased;
            reset = poll_fn(|cx| out.poll_reset(cx)) => anyhow::bail!("preview stream reset: {:?}", reset?),
            n = stdout.read(&mut buf) => n?,
        };
        if n == 0 {
            return Ok(());
        }
        let mut pending = Bytes::copy_from_slice(&buf[..n]);
        while !pending.is_empty() {
            out.reserve_capacity(pending.len());
            let capacity = poll_fn(|cx| out.poll_capacity(cx))
                .await
                .context("preview output closed")??;
            if capacity > 0 {
                out.send_data(pending.split_to(capacity.min(pending.len())), false)?;
            }
        }
    }
}
