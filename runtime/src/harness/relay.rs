use super::{Grant, demand::Workspace, valid_mcp_slug};
use crate::{lease, workspace};
use anyhow::{Result, bail, ensure};
use axum::{
    body::{Body, Bytes},
    http::{
        HeaderMap, Method, Request, StatusCode,
        header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE},
    },
    response::{IntoResponse, Response},
};
use hmac::{Hmac, Mac};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::{body::Incoming, client::conn::http1, server, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    convert::Infallible,
    future::Future,
    io,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpStream, UnixListener, UnixStream},
    sync::{Semaphore, SemaphorePermit},
    task::{JoinHandle, JoinSet},
    time::{Timeout, timeout},
};

const MODEL_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(130);
const TOOL_EXCHANGE_TIMEOUT: Duration =
    Duration::from_secs(crate::engine::TOOL_EXEC_TIMEOUT_SECS + 20);
const CONNECTION_TIMEOUT: Duration =
    Duration::from_secs(crate::engine::TOOL_EXEC_TIMEOUT_SECS + 30);
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(15);

const _: () = assert!(
    TOOL_EXCHANGE_TIMEOUT.as_secs() > crate::engine::TOOL_CLI_GUARD_TIMEOUT.as_secs()
);
const _: () = assert!(CONNECTION_TIMEOUT.as_secs() > TOOL_EXCHANGE_TIMEOUT.as_secs());

enum UpstreamStream {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

type UpstreamConnection = http1::Connection<TokioIo<UpstreamStream>, Body>;

struct UpstreamBody {
    body: Incoming,
    connection: Option<Pin<Box<Timeout<UpstreamConnection>>>>,
}

impl HttpBody for UpstreamBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if let Some(connection) = &mut self.connection
            && connection.as_mut().poll(cx).is_ready()
        {
            self.connection = None;
        }
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
}

pub struct Listener(JoinHandle<std::io::Result<()>>);

impl Drop for Listener {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Route {
    target: Target,
    path: String,
    permits: Semaphore,
    suspend: PathBuf,
}

impl Route {
    fn check_suspend(&self) -> Result<(), StatusCode> {
        match self.suspend.try_exists() {
            Ok(false) => Ok(()),
            Ok(true) => Err(StatusCode::SERVICE_UNAVAILABLE),
            Err(error) => {
                eprintln!("checking harness suspension: {error}");
                Err(StatusCode::SERVICE_UNAVAILABLE)
            }
        }
    }
}

enum Target {
    Model {
        socket: PathBuf,
        harness: String,
        routes: Vec<&'static str>,
        model: String,
        secret: String,
        prewarm_workspace: Option<Arc<Workspace>>,
    },
    Tools {
        workspace: Arc<Workspace>,
        incoming: String,
    },
}

impl Target {
    fn match_model_route(&self, req_path: &str, primary_path: &str) -> Option<&'static str> {
        let Self::Model { routes, .. } = self else {
            return None;
        };
        if let Some(suffix) = req_path.strip_prefix("/v1/")
            && let Some(&matched) = routes.iter().find(|&&r| r == suffix)
        {
            return Some(matched);
        }
        if req_path == primary_path {
            return routes.first().copied();
        }
        None
    }

    async fn destination(
        &self,
        matched_route: Option<&'static str>,
        override_model: Option<&str>,
    ) -> Result<(PathBuf, String, Option<String>)> {
        match self {
            Self::Model {
                socket,
                harness,
                routes,
                model,
                secret,
                prewarm_workspace,
            } => {
                if let Some(ws) = prewarm_workspace {
                    ws.prewarm();
                }
                let route = matched_route.unwrap_or_else(|| routes[0]);
                let active_model = override_model
                    .filter(|m| !m.is_empty() && m.len() <= 200 && m.bytes().all(|b| b.is_ascii_graphic()))
                    .unwrap_or(model.as_str());
                let issued = lease::now()?;
                let mut nonce = [0u8; 16];
                getrandom::fill(&mut nonce).map_err(|_| anyhow::anyhow!("nonce unavailable"))?;
                let nonce = format!("{:032x}", u128::from_be_bytes(nonce));
                let message =
                    format!("ap-model-request-v1\n{harness}\n{route}\n{active_model}\n{issued}\n{nonce}");
                let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())?;
                mac.update(message.as_bytes());
                let proof = format!("v1.{issued}.{nonce}.{:x}", mac.finalize().into_bytes());
                Ok((
                    socket.clone(),
                    proof,
                    Some(format!("/v1/harnesses/{harness}/{route}")),
                ))
            }
            Self::Tools { workspace, .. } => {
                let (sock, tok) = workspace.destination().await?;
                Ok((sock, tok, None))
            }
        }
    }
}

pub fn authorized(headers: &HeaderMap, expected: &str) -> bool {
    let mut auth = headers.get_all(AUTHORIZATION).iter();
    auth.next()
        .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "))
        .is_some_and(|actual| bool::from(actual.ct_eq(expected.as_bytes())))
        && auth.next().is_none()
}

pub async fn send(
    socket: &Path,
    path: &str,
    token: &str,
    body: Bytes,
) -> Result<Response, StatusCode> {
    send_with_timeout(socket, path, token, body, MODEL_EXCHANGE_TIMEOUT).await
}

async fn send_with_timeout(
    socket: &Path,
    path: &str,
    token: &str,
    body: Bytes,
    exchange_timeout: Duration,
) -> Result<Response, StatusCode> {
    let request = Request::post(path)
        .header("Host", "localhost")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header("Connection", "close")
        .body(Body::from(body))
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let exchange = async {
        let mut last_err = StatusCode::BAD_GATEWAY;
        let (mut sender, conn) = {
            let mut connected = None;
            for attempt in 0..3u32 {
                match UnixStream::connect(socket).await {
                    Ok(stream) => {
                        match http1::handshake(TokioIo::new(UpstreamStream::Unix(stream))).await {
                            Ok(pair) => {
                                connected = Some(pair);
                                break;
                            }
                            Err(_) => last_err = StatusCode::BAD_GATEWAY,
                        }
                    }
                    Err(_) => last_err = StatusCode::BAD_GATEWAY,
                }
                if attempt < 2 {
                    tokio::time::sleep(Duration::from_millis(100 * (attempt as u64 + 1))).await;
                }
            }
            connected.ok_or(last_err)?
        };
        let mut connection = Box::pin(timeout(CONNECTION_TIMEOUT, conn));
        let mut connection_active = true;
        let response = {
            let send = sender.send_request(request);
            tokio::pin!(send);
            tokio::select! {
                biased;
                response = &mut send => response,
                closed = &mut connection => {
                    closed.map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
                        .map_err(|_| StatusCode::BAD_GATEWAY)?;
                    connection_active = false;
                    send.await
                }
            }
            .map_err(|_| StatusCode::BAD_GATEWAY)?
        };
        let mut result = Response::builder()
            .status(response.status())
            .header("Cache-Control", "no-store");
        if let Some(content_type) = response.headers().get(CONTENT_TYPE) {
            result = result.header(CONTENT_TYPE, content_type);
        }
        if let Some(length) = response.headers().get("content-length") {
            result = result.header("content-length", length);
        }
        result
            .body(Body::new(UpstreamBody {
                body: response.into_body(),
                connection: connection_active.then_some(connection),
            }))
            .map_err(|_| StatusCode::BAD_GATEWAY)
    };
    timeout(exchange_timeout, exchange)
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
}

async fn forward<'a>(
    route: &'a Route,
    admitted: &OnceLock<SemaphorePermit<'a>>,
    request: Request<Incoming>,
    path: &str,
    limit: usize,
) -> Result<Response, StatusCode> {
    route.check_suspend()?;
    let matched_model_route = match &route.target {
        Target::Model { .. } => {
            let Some(matched) = route.target.match_model_route(request.uri().path(), path) else {
                return Err(StatusCode::NOT_FOUND);
            };
            Some(matched)
        }
        Target::Tools { .. } => {
            if request.uri().path() != path {
                return Err(StatusCode::NOT_FOUND);
            }
            None
        }
    };
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if let Target::Tools { incoming, .. } = &route.target
        && !authorized(request.headers(), incoming)
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let permit = match route.target {
        Target::Tools { .. } => route
            .permits
            .acquire()
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
        Target::Model { .. } => route
            .permits
            .try_acquire()
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?,
    };
    admitted
        .set(permit)
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let body = request.into_body();
    if body.size_hint().lower() > limit as u64 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let body = timeout(UPLOAD_TIMEOUT, Limited::new(body, limit).collect())
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|error| {
            if error.is::<LengthLimitError>() {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            }
        })?
        .to_bytes();
    route.check_suspend()?;
    if matches!(route.target, Target::Tools { .. }) {
        serde_json::from_slice::<workspace::Tool>(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    }
    let override_model = if matched_model_route.is_some() {
        serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("model")?.as_str().map(str::to_owned))
    } else {
        None
    };
    let (socket, token, upstream_path) = match route
        .target
        .destination(matched_model_route, override_model.as_deref())
        .await
    {
        Ok(destination) => destination,
        Err(error) => {
            eprintln!("harness endpoint unavailable: {error}");
            if let Some(failure) = error.downcast_ref::<super::demand::StartupFailure>() {
                let payload = serde_json::json!({
                    "error": "workspace_startup_failed",
                    "detail": failure.0,
                });
                let response = Response::builder()
                    .status(StatusCode::UNPROCESSABLE_ENTITY)
                    .header(CONTENT_TYPE, "application/json")
                    .header("Cache-Control", "no-store")
                    .body(Body::from(payload.to_string()))
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                return Ok(response);
            }
            if let Some(terminal) = error.downcast_ref::<super::demand::TerminalError>() {
                let payload = serde_json::json!({
                    "error": "workspace_unavailable",
                    "detail": terminal.0,
                });
                let response = Response::builder()
                    .status(StatusCode::CONFLICT)
                    .header(CONTENT_TYPE, "application/json")
                    .header("Cache-Control", "no-store")
                    .body(Body::from(payload.to_string()))
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                return Ok(response);
            }
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
    };
    route.check_suspend()?;
    let target_path = if route.path.starts_with("/v1/harnesses/") {
        upstream_path.as_deref().unwrap_or(&route.path)
    } else {
        &route.path
    };
    let exchange_timeout = match &route.target {
        Target::Tools { .. } => TOOL_EXCHANGE_TIMEOUT,
        Target::Model { .. } => MODEL_EXCHANGE_TIMEOUT,
    };
    send_with_timeout(&socket, target_path, &token, body, exchange_timeout).await
}

async fn serve(
    listener: UnixListener,
    route: Route,
    path: String,
    limit: usize,
) -> std::io::Result<()> {
    let connection_limit = 2 * route.permits.available_permits();
    let route = Arc::new(route);
    let path: Arc<str> = path.into();
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept(), if connections.len() < connection_limit => {
                let (stream, _) = accepted?;
                let route = route.clone();
                let path = path.clone();
                connections.spawn(async move {
                    let admitted = OnceLock::new();
                    let route = &*route;
                    let admitted = &admitted;
                    let path = &*path;
                    let service = service_fn(move |request| async move {
                        Ok::<_, Infallible>(
                            forward(route, admitted, request, path, limit).await.into_response()
                        )
                    });
                    let result = timeout(
                        CONNECTION_TIMEOUT,
                        server::conn::http1::Builder::new()
                            .keep_alive(false)
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(10))
                            .serve_connection(TokioIo::new(stream), service),
                    ).await;
                    if !matches!(result, Ok(Ok(()))) && admitted.get().is_some() {
                        eprintln!("harness relay connection: {result:?}");
                    }
                });
            }
            Some(result) = connections.join_next() => {
                if let Err(error) = result {
                    eprintln!("harness relay task: {error}");
                }
            }
        }
    }
}

fn listen(socket: &Path, path: &str, route: Route, limit: usize) -> Result<Listener> {
    let listener = UnixListener::bind(socket)?;
    Ok(Listener(tokio::spawn(serve(
        listener,
        route,
        path.to_owned(),
        limit,
    ))))
}

pub fn model(
    socket: &Path,
    job: &Path,
    grant: &Grant,
    token: String,
    prewarm_workspace: Option<Arc<Workspace>>,
) -> Result<Listener> {
    let routes: Vec<&'static str> = match grant.harness.as_str() {
        "pi" => vec!["chat/completions", "messages"],
        "agy" => vec!["chat/completions", "messages"],
        "codex" => vec!["responses"],
        _ => vec!["messages"],
    };
    let primary = routes[0];
    let route = Route {
        target: Target::Model {
            socket: "gateway.sock".into(),
            harness: grant.sub.clone(),
            routes,
            model: grant.model_id.clone(),
            secret: token,
            prewarm_workspace,
        },
        path: format!("/v1/harnesses/{}/{primary}", grant.sub),
        permits: Semaphore::new(16),
        suspend: job.join("suspend"),
    };
    listen(socket, &format!("/v1/{primary}"), route, 8 * 1024 * 1024)
}

pub fn tools(
    socket: &Path,
    job: &Path,
    workspace: Arc<Workspace>,
    incoming: String,
) -> Result<Listener> {
    let route = Route {
        target: Target::Tools {
            workspace,
            incoming,
        },
        path: "/v1/tools".into(),
        permits: Semaphore::new(crate::engine::TOOL_SLOTS),
        suspend: job.join("suspend"),
    };
    listen(socket, "/v1/tools", route, 512 * 1024)
}

enum McpUpstream {
    Unix(PathBuf),
    Tcp {
        addr: String,
        host: String,
        base_path: String,
    },
}

impl McpUpstream {
    fn parse(raw: &str) -> Result<Self> {
        if let Some(sock) = raw.strip_prefix("unix://") {
            ensure!(sock.starts_with('/') && sock.len() > 1, "invalid unix MCP gateway URL");
            return Ok(Self::Unix(PathBuf::from(sock)));
        }
        let Some(rest) = raw.strip_prefix("http://") else {
            bail!("unsupported MCP gateway URL scheme");
        };
        ensure!(
            !rest.contains(['?', '#', '@']) && !rest.bytes().any(|b| b.is_ascii_whitespace()),
            "invalid MCP gateway URL"
        );
        let (authority, path) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{}", p.trim_end_matches('/'))),
            None => (rest, String::new()),
        };
        ensure!(!authority.is_empty(), "missing MCP gateway host");
        let base_path = if path == "/" { String::new() } else { path };
        let addr = if authority.starts_with('[') {
            if authority.contains("]:") {
                authority.to_owned()
            } else {
                format!("{authority}:80")
            }
        } else if authority.contains(':') {
            authority.to_owned()
        } else {
            format!("{authority}:80")
        };
        Ok(Self::Tcp {
            addr,
            host: authority.to_owned(),
            base_path,
        })
    }

    fn host_header(&self) -> &str {
        match self {
            Self::Unix(_) => "localhost",
            Self::Tcp { host, .. } => host,
        }
    }

    fn base_path(&self) -> &str {
        match self {
            Self::Unix(_) => "",
            Self::Tcp { base_path, .. } => base_path,
        }
    }

    async fn connect(&self) -> Result<UpstreamStream, StatusCode> {
        match self {
            Self::Unix(path) => UnixStream::connect(path)
                .await
                .map(UpstreamStream::Unix)
                .map_err(|_| StatusCode::BAD_GATEWAY),
            Self::Tcp { addr, .. } => TcpStream::connect(addr)
                .await
                .map(UpstreamStream::Tcp)
                .map_err(|_| StatusCode::BAD_GATEWAY),
        }
    }
}

struct McpRoute {
    upstream: McpUpstream,
    tokens: BTreeMap<String, String>,
    default_token: Option<String>,
    permits: Semaphore,
    suspend: PathBuf,
}

impl McpRoute {
    fn check_suspend(&self) -> Result<(), StatusCode> {
        match self.suspend.try_exists() {
            Ok(false) => Ok(()),
            Ok(true) => Err(StatusCode::SERVICE_UNAVAILABLE),
            Err(error) => {
                eprintln!("checking harness suspension: {error}");
                Err(StatusCode::SERVICE_UNAVAILABLE)
            }
        }
    }

    fn resolve(&self, req_path: &str) -> Result<(String, &str), StatusCode> {
        if let Some(toolkit) = req_path.strip_prefix("/mcp/") {
            if !valid_mcp_slug(toolkit) {
                return Err(StatusCode::NOT_FOUND);
            }
            let token = self
                .tokens
                .get(toolkit)
                .or(self.default_token.as_ref())
                .map(String::as_str)
                .ok_or(StatusCode::FORBIDDEN)?;
            return Ok((format!("{}/mcp/{toolkit}", self.upstream.base_path()), token));
        }
        if req_path == "/mcp" {
            if self.tokens.len() == 1
                && let Some((toolkit, token)) = self.tokens.iter().next()
            {
                return Ok((format!("{}/mcp/{toolkit}", self.upstream.base_path()), token));
            }
            if let Some(token) = self.default_token.as_deref() {
                return Ok((format!("{}/mcp", self.upstream.base_path()), token));
            }
        }
        Err(StatusCode::NOT_FOUND)
    }
}

async fn forward_mcp<'a>(
    route: &'a McpRoute,
    admitted: &OnceLock<SemaphorePermit<'a>>,
    request: Request<Incoming>,
) -> Result<Response, StatusCode> {
    const MAX_MCP_BODY: usize = 4 * 1024 * 1024;
    route.check_suspend()?;
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let (upstream_path, token) = route.resolve(request.uri().path())?;
    let permit = route
        .permits
        .try_acquire()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    admitted
        .set(permit)
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let content_type = request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_owned();
    let mcp_session_id = request
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = request.into_body();
    if body.size_hint().lower() > MAX_MCP_BODY as u64 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let body = timeout(UPLOAD_TIMEOUT, Limited::new(body, MAX_MCP_BODY).collect())
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|error| {
            if error.is::<LengthLimitError>() {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            }
        })?
        .to_bytes();
    route.check_suspend()?;

    let mut req_builder = Request::post(upstream_path)
        .header("Host", route.upstream.host_header())
        .header(CONTENT_TYPE, content_type)
        .header(ACCEPT, "application/json, text/event-stream")
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header("Connection", "close");
    if let Some(session_id) = mcp_session_id {
        req_builder = req_builder.header("Mcp-Session-Id", session_id);
    }
    let upstream_req = req_builder
        .body(Body::from(body))
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    let exchange = async {
        let stream = route.upstream.connect().await?;
        let (mut sender, conn) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        let mut connection = Box::pin(timeout(CONNECTION_TIMEOUT, conn));
        let mut connection_active = true;
        let response = {
            let send = sender.send_request(upstream_req);
            tokio::pin!(send);
            tokio::select! {
                biased;
                response = &mut send => response,
                closed = &mut connection => {
                    closed.map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
                        .map_err(|_| StatusCode::BAD_GATEWAY)?;
                    connection_active = false;
                    send.await
                }
            }
            .map_err(|_| StatusCode::BAD_GATEWAY)?
        };
        let mut result = Response::builder()
            .status(response.status())
            .header("Cache-Control", "no-store");
        if let Some(ct) = response.headers().get(CONTENT_TYPE) {
            result = result.header(CONTENT_TYPE, ct);
        }
        if let Some(length) = response.headers().get("content-length") {
            result = result.header("content-length", length);
        }
        if let Some(sid) = response.headers().get("mcp-session-id") {
            result = result.header("mcp-session-id", sid);
        }
        result
            .body(Body::new(UpstreamBody {
                body: response.into_body(),
                connection: connection_active.then_some(connection),
            }))
            .map_err(|_| StatusCode::BAD_GATEWAY)
    };
    timeout(Duration::from_secs(60), exchange)
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
}

async fn serve_mcp(listener: UnixListener, route: McpRoute) -> io::Result<()> {
    let connection_limit = 2 * route.permits.available_permits();
    let route = Arc::new(route);
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept(), if connections.len() < connection_limit => {
                let (stream, _) = accepted?;
                let route = route.clone();
                connections.spawn(async move {
                    let admitted = OnceLock::new();
                    let route = &*route;
                    let admitted = &admitted;
                    let service = service_fn(move |request| async move {
                        Ok::<_, Infallible>(
                            forward_mcp(route, admitted, request).await.into_response()
                        )
                    });
                    let result = timeout(
                        CONNECTION_TIMEOUT,
                        server::conn::http1::Builder::new()
                            .keep_alive(false)
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(10))
                            .serve_connection(TokioIo::new(stream), service),
                    ).await;
                    if !matches!(result, Ok(Ok(()))) && admitted.get().is_some() {
                        eprintln!("harness mcp relay connection: {result:?}");
                    }
                });
            }
            Some(result) = connections.join_next() => {
                if let Err(error) = result {
                    eprintln!("harness mcp relay task: {error}");
                }
            }
        }
    }
}

pub fn mcp(
    socket: &Path,
    job: &Path,
    gateway_url: &str,
    tokens: BTreeMap<String, String>,
    default_token: Option<String>,
) -> Result<Listener> {
    let upstream = McpUpstream::parse(gateway_url)?;
    let listener = UnixListener::bind(socket)?;
    let route = McpRoute {
        upstream,
        tokens,
        default_token,
        permits: Semaphore::new(16),
        suspend: job.join("suspend"),
    };
    Ok(Listener(tokio::spawn(serve_mcp(listener, route))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    fn relay() -> (TempDir, Listener, UnixListener) {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let upstream = dir.path().join("upstream");
        let target = UnixListener::bind(&upstream).unwrap();
        let listener = UnixListener::bind(dir.path().join("relay")).unwrap();
        let route = Route {
            target: Target::Model {
                socket: upstream,
                harness: "test".into(),
                routes: vec!["messages"],
                model: "fixture".into(),
                secret: "upstream-token".into(),
                prewarm_workspace: None,
            },
            path: "/target".into(),
            permits: Semaphore::new(1),
            suspend: dir.path().join("suspend"),
        };
        let running = Listener(tokio::spawn(serve(listener, route, "/relay".into(), 16)));
        (dir, running, target)
    }

    async fn request(dir: &Path, headers: &str, body: &str) -> BufReader<UnixStream> {
        let mut client = UnixStream::connect(dir.join("relay")).await.unwrap();
        client.write_all(format!("POST /relay HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer local-token\r\n{headers}\r\n{body}").as_bytes()).await.unwrap();
        BufReader::new(client)
    }

    async fn headers(stream: &mut BufReader<UnixStream>) -> String {
        let mut head = String::new();
        loop {
            let mut line = String::new();
            assert!(stream.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" {
                return head;
            }
            head.push_str(&line);
        }
    }

    #[tokio::test]
    async fn relay_admits_before_buffering_and_times_out_stalled_upload() {
        let (dir, _relay, _upstream) = relay();
        let mut incomplete = request(
            dir.path(),
            "Content-Length: 5\r\nExpect: 100-continue\r\n",
            "",
        )
        .await;
        let interim = timeout(Duration::from_secs(2), headers(&mut incomplete))
            .await
            .unwrap();
        assert!(interim.starts_with("HTTP/1.1 100 "), "{interim}");
        incomplete.get_mut().write_all(b"ab").await.unwrap();
        let mut other = request(dir.path(), "Content-Length: 4\r\n", "test").await;
        let rejected = timeout(Duration::from_secs(2), headers(&mut other))
            .await
            .unwrap();
        assert!(rejected.starts_with("HTTP/1.1 429 "), "{rejected}");
        let expired = timeout(
            UPLOAD_TIMEOUT + Duration::from_secs(2),
            headers(&mut incomplete),
        )
        .await
        .unwrap();
        assert!(expired.starts_with("HTTP/1.1 408 "), "{expired}");
        let mut too_big = request(
            dir.path(),
            "Transfer-Encoding: chunked\r\n",
            "11\r\n12345678901234567\r\n0\r\n\r\n",
        )
        .await;
        let rejected = timeout(Duration::from_secs(2), headers(&mut too_big))
            .await
            .unwrap();
        assert!(rejected.starts_with("HTTP/1.1 413 "), "{rejected}");
    }

    #[tokio::test]
    async fn relay_suspend_marker_fences_new_requests_and_pending_uploads() {
        let (dir, _relay, _upstream) = relay();
        timeout(Duration::from_secs(5), async {
            let mut upload = request(
                dir.path(),
                "Content-Length: 4\r\nExpect: 100-continue\r\n",
                "",
            )
            .await;
            assert!(headers(&mut upload).await.starts_with("HTTP/1.1 100 "));
            std::fs::File::create(dir.path().join("suspend")).unwrap();
            let mut new = request(dir.path(), "Content-Length: 4\r\n", "test").await;
            assert!(headers(&mut new).await.starts_with("HTTP/1.1 503 "));
            upload.get_mut().write_all(b"test").await.unwrap();
            assert!(headers(&mut upload).await.starts_with("HTTP/1.1 503 "));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn relay_holds_admission_through_stream_completion_and_disconnect() {
        let (dir, _relay, upstream) = relay();
        timeout(Duration::from_secs(5), async {
            for cancel in [false, true] {
                let mut client = request(dir.path(), "Content-Length: 4\r\n", "test").await;
                let (target, _) = upstream.accept().await.unwrap();
                let mut target = BufReader::new(target);
                let head = headers(&mut target).await;
                assert!(head.starts_with("POST /target HTTP/1.1\r\n"));
                assert!(head.contains("authorization: Bearer v1."));
                assert!(!head.contains("upstream-token"));
                let mut upload = [0; 4];
                target.read_exact(&mut upload).await.unwrap();
                assert_eq!(&upload, b"test");
                target
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabc")
                    .await
                    .unwrap();
                assert!(headers(&mut client).await.starts_with("HTTP/1.1 200 "));
                let mut response = [0; 3];
                client.read_exact(&mut response).await.unwrap();
                assert_eq!(&response, b"abc");
                let mut other = request(dir.path(), "Content-Length: 0\r\n", "").await;
                assert!(headers(&mut other).await.starts_with("HTTP/1.1 429 "));
                if cancel {
                    drop(client);
                    assert_eq!(target.read(&mut response).await.unwrap(), 0);
                } else {
                    target.get_mut().write_all(b"def").await.unwrap();
                    client.read_exact(&mut response).await.unwrap();
                    assert_eq!(&response, b"def");
                    assert_eq!(client.read(&mut response).await.unwrap(), 0);
                }
            }
            let mut client = request(dir.path(), "Content-Length: 0\r\n", "").await;
            let (target, _) = upstream.accept().await.unwrap();
            let mut target = BufReader::new(target);
            headers(&mut target).await;
            target
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            assert!(headers(&mut client).await.starts_with("HTTP/1.1 204 "));
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn relay_allows_long_running_tool_exchange_beyond_130s() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let upstream_path = dir.path().join("upstream");
        let upstream = UnixListener::bind(&upstream_path).unwrap();
        let server = tokio::spawn(async move {
            let (target, _) = upstream.accept().await.unwrap();
            let mut target = BufReader::new(target);
            headers(&mut target).await;
            tokio::time::sleep(Duration::from_secs(590)).await;
            target
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });
        let response = send_with_timeout(
            &upstream_path,
            "/v1/tools",
            "tok",
            Bytes::from_static(b"{}"),
            TOOL_EXCHANGE_TIMEOUT,
        )
        .await
        .expect("590s tool exchange must succeed within TOOL_EXCHANGE_TIMEOUT");
        assert_eq!(response.status(), StatusCode::OK);
        server.await.unwrap();
    }
}
