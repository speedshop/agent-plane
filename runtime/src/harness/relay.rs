use super::{Grant, demand::Workspace};
use crate::{lease, workspace};
use anyhow::Result;
use axum::{
    body::{Body, Bytes},
    http::{
        HeaderMap, Method, Request, StatusCode,
        header::{AUTHORIZATION, CONTENT_TYPE},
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
    convert::Infallible,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    net::{UnixListener, UnixStream},
    sync::{Semaphore, SemaphorePermit},
    task::{JoinHandle, JoinSet},
    time::{Timeout, timeout},
};

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(300);
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(15);

type UpstreamConnection = http1::Connection<TokioIo<UnixStream>, Body>;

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
        route: &'static str,
        model: String,
        secret: String,
    },
    Tools {
        workspace: Box<Workspace>,
        incoming: String,
    },
}

impl Target {
    async fn destination(&self) -> Result<(PathBuf, String)> {
        match self {
            Self::Model {
                socket,
                harness,
                route,
                model,
                secret,
            } => {
                let issued = lease::now()?;
                let mut nonce = [0u8; 16];
                getrandom::fill(&mut nonce).map_err(|_| anyhow::anyhow!("nonce unavailable"))?;
                let nonce = format!("{:032x}", u128::from_be_bytes(nonce));
                let message =
                    format!("ap-model-request-v1\n{harness}\n{route}\n{model}\n{issued}\n{nonce}");
                let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())?;
                mac.update(message.as_bytes());
                let proof = format!("v1.{issued}.{nonce}.{:x}", mac.finalize().into_bytes());
                Ok((socket.clone(), proof))
            }
            Self::Tools { workspace, .. } => workspace.destination().await,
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
    let request = Request::post(path)
        .header("Host", "localhost")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header("Connection", "close")
        .body(Body::from(body))
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let exchange = async {
        let stream = UnixStream::connect(socket)
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        let (mut sender, conn) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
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
    timeout(Duration::from_secs(130), exchange)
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
    if request.uri().path() != path {
        return Err(StatusCode::NOT_FOUND);
    }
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
    let (socket, token) = route.target.destination().await.map_err(|error| {
        eprintln!("harness endpoint unavailable: {error}");
        StatusCode::SERVICE_UNAVAILABLE
    })?;
    route.check_suspend()?;
    send(&socket, &route.path, &token, body).await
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

pub fn model(socket: &Path, job: &Path, grant: &Grant, token: String) -> Result<Listener> {
    let suffix = match grant.harness.as_str() {
        "pi" | "codex" | "agy" => "chat/completions",
        _ => "messages",
    };
    let route = Route {
        target: Target::Model {
            socket: "gateway.sock".into(),
            harness: grant.sub.clone(),
            route: suffix,
            model: grant.model_id.clone(),
            secret: token,
        },
        path: format!("/v1/harnesses/{}/{suffix}", grant.sub),
        permits: Semaphore::new(16),
        suspend: job.join("suspend"),
    };
    listen(socket, &format!("/v1/{suffix}"), route, 8 * 1024 * 1024)
}

pub fn tools(
    socket: &Path,
    job: &Path,
    workspace: Workspace,
    incoming: String,
) -> Result<Listener> {
    let route = Route {
        target: Target::Tools {
            workspace: Box::new(workspace),
            incoming,
        },
        path: "/v1/tools".into(),
        permits: Semaphore::new(1),
        suspend: job.join("suspend"),
    };
    listen(socket, "/v1/tools", route, 512 * 1024)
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
                route: "messages",
                model: "fixture".into(),
                secret: "upstream-token".into(),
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
}
