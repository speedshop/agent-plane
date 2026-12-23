use anyhow::{Context, Result, bail, ensure};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{
    Request, Response, StatusCode, Uri,
    body::{Bytes, Incoming},
    header::{HeaderName, HeaderValue},
    server::conn::http1 as server_http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use std::{
    convert::Infallible,
    fs::{self, File, OpenOptions},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

pub const SANDBOX_ATTESTATION_HEADER: &str = "X-Agent-Plane-Sandbox-Attestation";

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-connection",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

pub struct SandboxEgress {
    local_url: String,
    ip: IpAddr,
    _lock: Option<File>,
    task: JoinHandle<()>,
}

impl SandboxEgress {
    pub async fn start(
        lock_dir: &Path,
        bind_cidr: Option<&str>,
        seed_id: &str,
        upstream_gateway_url: &str,
        attestation: &str,
    ) -> Result<Self> {
        Self::start_with_renewal(
            lock_dir,
            bind_cidr,
            seed_id,
            upstream_gateway_url,
            attestation,
            None,
        )
        .await
    }

    pub async fn start_with_renewal(
        lock_dir: &Path,
        bind_cidr: Option<&str>,
        seed_id: &str,
        upstream_gateway_url: &str,
        attestation: &str,
        renewal: Option<std::path::PathBuf>,
    ) -> Result<Self> {
        ensure!(
            !attestation.trim().is_empty(),
            "sandbox egress attestation must not be empty"
        );
        let upstream = parse_upstream(upstream_gateway_url)?;
        let attestation_value = HeaderValue::from_str(attestation)
            .context("invalid sandbox egress attestation header value")?;

        let (listener, ip, lock) = match bind_cidr {
            Some(cidr) => bind_from_cidr(lock_dir, cidr, seed_id).await?,
            None => {
                ensure!(
                    is_loopback_host(&upstream.host),
                    "egress_bind_cidr (or AP_EGRESS_BIND_CIDR) is required for non-loopback egress_gateway_url"
                );
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                    .await
                    .context("bind loopback sandbox egress listener")?;
                (listener, IpAddr::V4(Ipv4Addr::LOCALHOST), None)
            }
        };

        let addr = listener.local_addr()?;
        let local_url = format!("http://{addr}");
        let state = Arc::new(ForwardState {
            upstream,
            attestation: attestation_value,
            renewal,
        });

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let state = state.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req| {
                        let state = state.clone();
                        async move { Ok::<_, Infallible>(forward_request(req, state).await) }
                    });
                    let _ = server_http1::Builder::new()
                        .preserve_header_case(true)
                        .serve_connection(io, service)
                        .await;
                });
            }
        });

        Ok(Self {
            local_url,
            ip,
            _lock: lock,
            task,
        })
    }

    pub fn url(&self) -> &str {
        &self.local_url
    }

    pub fn ip(&self) -> IpAddr {
        self.ip
    }
}

impl Drop for SandboxEgress {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct UpstreamTarget {
    authority: String,
    host: String,
    port: u16,
    base_path: String,
}

struct ForwardState {
    upstream: UpstreamTarget,
    attestation: HeaderValue,
    renewal: Option<std::path::PathBuf>,
}

fn parse_upstream(raw: &str) -> Result<UpstreamTarget> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .context("sandbox egress forwarder requires an http:// egress_gateway_url")?;
    let (authority, base_path) = match rest.split_once('/') {
        Some((auth, path)) => (auth, format!("/{}", path.trim_end_matches('/'))),
        None => (rest, String::new()),
    };
    ensure!(!authority.is_empty(), "empty egress_gateway_url authority");
    ensure!(
        !authority.contains('@'),
        "egress_gateway_url must not contain credentials"
    );

    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (h, tail) = after_bracket
            .split_once(']')
            .context("invalid IPv6 egress_gateway_url")?;
        let p = match tail {
            "" => 80,
            t => t
                .strip_prefix(':')
                .context("invalid IPv6 port in egress_gateway_url")?
                .parse::<u16>()
                .context("invalid port in egress_gateway_url")?,
        };
        (h.to_owned(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .context("invalid port in egress_gateway_url")?;
        (h.to_owned(), p)
    } else {
        (authority.to_owned(), 80)
    };
    ensure!(!host.is_empty(), "empty host in egress_gateway_url");

    Ok(UpstreamTarget {
        authority: authority.to_owned(),
        host,
        port,
        base_path,
    })
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn parse_ipv4_cidr(cidr: &str) -> Result<(u32, u32)> {
    let (ip_str, prefix_str) = cidr
        .trim()
        .split_once('/')
        .context("egress_bind_cidr must be an IPv4 CIDR (e.g. 10.200.0.0/16)")?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .context("egress_bind_cidr must be an IPv4 address")?;
    let prefix: u8 = prefix_str
        .parse()
        .context("egress_bind_cidr prefix must be 0..=32")?;
    ensure!(
        (8..=32).contains(&prefix) && prefix != 31,
        "egress_bind_cidr prefix must be between /8 and /30 (or /32)"
    );
    let base = u32::from(ip);
    if prefix == 32 {
        return Ok((base, 1));
    }
    let mask = !0u32 << (32 - prefix);
    let network = base & mask;
    let total = 1u32 << (32 - prefix);
    Ok((network + 1, total - 2))
}

async fn bind_from_cidr(
    lock_dir: &Path,
    cidr: &str,
    seed_id: &str,
) -> Result<(TcpListener, IpAddr, Option<File>)> {
    let (first_host, count) = parse_ipv4_cidr(cidr)?;
    fs::create_dir_all(lock_dir).context("create egress-ips lock directory")?;

    let digest = Sha256::digest(seed_id.as_bytes());
    let start_offset = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % count;

    let mut last_err: Option<anyhow::Error> = None;
    for i in 0..count {
        let host_u32 = first_host + ((start_offset + i) % count);
        let ip = Ipv4Addr::from(host_u32);
        let lock_path = lock_dir.join(format!("{ip}.lock"));
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("open egress IP lock {}", lock_path.display()))?;
        if file.try_lock().is_err() {
            continue;
        }
        match TcpListener::bind(SocketAddr::from((ip, 0))).await {
            Ok(listener) => return Ok((listener, IpAddr::V4(ip), Some(file))),
            Err(err) => {
                last_err = Some(err.into());
                continue;
            }
        }
    }

    match last_err {
        Some(err) => bail!("no bindable IP available in egress_bind_cidr {cidr}: {err}"),
        None => bail!("all {count} IPs in egress_bind_cidr {cidr} are currently in use"),
    }
}

fn empty_body(bytes: &'static [u8]) -> BoxBody<Bytes, hyper::Error> {
    Full::new(Bytes::from_static(bytes))
        .map_err(|never| match never {})
        .boxed()
}

fn simple_response(status: StatusCode, body: &'static [u8]) -> Response<BoxBody<Bytes, hyper::Error>> {
    let mut response = Response::new(empty_body(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        hyper::header::CACHE_CONTROL,
        hyper::header::HeaderValue::from_static("no-store"),
    );
    response
}

async fn forward_request(
    req: Request<Incoming>,
    state: Arc<ForwardState>,
) -> Response<BoxBody<Bytes, hyper::Error>> {
    let (parts, body) = req.into_parts();

    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let target_path = if state.upstream.base_path.is_empty() {
        path_and_query.to_owned()
    } else {
        format!("{}{}", state.upstream.base_path, path_and_query)
    };
    let Ok(upstream_uri) = target_path.parse::<Uri>() else {
        return simple_response(StatusCode::BAD_REQUEST, b"bad request\n");
    };

    let Ok(stream) = TcpStream::connect((state.upstream.host.as_str(), state.upstream.port)).await
    else {
        return simple_response(StatusCode::BAD_GATEWAY, b"egress gateway unreachable\n");
    };

    let Ok((mut sender, conn)) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await
    else {
        return simple_response(StatusCode::BAD_GATEWAY, b"egress gateway handshake failed\n");
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder().method(parts.method).uri(upstream_uri);
    let connection_tokens: Vec<String> = parts
        .headers
        .get_all(hyper::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();

    if let Some(headers) = builder.headers_mut() {
        for (name, value) in &parts.headers {
            let lower = name.as_str().to_ascii_lowercase();
            if lower == "host"
                || lower == SANDBOX_ATTESTATION_HEADER.to_ascii_lowercase()
                || HOP_BY_HOP_HEADERS.contains(&lower.as_str())
                || connection_tokens.iter().any(|t| t == &lower)
            {
                continue;
            }
            headers.append(name, value.clone());
        }
        if let Ok(host_val) = HeaderValue::from_str(&state.upstream.authority) {
            headers.insert(hyper::header::HOST, host_val);
        }
        headers.insert(
            HeaderName::from_static("x-agent-plane-sandbox-attestation"),
            state
                .renewal
                .as_ref()
                .and_then(|path| fs::read(path).ok())
                .and_then(|bytes| HeaderValue::from_bytes(&bytes).ok())
                .unwrap_or_else(|| state.attestation.clone()),
        );
    }

    let Ok(upstream_req) = builder.body(body) else {
        return simple_response(StatusCode::BAD_GATEWAY, b"failed to build egress request\n");
    };

    let Ok(resp) = sender.send_request(upstream_req).await else {
        return simple_response(StatusCode::BAD_GATEWAY, b"egress gateway request failed\n");
    };

    let (resp_parts, resp_body) = resp.into_parts();
    let resp_conn_tokens: Vec<String> = resp_parts
        .headers
        .get_all(hyper::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();

    let mut out = Response::builder().status(resp_parts.status);
    if let Some(headers) = out.headers_mut() {
        for (name, value) in &resp_parts.headers {
            let lower = name.as_str().to_ascii_lowercase();
            if HOP_BY_HOP_HEADERS.contains(&lower.as_str())
                || resp_conn_tokens.iter().any(|t| t == &lower)
            {
                continue;
            }
            headers.append(name, value.clone());
        }
    }
    out.body(resp_body.boxed())
        .unwrap_or_else(|_| simple_response(StatusCode::BAD_GATEWAY, b"bad gateway\n"))
}
