use super::types::HealthCheck;
use super::{HEALTH_PROBE_TIMEOUT, MAX_REQUEST_BYTES};
use anyhow::{Context, Result, anyhow, bail, ensure};
use http::Uri;
use std::{
    process::Child,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixStream},
    time::{sleep, timeout},
};

pub(super) async fn wait_for_readiness(
    child: &mut Child,
    health: Option<&HealthCheck>,
    wait: Duration,
    startup_grace: Duration,
) -> Result<()> {
    let deadline = Instant::now() + wait;
    match health {
        Some(check) => loop {
            if let Some(status) = child.try_wait()? {
                bail!("service exited before passing health check ({status})");
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let probe_wait = remaining
                .min(HEALTH_PROBE_TIMEOUT)
                .max(Duration::from_millis(10));
            match probe_health(check, probe_wait).await {
                Ok(()) => return Ok(()),
                Err(err) => {
                    if Instant::now() >= deadline {
                        return Err(err).context("health check timed out");
                    }
                    sleep(Duration::from_millis(25).min(remaining)).await;
                }
            }
        },
        None => {
            let grace_deadline = Instant::now() + startup_grace.min(wait);
            while Instant::now() < grace_deadline {
                if let Some(status) = child.try_wait()? {
                    bail!("service exited during startup ({status})");
                }
                sleep(Duration::from_millis(20)).await;
            }
            if let Some(status) = child.try_wait()? {
                bail!("service exited during startup ({status})");
            }
            Ok(())
        }
    }
}

pub(super) async fn probe_health(check: &HealthCheck, wait: Duration) -> Result<()> {
    timeout(wait, async move {
        match check {
            HealthCheck::UnixHttp {
                socket,
                path,
                expected_status,
            } => {
                let client = reqwest::Client::builder()
                    .unix_socket(socket.clone())
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(wait)
                    .build()?;
                let resp = client
                    .get(format!("http://localhost{path}"))
                    .send()
                    .await
                    .with_context(|| format!("connecting to {}", socket.display()))?;
                check_expected_status(resp.status().as_u16(), *expected_status)
            }
            HealthCheck::Http {
                url,
                expected_status,
            } => {
                validate_health_http_url(url)?;
                let client = reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(wait)
                    .build()?;
                let resp = client
                    .get(url)
                    .send()
                    .await
                    .with_context(|| format!("connecting to {url}"))?;
                check_expected_status(resp.status().as_u16(), *expected_status)
            }
            HealthCheck::UnixSocket { socket } => {
                let _ = UnixStream::connect(socket)
                    .await
                    .with_context(|| format!("connecting to {}", socket.display()))?;
                Ok(())
            }
            HealthCheck::Tcp { addr } => {
                let _ = TcpStream::connect(addr)
                    .await
                    .with_context(|| format!("connecting to {addr}"))?;
                Ok(())
            }
        }
    })
    .await
    .map_err(|_| anyhow!("health probe timed out"))?
}

fn check_expected_status(status: u16, expected: Option<u16>) -> Result<()> {
    match expected {
        Some(want) => ensure!(status == want, "expected HTTP {want}, got {status}"),
        None => ensure!(
            (200..=299).contains(&status),
            "expected HTTP 2xx, got {status}"
        ),
    }
    Ok(())
}

pub(super) fn validate_health_http_url(url: &str) -> Result<()> {
    let uri: Uri = url.parse().with_context(|| format!("invalid URL {url}"))?;
    ensure!(
        uri.scheme_str() == Some("http"),
        "health check URL must use http"
    );
    let host = uri.host().context("health check URL missing host")?;
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(());
    }
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    crate::init::validate_single_machine_bind(unbracketed).with_context(|| {
        format!(
            "health check URL host {host:?} must be loopback, private RFC 1918, or tailnet IP"
        )
    })?;
    Ok(())
}

pub(super) struct HttpRequest {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) body: Vec<u8>,
}

pub(super) async fn read_http_request(stream: &mut UnixStream) -> Result<HttpRequest> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut chunk).await?;
        ensure!(n > 0, "unexpected EOF reading HTTP request");
        buf.extend_from_slice(&chunk[..n]);
        ensure!(buf.len() <= MAX_REQUEST_BYTES, "HTTP request too large");
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos;
        }
    };

    let header_str =
        std::str::from_utf8(&buf[..header_end]).context("non-UTF-8 HTTP request headers")?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().context("missing HTTP request line")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().context("missing HTTP method")?.to_owned();
    let raw_path = parts.next().context("missing HTTP path")?;
    let path = raw_path.split('?').next().unwrap_or(raw_path).to_owned();

    let mut content_length: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse().context("invalid Content-Length")?;
            ensure!(
                content_length <= MAX_REQUEST_BYTES,
                "HTTP request body too large"
            );
        }
    }

    let body_start = header_end + 4;
    let mut body = buf[body_start..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk).await?;
        ensure!(n > 0, "unexpected EOF reading HTTP body");
        body.extend_from_slice(&chunk[..n]);
        ensure!(
            body.len() <= MAX_REQUEST_BYTES,
            "HTTP request body too large"
        );
    }
    body.truncate(content_length);

    Ok(HttpRequest { method, path, body })
}

pub(super) async fn write_http_response(
    stream: &mut UnixStream,
    status: u16,
    reason: &str,
    body: &[u8],
) -> Result<()> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await?;
    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}
