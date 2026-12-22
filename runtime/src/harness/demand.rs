use super::{Bootstrap, Grant, relay};
use crate::{lease, workspace};
use anyhow::{Context, Result, bail, ensure};
use axum::{
    body::{Bytes, to_bytes},
    http::{Request, StatusCode, header},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use sha2::{Sha256, Sha512};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::Mutex,
    time::{sleep, timeout},
};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, RootCertStore,
        crypto::aws_lc_rs::default_provider,
        pki_types::{CertificateDer, ServerName, pem::PemObject},
    },
};

#[derive(Debug)]
pub(super) struct StartupFailure(pub String);

impl std::fmt::Display for StartupFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StartupFailure {}

#[derive(Debug)]
pub(super) struct TerminalError(pub String);

impl std::fmt::Display for TerminalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TerminalError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    sandbox_id: String,
    status: String,
    #[serde(default)]
    failure_detail: Option<String>,
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    detail: Option<String>,
}

struct Demand {
    harness: String,
    session: String,
    project: String,
    compartment: String,
    key: String,
    broker_url: Option<String>,
}

async fn send_http_request(
    base_url: &str,
    path: &str,
    proof: &str,
) -> Result<(StatusCode, Bytes)> {
    let trimmed = base_url.trim_end_matches('/');
    let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("unsupported broker_url scheme");
    };
    let (authority, prefix) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/')),
        None => (rest, ""),
    };
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        let end = h.find(']').context("invalid IPv6 host in broker_url")?;
        let host = &h[..end];
        let port = h[end + 1..]
            .strip_prefix(':')
            .map(str::parse::<u16>)
            .transpose()
            .context("invalid port in broker_url")?
            .unwrap_or(if use_tls { 443 } else { 80 });
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().context("invalid port in broker_url")?)
    } else {
        (authority.to_string(), if use_tls { 443 } else { 80 })
    };

    let full_path = format!("{prefix}{path}");
    let req = Request::builder()
        .method("POST")
        .uri(&full_path)
        .header(header::HOST, authority)
        .header(header::AUTHORIZATION, format!("Bearer {proof}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json")
        .body(Full::new(Bytes::from_static(b"{}")))?;

    let tcp = timeout(Duration::from_secs(10), TcpStream::connect((host.as_str(), port)))
        .await
        .context("broker connect timeout")??;

    let (status, body) = if use_tls {
        let mut roots = RootCertStore::empty();
        for ca_path in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/ssl/cert.pem",
            "/etc/pki/tls/certs/ca-bundle.crt",
        ] {
            if let Ok(iter) = CertificateDer::pem_file_iter(ca_path) {
                for cert in iter.flatten() {
                    let _ = roots.add(cert);
                }
                if !roots.is_empty() {
                    break;
                }
            }
        }
        ensure!(!roots.is_empty(), "no system CA certificates found for https broker_url");
        let tls_cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| anyhow::anyhow!("invalid TLS server name in broker_url"))?;
        let tls = timeout(Duration::from_secs(10), connector.connect(server_name, tcp))
            .await
            .context("broker TLS handshake timeout")??;
        let (mut sender, conn) = http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = timeout(Duration::from_secs(30), sender.send_request(req))
            .await
            .context("broker workspace request timeout")??;
        let status = resp.status();
        let body = resp.into_body().collect().await?.to_bytes();
        (status, body)
    } else {
        let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = timeout(Duration::from_secs(30), sender.send_request(req))
            .await
            .context("broker workspace request timeout")??;
        let status = resp.status();
        let body = resp.into_body().collect().await?.to_bytes();
        (status, body)
    };
    Ok((status, body))
}

impl Demand {
    async fn request(&self, after: &str) -> Result<Receipt> {
        let issued = lease::now()?;
        let mut mac = Hmac::<Sha256>::new_from_slice(self.key.as_bytes())?;
        mac.update(
            format!(
                "ap-workspace-demand-v1\n{}\n{after}\n{issued}",
                self.harness
            )
            .as_bytes(),
        );
        let proof = format!("v1.{issued}.{after}.{:x}", mac.finalize().into_bytes());
        let path = format!("/v1/harnesses/{}/workspace", self.harness);
        let (status, body) = match self.broker_url.as_deref() {
            Some(url) if url.starts_with("http://") || url.starts_with("https://") => {
                send_http_request(url, &path, &proof).await?
            }
            Some(url) => {
                let sock = url
                    .strip_prefix("unix://")
                    .context("invalid unix broker_url")?;
                let response = relay::send(Path::new(sock), &path, &proof, Bytes::from_static(b"{}"))
                    .await
                    .map_err(|status| anyhow::anyhow!("workspace request failed: {status}"))?;
                let status = response.status();
                let body = to_bytes(response.into_body(), 1024).await?;
                (status, body)
            }
            None => {
                let response = relay::send(
                    Path::new("../dispatcher.sock"),
                    &path,
                    &proof,
                    Bytes::from_static(b"{}"),
                )
                .await
                .map_err(|status| anyhow::anyhow!("workspace request failed: {status}"))?;
                let status = response.status();
                let body = to_bytes(response.into_body(), 1024).await?;
                (status, body)
            }
        };
        if status == StatusCode::UNPROCESSABLE_ENTITY {
            let parsed = serde_json::from_slice::<ErrorBody>(&body).ok();
            let message = parsed
                .and_then(|e| e.detail.or(e.error))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "workspace startup failed".to_owned());
            return Err(StartupFailure(message).into());
        }
        if status.is_client_error() && status != StatusCode::TOO_MANY_REQUESTS {
            return Err(TerminalError(format!("workspace request refused: {status}")).into());
        }
        ensure!(
            status == StatusCode::OK,
            "workspace request refused: {}",
            status
        );
        let receipt: Receipt =
            serde_json::from_slice(&body).context("invalid workspace receipt")?;
        ensure!(
            lease::valid_id(&receipt.sandbox_id),
            "invalid workspace placement"
        );
        Ok(receipt)
    }

    async fn bind(&self) -> Result<(String, workspace::Binding)> {
        let mut after = None;
        let mut pending = None;
        let mut consecutive_errors: u32 = 0;
        loop {
            let receipt = match self.request(after.as_deref().unwrap_or("new")).await {
                Ok(receipt) => {
                    consecutive_errors = 0;
                    receipt
                }
                Err(err) if err.is::<StartupFailure>() || err.is::<TerminalError>() => {
                    return Err(err);
                }
                Err(err) => {
                    consecutive_errors += 1;
                    if consecutive_errors >= 15 {
                        return Err(err);
                    }
                    let backoff_ms = (250u64 << (consecutive_errors - 1).min(3)).min(2000);
                    sleep(Duration::from_millis(backoff_ms)).await;
                    continue;
                }
            };
            let id = receipt.sandbox_id;
            ensure!(
                pending.as_ref().is_none_or(|expected| expected == &id),
                "workspace changed during placement"
            );
            match receipt.status.as_str() {
                "running" => {
                    match workspace::bind(&id, &self.session, &self.project, &self.compartment) {
                        Ok(binding) => return Ok((id, binding)),
                        Err(_) if after.is_none() && pending.is_none() => {
                            after = Some(id);
                            continue;
                        }
                        Err(err) => return Err(err),
                    }
                }
                "starting" => {
                    pending = Some(id);
                    sleep(Duration::from_millis(250)).await;
                }
                "suspended" | "exited" if after.is_none() && pending.is_none() => after = Some(id),
                "exited" if pending.is_some() => {
                    let detail = receipt
                        .failure_detail
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| "workspace exited during startup".to_owned());
                    return Err(StartupFailure(detail).into());
                }
                _ => bail!("workspace not available"),
            }
        }
    }
}

pub(super) struct Workspace {
    current: Mutex<Option<(String, workspace::Binding)>>,
    demand: Option<Demand>,
    initial: Option<(String, String)>,
    handoff_key: String,
    prewarmed: std::sync::atomic::AtomicBool,
}

impl Workspace {
    pub(super) fn new(grant: &Grant, identity: &Bootstrap, broker_url: Option<&str>) -> Result<Self> {
        let demand = identity.demand_key.as_ref().map(|key| Demand {
            key: key.clone(),
            harness: grant.sub.clone(),
            session: grant.session_id.clone(),
            project: grant.project.clone(),
            compartment: grant.compartment.clone(),
            broker_url: broker_url.map(str::to_string),
        });
        let current = if let Some(id) = &grant.sandbox_id {
            Some((
                id.clone(),
                workspace::bind(id, &grant.session_id, &grant.project, &grant.compartment)?,
            ))
        } else {
            None
        };
        let initial = grant
            .sandbox_id
            .as_ref()
            .or(identity.current_sandbox.as_ref())
            .cloned()
            .zip(identity.workspace_token.clone());
        Ok(Self {
            current: Mutex::new(current),
            demand,
            initial,
            handoff_key: identity
                .handoff_key
                .clone()
                .context("missing workspace handoff")?,
            prewarmed: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub(super) fn prewarm(self: &std::sync::Arc<Self>) {
        if self.demand.is_none() {
            return;
        }
        if self
            .prewarmed
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return;
        }
        let ws = std::sync::Arc::clone(self);
        tokio::spawn(async move {
            let _ = ws.destination().await;
        });
    }

    fn endpoint(&self, id: &str, binding: &workspace::Binding) -> Result<(PathBuf, String)> {
        let (socket, successor) = binding.current()?;
        let id = successor.as_deref().unwrap_or(id);
        if let Some((original, token)) = &self.initial
            && original == id
        {
            return Ok((socket, token.clone()));
        }
        let mut mac = Hmac::<Sha512>::new_from_slice(self.handoff_key.as_bytes())?;
        mac.update(format!("ap-workspace-v1:{id}").as_bytes());
        Ok((socket, URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())))
    }

    pub(super) async fn destination(&self) -> Result<(PathBuf, String)> {
        let mut current = self.current.lock().await;
        if let Some((id, binding)) = current.as_ref() {
            let result = self.endpoint(id, binding);
            if result.is_ok() || self.demand.is_none() {
                return result;
            }
        }
        let demand = self.demand.as_ref().context("no workspace grant")?;
        let (id, binding) = timeout(Duration::from_secs(360), demand.bind())
            .await
            .context("waiting for workspace")??;
        let result = self.endpoint(&id, &binding)?;
        *current = Some((id, binding));
        Ok(result)
    }
}
