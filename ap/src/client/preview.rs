use super::{
    ClientConfig, ClientHome, Dispatcher, LEASE_SECONDS, Object, REQUEST_LIMIT, read_ok_object,
    valid_id,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::Signer;
use serde::Deserialize;
use serde_json::json;
use std::{
    io::{self, Write},
    path::Path,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const PREVIEWS: &str = "/v1/previews";

pub enum Preview<'a> {
    Start(&'a str, &'a str, u16),
    List(&'a str, &'a str),
    Revoke(&'a str, &'a str),
    Login(&'a str, &'a str),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Connected {
    preview_id: String,
    sandbox_id: String,
    port: u16,
    audience: String,
    expires_at: u64,
    status: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revoked {
    preview_id: String,
    status: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Listing {
    session_id: String,
    sandbox_id: String,
    previews: Vec<Object<Grant>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    preview_id: String,
    port: u16,
    expires_at: u64,
}

pub fn validate_preview_origin(raw: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw).context("invalid preview origin")?;
    let domain = url.domain().context("preview origin requires a DNS name")?;
    let local = url.scheme() == "http" && domain == "localhost" && url.port().is_some();
    let remote = url.scheme() == "https" && domain.contains('.') && !domain.ends_with(".localhost");
    ensure!(
        (local || remote)
            && url.port() != Some(0)
            && raw == url.origin().ascii_serialization()
            && domain.len() <= 220
            && domain.split('.').all(|label| !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')),
        "invalid preview origin"
    );
    Ok(url)
}

fn preview_base(config: &ClientConfig) -> Result<&str> {
    let raw = config
        .preview_origin
        .as_deref()
        .context("previews are not configured")?;
    validate_preview_origin(raw)?;
    Ok(raw)
}

fn origin(base: &str, id: &str) -> String {
    base.replacen("://", &format!("://{id}."), 1)
}

fn list(home: &ClientHome, config: &ClientConfig, session: &str, sandbox: &str) -> Result<()> {
    let base = preview_base(config)?;
    let dispatcher = Dispatcher::open(home, config)?;
    let path = format!("/v1/workspaces/{session}/{sandbox}/previews");
    let listing: Listing = read_ok_object(dispatcher.get(&path, REQUEST_LIMIT))
        .map_err(|error| error.for_operation("preview list"))?;
    ensure!(
        listing.session_id == session
            && listing.sandbox_id == sandbox
            && listing.previews.len() <= 8,
        "invalid preview list"
    );
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut ids = std::collections::HashSet::new();
    let mut lines = Vec::new();
    for Object(Grant {
        preview_id,
        port,
        expires_at,
    }) in listing.previews
    {
        ensure!(
            valid_id(&preview_id)
                && port >= 1024
                && ids.insert(preview_id.clone())
                && (now + 1..=now + 3600 + 2).contains(&expires_at),
            "invalid or expired preview record"
        );
        let site = origin(base, &preview_id);
        lines.push(format!("{port} {expires_at} {site}/\n"));
    }
    io::stdout().lock().write_all(lines.concat().as_bytes())?;
    Ok(())
}

pub fn preview(home: &Path, uid: u32, operation: Preview<'_>) -> Result<ExitCode> {
    let home = ClientHome::open(home, uid)?;
    let config = home.config()?;
    match operation {
        Preview::List(session, sandbox) => list(&home, &config, session, sandbox)?,
        Preview::Login(id, challenge) => {
            let site = origin(preview_base(&config)?, id);
            let message = format!("ap-preview-view-v1\n{site}\n{challenge}");
            let proof = home.signing_key()?.sign(message.as_bytes());
            writeln!(
                io::stderr().lock(),
                "Enter this one-time response only at {site}"
            )?;
            writeln!(
                io::stdout().lock(),
                "{}",
                URL_SAFE_NO_PAD.encode(proof.to_bytes())
            )?;
        }
        Preview::Start(session, sandbox, port) => {
            let id = Uuid::new_v4().simple().to_string();
            let site = origin(preview_base(&config)?, &id);
            let dispatcher = Dispatcher::open(&home, &config)?;
            let mut claims = config.bindings(60)?;
            claims["jti"] = json!(id);
            claims["sub"] = json!(sandbox);
            claims["session_id"] = json!(session);
            claims["port"] = json!(port);
            claims["audience"] = json!("operator");
            claims["lease_seconds"] = json!(LEASE_SECONDS);
            let launch = home.sign(claims, "ap-preview-request+jwt")?;
            writeln!(
                io::stderr().lock(),
                "Preview: {id}\nTo revoke: ap preview revoke {session} {id}"
            )?;
            let response = dispatcher.post(PREVIEWS, json!({ "launch": launch }).to_string());
            let receipt: Connected =
                read_ok_object(response).map_err(|error| error.for_operation("preview"))?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            ensure!(
                receipt.preview_id == id
                    && receipt.sandbox_id == sandbox
                    && receipt.port == port
                    && receipt.audience == "operator"
                    && receipt.status == "connected"
                    && (now + 1..=now + LEASE_SECONDS + 2).contains(&receipt.expires_at),
                "invalid or expired preview receipt"
            );
            writeln!(
                io::stderr().lock(),
                "Expires in {} seconds",
                receipt.expires_at - now
            )?;
            writeln!(io::stdout().lock(), "{site}/")?;
        }
        Preview::Revoke(session, id) => {
            let dispatcher = Dispatcher::open(&home, &config)?;
            let mut claims = config.bindings(60)?;
            claims["sub"] = json!(id);
            claims["session_id"] = json!(session);
            let launch = home.sign(claims, "ap-preview-revoke+jwt")?;
            let response = dispatcher.post(
                &format!("{PREVIEWS}/{id}/revoke"),
                json!({ "launch": launch }).to_string(),
            );
            let receipt: Revoked = read_ok_object(response)
                .map_err(|error| error.for_operation("preview revocation"))?;
            ensure!(
                receipt.preview_id == id && receipt.status == "revoked",
                "invalid preview revocation receipt"
            );
            writeln!(io::stdout().lock(), "{id} revoked")?;
        }
    }
    Ok(ExitCode::SUCCESS)
}
