use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use std::{
    env,
    process::{ExitCode, Stdio},
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    process::Command,
    signal::unix::{SignalKind, signal},
    sync::Mutex,
    task::JoinSet,
    time::timeout,
};

const EXCHANGE_POLL_INTERVAL: Duration = Duration::from_millis(50);
const MAX_OUTBOUND_CHUNK: usize = 48 * 1024;

#[derive(Debug, Clone)]
pub struct RemoteConfig {
    pub control_url: String,
    pub guest_token: String,
    pub model_upstream: Option<String>,
    pub mcp_upstream: Option<String>,
    pub model_port: u16,
    pub mcp_port: u16,
}

impl RemoteConfig {
    pub fn from_env() -> Result<Self> {
        let control_url = env::var("AP_CONTROL_URL")
            .context("AP_CONTROL_URL is required in remote mode")?
            .trim_end_matches('/')
            .to_owned();
        let guest_token =
            env::var("AP_GUEST_TOKEN").context("AP_GUEST_TOKEN is required in remote mode")?;
        if control_url.is_empty() || guest_token.is_empty() {
            bail!("AP_CONTROL_URL and AP_GUEST_TOKEN must not be empty");
        }
        let model_upstream = env::var("AP_MODEL_UPSTREAM")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let mcp_upstream = env::var("AP_MCP_UPSTREAM")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let model_port = env::var("AP_MODEL_PORT")
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(18267);
        let mcp_port = env::var("AP_MCP_PORT")
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(18268);
        Ok(Self {
            control_url,
            guest_token,
            model_upstream,
            mcp_upstream,
            model_port,
            mcp_port,
        })
    }
}

#[derive(Serialize)]
struct ExchangeRequest {
    output: String,
    eof: bool,
}

#[derive(Deserialize)]
struct ExchangeResponse {
    #[serde(default)]
    input: String,
    #[serde(default)]
    eof: bool,
    #[serde(default)]
    stop: bool,
}

#[derive(Serialize)]
struct ExitRequest {
    exit_code: i32,
}

async fn proxy_tcp(mut local: TcpStream, upstream_addr: String) -> Result<()> {
    let mut upstream = TcpStream::connect(&upstream_addr)
        .await
        .with_context(|| format!("connecting to upstream {upstream_addr}"))?;
    timeout(
        Duration::from_secs(300),
        copy_bidirectional(&mut local, &mut upstream),
    )
    .await??;
    Ok(())
}

async fn accept_opt(listener: &Option<TcpListener>) -> std::io::Result<(TcpStream, std::net::SocketAddr)> {
    match listener {
        Some(l) => l.accept().await,
        None => std::future::pending().await,
    }
}

pub async fn serve_remote(
    mut command: Command,
    config: RemoteConfig,
    deadline: SystemTime,
) -> Result<ExitCode> {
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()
        .context("building remote guest HTTP client")?;
    let auth_header = format!("Bearer {}", config.guest_token);

    let model_listener = if config.model_upstream.is_some() {
        Some(TcpListener::bind(("127.0.0.1", config.model_port)).await?)
    } else {
        None
    };
    let mcp_listener = if config.mcp_upstream.is_some() {
        Some(TcpListener::bind(("127.0.0.1", config.mcp_port)).await?)
    } else {
        None
    };

    let mut model_conns = JoinSet::new();
    let mut mcp_conns = JoinSet::new();
    let mut terminate = signal(SignalKind::terminate())?;

    let mut harness = command
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .context("starting remote hosted harness")?;

    let mut child_stdin = harness.stdin.take();
    let mut child_stdout = harness
        .stdout
        .take()
        .context("missing remote harness stdout")?;

    let outbound_buf: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let outbound_writer = Arc::clone(&outbound_buf);
    let stdout_eof = Arc::new(Mutex::new(false));
    let stdout_eof_writer = Arc::clone(&stdout_eof);

    let stdout_task = tokio::spawn(async move {
        let mut chunk = [0u8; 4096];
        loop {
            match child_stdout.read(&mut chunk).await {
                Ok(0) => {
                    *stdout_eof_writer.lock().await = true;
                    break;
                }
                Ok(n) => {
                    outbound_writer.lock().await.extend_from_slice(&chunk[..n]);
                }
                Err(_) => {
                    *stdout_eof_writer.lock().await = true;
                    break;
                }
            }
        }
    });

    client
        .post(format!("{}/ready", config.control_url))
        .header("Authorization", &auth_header)
        .json(&serde_json::json!({}))
        .send()
        .await
        .context("posting guest ready")?
        .error_for_status()
        .context("guest ready rejected")?;

    let mut tick = tokio::time::interval(EXCHANGE_POLL_INTERVAL);
    let exit_code: i32 = loop {
        tokio::select! {
            _ = async {
                while let Ok(left) = deadline.duration_since(SystemTime::now()) {
                    tokio::time::sleep(left.min(Duration::from_millis(250))).await;
                }
            } => {
                let _ = harness.kill().await;
                break 0;
            }
            _ = terminate.recv() => {
                let _ = harness.kill().await;
                break 0;
            }
            status = harness.wait() => {
                let code = status?.code().unwrap_or(1);
                let _ = timeout(Duration::from_secs(2), stdout_task).await;
                flush_outbound(&client, &config.control_url, &auth_header, &outbound_buf, true).await;
                break code;
            }
            result = accept_opt(&model_listener), if model_conns.len() < 16 => {
                if let (Ok((stream, _)), Some(upstream)) = (result, config.model_upstream.clone()) {
                    model_conns.spawn(proxy_tcp(stream, upstream));
                }
            }
            Some(_) = model_conns.join_next() => {}
            result = accept_opt(&mcp_listener), if mcp_conns.len() < 16 => {
                if let (Ok((stream, _)), Some(upstream)) = (result, config.mcp_upstream.clone()) {
                    mcp_conns.spawn(proxy_tcp(stream, upstream));
                }
            }
            Some(_) = mcp_conns.join_next() => {}
            _ = tick.tick() => {
                let eof = *stdout_eof.lock().await;
                let bytes = take_outbound(&outbound_buf).await;
                let payload = ExchangeRequest {
                    output: URL_SAFE_NO_PAD.encode(&bytes),
                    eof,
                };
                match client
                    .post(format!("{}/exchange", config.control_url))
                    .header("Authorization", &auth_header)
                    .json(&payload)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        if let Ok(body) = resp.json::<ExchangeResponse>().await {
                            if !body.input.is_empty()
                                && let Ok(decoded) = URL_SAFE_NO_PAD.decode(&body.input)
                                && let Some(stdin) = child_stdin.as_mut()
                            {
                                let _ = stdin.write_all(&decoded).await;
                                let _ = stdin.flush().await;
                            }
                            if body.eof {
                                child_stdin = None;
                            }
                            if body.stop {
                                let _ = harness.kill().await;
                                break 0;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    };

    let _ = client
        .post(format!("{}/exit", config.control_url))
        .header("Authorization", &auth_header)
        .json(&ExitRequest { exit_code })
        .send()
        .await;

    Ok(ExitCode::from(u8::try_from(exit_code.clamp(0, 255)).unwrap_or(1)))
}

async fn take_outbound(buf: &Arc<Mutex<Vec<u8>>>) -> Vec<u8> {
    let mut locked = buf.lock().await;
    let take_len = locked.len().min(MAX_OUTBOUND_CHUNK);
    locked.drain(..take_len).collect()
}

async fn flush_outbound(
    client: &reqwest::Client,
    control_url: &str,
    auth_header: &str,
    buf: &Arc<Mutex<Vec<u8>>>,
    eof: bool,
) {
    loop {
        let bytes = take_outbound(buf).await;
        let done = buf.lock().await.is_empty();
        let payload = ExchangeRequest {
            output: URL_SAFE_NO_PAD.encode(&bytes),
            eof: eof && done,
        };
        let _ = client
            .post(format!("{control_url}/exchange"))
            .header("Authorization", auth_header)
            .json(&payload)
            .send()
            .await;
        if done {
            break;
        }
    }
}
