use super::types::{DaemonStatus, StopResponse, UpgradeRequest, UpgradeResponse};
use super::{DAEMON_DIR, LAUNCHD_LABEL, LAUNCHD_PLIST_NAME, SYSTEMD_UNIT_NAME};
use anyhow::{Context, Result, ensure};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

fn validate_unit_path(path: &Path, label: &str) -> Result<String> {
    ensure!(path.is_absolute(), "{label} must be an absolute path");
    let text = path
        .to_str()
        .with_context(|| format!("{label} must be valid UTF-8"))?;
    ensure!(
        !text.chars().any(char::is_control),
        "{label} must not contain control characters"
    );
    Ok(text.to_owned())
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn systemd_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Generates a macOS `launchd` user agent plist (`dev.agent-plane.daemon.plist`) pointing to `ap daemon`.
pub fn render_launchd_plist(ap_bin: &Path, home: &Path) -> Result<String> {
    let bin = validate_unit_path(ap_bin, "ap binary path")?;
    let home_str = validate_unit_path(home, "appliance home")?;
    let stdout_log = validate_unit_path(
        &home.join(DAEMON_DIR).join("daemon.stdout.log"),
        "stdout log",
    )?;
    let stderr_log = validate_unit_path(
        &home.join(DAEMON_DIR).join("daemon.stderr.log"),
        "stderr log",
    )?;
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{bin}</string>
    <string>--home</string>
    <string>{home}</string>
    <string>daemon</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{stdout}</string>
  <key>StandardErrorPath</key>
  <string>{stderr}</string>
</dict>
</plist>
"#,
        label = xml_escape(LAUNCHD_LABEL),
        bin = xml_escape(&bin),
        home = xml_escape(&home_str),
        stdout = xml_escape(&stdout_log),
        stderr = xml_escape(&stderr_log),
    ))
}

/// Writes `dev.agent-plane.daemon.plist` into `dir` atomically with mode `0600`.
pub fn write_launchd_plist(dir: &Path, ap_bin: &Path, home: &Path) -> Result<PathBuf> {
    let content = render_launchd_plist(ap_bin, home)?;
    let dest = dir.join(LAUNCHD_PLIST_NAME);
    crate::write_atomic_file(&dest, content.as_bytes(), 0o600)?;
    Ok(dest)
}

/// Generates a Linux `systemd --user` service unit (`agent-plane-daemon.service`) pointing to `ap daemon`.
pub fn render_systemd_unit(ap_bin: &Path, home: &Path) -> Result<String> {
    let bin = validate_unit_path(ap_bin, "ap binary path")?;
    let home_str = validate_unit_path(home, "appliance home")?;
    Ok(format!(
        "[Unit]\n\
Description=agent-plane local daemon\n\
After=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={bin} --home {home} daemon\n\
Restart=on-failure\n\
RestartSec=2\n\
\n\
[Install]\n\
WantedBy=default.target\n",
        bin = systemd_quote(&bin),
        home = systemd_quote(&home_str),
    ))
}

/// Writes `agent-plane-daemon.service` into `dir` atomically with mode `0600`.
pub fn write_systemd_unit(dir: &Path, ap_bin: &Path, home: &Path) -> Result<PathBuf> {
    let content = render_systemd_unit(ap_bin, home)?;
    let dest = dir.join(SYSTEMD_UNIT_NAME);
    crate::write_atomic_file(&dest, content.as_bytes(), 0o600)?;
    Ok(dest)
}

/// Sends a synchronous HTTP/1.1 JSON request over the daemon's Unix control socket.
pub fn control_request(
    socket: &Path,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    read_timeout: Duration,
) -> Result<(u16, Vec<u8>)> {
    let client = reqwest::blocking::Client::builder()
        .unix_socket(socket.to_path_buf())
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(read_timeout)
        .build()?;
    let method: reqwest::Method = method.parse().context("invalid HTTP method")?;
    let mut req = client
        .request(method, format!("http://localhost{path}"))
        .header("Content-Type", "application/json");
    if let Some(payload) = body {
        req = req.body(payload.to_vec());
    }
    let resp = req
        .send()
        .with_context(|| format!("connecting to ap daemon socket {}", socket.display()))?;
    let code = resp.status().as_u16();
    let bytes = resp
        .bytes()
        .context("reading response from ap daemon")?
        .to_vec();
    Ok((code, bytes))
}

pub fn fetch_status(socket: &Path) -> Result<DaemonStatus> {
    let (code, body) = control_request(socket, "GET", "/v1/status", None, Duration::from_secs(15))?;
    ensure!(
        code == 200,
        "daemon status failed with HTTP {code}: {}",
        String::from_utf8_lossy(&body).trim()
    );
    serde_json::from_slice(&body).context("parsing daemon status response")
}

pub fn send_upgrade(
    socket: &Path,
    request: &UpgradeRequest,
    read_timeout: Duration,
) -> Result<(u16, UpgradeResponse)> {
    let payload = serde_json::to_vec(request)?;
    let (code, body) =
        control_request(socket, "POST", "/v1/upgrade", Some(&payload), read_timeout)?;
    let resp: UpgradeResponse = serde_json::from_slice(&body).with_context(|| {
        format!(
            "parsing daemon upgrade response (HTTP {code}): {}",
            String::from_utf8_lossy(&body).trim()
        )
    })?;
    Ok((code, resp))
}

pub fn send_stop(socket: &Path) -> Result<StopResponse> {
    let (code, body) = control_request(socket, "POST", "/v1/stop", None, Duration::from_secs(30))?;
    ensure!(
        code == 200,
        "daemon stop failed with HTTP {code}: {}",
        String::from_utf8_lossy(&body).trim()
    );
    serde_json::from_slice(&body).context("parsing daemon stop response")
}
