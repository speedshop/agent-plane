#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

fn ap_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ap")
}

#[test]
fn credential_login_runs_mcp_oauth_discovery_dcr_localhost_callback_and_broker_exchange() {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");

    let seen_srv = seen.clone();
    let base_srv = base.clone();
    let srv_handle = thread::spawn(move || {
        for _ in 0..7 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let first = req.lines().next().unwrap_or("").to_string();
            let parts: Vec<_> = first.split_whitespace().collect();
            let (method, path) = (parts[0], parts[1]);
            let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
            seen_srv.lock().unwrap().push(format!("{method} {path}"));

            let (status, headers, resp_body) = match (method, path) {
                ("GET", "/mcp") => (
                    "401 Unauthorized",
                    format!(
                        "WWW-Authenticate: Bearer resource_metadata=\"{base_srv}/.well-known/oauth-protected-resource\"\r\n"
                    ),
                    String::new(),
                ),
                ("GET", "/.well-known/oauth-protected-resource") => (
                    "200 OK",
                    "Content-Type: application/json\r\n".to_owned(),
                    format!(r#"{{"authorization_servers":["{base_srv}"]}}"#),
                ),
                ("GET", "/.well-known/oauth-authorization-server") => (
                    "200 OK",
                    "Content-Type: application/json\r\n".to_owned(),
                    format!(
                        r#"{{"authorization_endpoint":"{base_srv}/authorize","token_endpoint":"{base_srv}/token","registration_endpoint":"{base_srv}/register"}}"#
                    ),
                ),
                ("POST", "/register") => (
                    "201 Created",
                    "Content-Type: application/json\r\n".to_owned(),
                    r#"{"client_id":"dcr-client-123"}"#.to_owned(),
                ),
                ("POST", "/v1/connections") => (
                    "201 Created",
                    "Content-Type: application/json\r\n".to_owned(),
                    r#"{"name":"acme-sentry","compartment":"acme","kind":"oauth","service":"sentry","status":"active"}"#.to_owned(),
                ),
                ("POST", "/v1/connections/acme-sentry/oauth/start") => {
                    let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
                    let redirect_uri = parsed["redirect_uri"].as_str().unwrap();
                    (
                        "200 OK",
                        "Content-Type: application/json\r\n".to_owned(),
                        format!(
                            r#"{{"authorization_url":"{base_srv}/authorize?redirect_uri={redirect_uri}&state=state123","state":"state123"}}"#
                        ),
                    )
                }
                ("POST", "/v1/connections/acme-sentry/oauth/callback") => {
                    let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
                    assert_eq!(parsed["code"], "authcode999");
                    assert_eq!(parsed["state"], "state123");
                    assert_eq!(parsed["compartment"], "acme");
                    (
                        "200 OK",
                        "Content-Type: application/json\r\n".to_owned(),
                        r#"{"name":"acme-sentry","oauth_status":"connected","expires_at":"2026-12-15T00:00:00Z"}"#.to_owned(),
                    )
                }
                _ => (
                    "404 Not Found",
                    "Content-Type: text/plain\r\n".to_owned(),
                    format!("unexpected {method} {path}"),
                ),
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });

    let home = tempfile::tempdir().unwrap();
    let token_file = home.path().join("broker.token");
    fs::write(&token_file, "test-broker-token-0123456789abcdef").unwrap();

    let mut child = Command::new(ap_bin())
        .args([
            "--home",
            home.path().to_str().unwrap(),
            "credential",
            "login",
            "acme-sentry",
            "--compartment",
            "acme",
            "--service",
            "sentry",
            "--mcp-url",
            &format!("{base}/mcp"),
            "--broker-url",
            &base,
            "--broker-token-file",
            token_file.to_str().unwrap(),
            "--no-browser",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let reader = BufReader::new(stdout);
    let mut lines = Vec::new();
    for line in reader.lines() {
        let line = line.unwrap();
        if let Some(idx) = line.find("redirect_uri=") {
            let rest = &line[idx + "redirect_uri=".len()..];
            let redirect_uri = rest.split('&').next().unwrap();
            let cb_url = format!("{redirect_uri}?code=authcode999&state=state123");
            let resp = reqwest::blocking::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .unwrap()
                .get(&cb_url)
                .send()
                .unwrap();
            assert!(resp.status().is_success());
        }
        lines.push(line);
    }

    let output = child.wait_with_output().unwrap();
    srv_handle.join().unwrap();
    assert!(
        output.status.success(),
        "expected success, stdout={:?}, stderr={}",
        lines,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        lines.iter().any(|l| l.contains("Connected acme-sentry")),
        "expected connected message, got {:?}",
        lines
    );
    let recorded = seen.lock().unwrap();
    assert!(recorded.contains(&"POST /register".to_owned()));
    assert!(recorded.contains(&"POST /v1/connections".to_owned()));
    assert!(recorded.contains(&"POST /v1/connections/acme-sentry/oauth/start".to_owned()));
    assert!(recorded.contains(&"POST /v1/connections/acme-sentry/oauth/callback".to_owned()));
}

#[test]
fn credential_login_falls_back_to_origin_root_oauth_metadata_when_auth_server_has_path() {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");

    let seen_srv = seen.clone();
    let base_srv = base.clone();
    let srv_handle = thread::spawn(move || {
        loop {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let first = req.lines().next().unwrap_or("").to_string();
            let parts: Vec<_> = first.split_whitespace().collect();
            let (method, path) = (parts[0], parts[1]);
            let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
            seen_srv.lock().unwrap().push(format!("{method} {path}"));

            let (status, headers, resp_body, done) = match (method, path) {
                ("GET", "/v1/mcp") => (
                    "401 Unauthorized",
                    format!(
                        "WWW-Authenticate: Bearer resource_metadata=\"{base_srv}/.well-known/oauth-protected-resource/v1/mcp\"\r\n"
                    ),
                    String::new(),
                    false,
                ),
                ("GET", "/.well-known/oauth-protected-resource/v1/mcp") => (
                    "200 OK",
                    "Content-Type: application/json\r\n".to_owned(),
                    format!(r#"{{"authorization_servers":["{base_srv}/v1/mcp"]}}"#),
                    false,
                ),
                ("GET", "/.well-known/oauth-authorization-server") => (
                    "200 OK",
                    "Content-Type: application/json\r\n".to_owned(),
                    format!(
                        r#"{{"authorization_endpoint":"{base_srv}/authorize","token_endpoint":"{base_srv}/token","registration_endpoint":"{base_srv}/register"}}"#
                    ),
                    false,
                ),
                ("POST", "/register") => (
                    "201 Created",
                    "Content-Type: application/json\r\n".to_owned(),
                    r#"{"client_id":"dd-client-123"}"#.to_owned(),
                    false,
                ),
                ("POST", "/v1/connections") => (
                    "201 Created",
                    "Content-Type: application/json\r\n".to_owned(),
                    r#"{"name":"acme-datadog","compartment":"acme","kind":"oauth","service":"datadog","status":"active"}"#.to_owned(),
                    false,
                ),
                ("POST", "/v1/connections/acme-datadog/oauth/start") => {
                    let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
                    let redirect_uri = parsed["redirect_uri"].as_str().unwrap();
                    (
                        "200 OK",
                        "Content-Type: application/json\r\n".to_owned(),
                        format!(
                            r#"{{"authorization_url":"{base_srv}/authorize?redirect_uri={redirect_uri}&state=ddstate","state":"ddstate"}}"#
                        ),
                        false,
                    )
                }
                ("POST", "/v1/connections/acme-datadog/oauth/callback") => (
                    "200 OK",
                    "Content-Type: application/json\r\n".to_owned(),
                    r#"{"name":"acme-datadog","oauth_status":"connected","expires_at":"2026-12-25T00:00:00Z"}"#.to_owned(),
                    true,
                ),
                ("GET", "/__shutdown") => (
                    "200 OK",
                    "Content-Type: text/plain\r\n".to_owned(),
                    String::new(),
                    true,
                ),
                _ => (
                    "404 Not Found",
                    "Content-Type: text/plain\r\n".to_owned(),
                    format!("not found: {method} {path}"),
                    false,
                ),
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
            if done {
                break;
            }
        }
    });

    let home = tempfile::tempdir().unwrap();
    let token_file = home.path().join("broker.token");
    fs::write(&token_file, "test-broker-token-0123456789abcdef").unwrap();

    let mut child = Command::new(ap_bin())
        .args([
            "--home",
            home.path().to_str().unwrap(),
            "credential",
            "login",
            "acme-datadog",
            "--compartment",
            "acme",
            "--service",
            "datadog",
            "--mcp-url",
            &format!("{base}/v1/mcp"),
            "--broker-url",
            &base,
            "--broker-token-file",
            token_file.to_str().unwrap(),
            "--no-browser",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let reader = BufReader::new(stdout);
    let mut lines = Vec::new();
    for line in reader.lines() {
        let line = line.unwrap();
        if let Some(idx) = line.find("redirect_uri=") {
            let rest = &line[idx + "redirect_uri=".len()..];
            let redirect_uri = rest.split('&').next().unwrap();
            let cb_url = format!("{redirect_uri}?code=ddcode&state=ddstate");
            let resp = reqwest::blocking::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .unwrap()
                .get(&cb_url)
                .send()
                .unwrap();
            assert!(resp.status().is_success());
        }
        lines.push(line);
    }

    let output = child.wait_with_output().unwrap();
    if !output.status.success() {
        let _ = reqwest::blocking::Client::new()
            .get(format!("{base}/__shutdown"))
            .send();
    }
    srv_handle.join().unwrap();
    assert!(
        output.status.success(),
        "expected success, stdout={:?}, stderr={}",
        lines,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(lines.iter().any(|l| l.contains("Connected acme-datadog")));
    let recorded = seen.lock().unwrap();
    assert!(recorded.contains(&"GET /.well-known/oauth-authorization-server".to_owned()));
}
