#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

fn run_ap(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ap"))
        .args(args)
        .env("http_proxy", "http://127.0.0.1:1")
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("ALL_PROXY", "http://127.0.0.1:1")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env_remove("AP_BROKER_URL")
        .env_remove("AP_BROKER_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

struct CapturedRequest {
    method_and_path: String,
    authorization: String,
    body: String,
}

fn spawn_mock_broker(
    status_line: &'static str,
    response_json: Value,
) -> (String, thread::JoinHandle<CapturedRequest>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let response_body = response_json.to_string();

    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for broker HTTP request"
                    );
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("accept failed: {err}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let captured = read_http_request(&mut stream);
        let response = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
            response_body.len()
        );
        stream.write_all(response.as_bytes()).unwrap();
        stream.flush().unwrap();
        captured
    });

    (base_url, handle)
}

fn read_http_request(stream: &mut TcpStream) -> CapturedRequest {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    reader.read_line(&mut request_line).unwrap();
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    let method_and_path = if parts.len() >= 2 {
        format!("{} {}", parts[0], parts[1])
    } else {
        request_line.trim().to_owned()
    };

    let mut authorization = String::new();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.eq_ignore_ascii_case("authorization") {
                authorization = value.trim().to_owned();
            } else if name.eq_ignore_ascii_case("content-length") {
                content_len = value.trim().parse().unwrap_or(0);
            }
        }
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).unwrap();
    }

    CapturedRequest {
        method_and_path,
        authorization,
        body: String::from_utf8(body).unwrap(),
    }
}

#[test]
fn doctor_reports_healthy_broker_credentials_with_json_and_text_output() {
    let catalog = tempfile::tempdir().unwrap();
    let (broker_url, server) = spawn_mock_broker(
        "200 OK",
        json!({
            "checked": 1,
            "healthy": true,
            "credentials": [{
                "name": "acme-github-pat",
                "provider": "github",
                "kind": "static",
                "status": "ok",
                "expired": false,
                "missing_scopes": [],
                "over_privileged_scopes": [],
                "introspection_checked": true,
                "introspection_error": null,
                "findings": []
            }]
        }),
    );

    let output = run_ap(&[
        "doctor",
        "--catalog",
        catalog.path().to_str().unwrap(),
        "--broker-url",
        &broker_url,
        "--broker-token",
        "op_secret_token",
        "--json",
    ]);

    let req = server.join().unwrap();
    assert_eq!(req.method_and_path, "POST /v1/credentials/introspect");
    assert_eq!(req.authorization, "Bearer op_secret_token");
    assert_eq!(req.body, "{}");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected doctor to succeed, stdout={stdout}, stderr={stderr}"
    );
    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["credentials_checked"], 1);
    assert_eq!(parsed["errors"], json!([]));
}

#[test]
fn doctor_flags_expired_missing_and_over_privileged_scopes_with_nonzero_exit() {
    let catalog = tempfile::tempdir().unwrap();
    let (broker_url, server) = spawn_mock_broker(
        "200 OK",
        json!({
            "checked": 2,
            "healthy": false,
            "credentials": [
                {
                    "name": "acme-jmap",
                    "provider": "jmap",
                    "kind": "static",
                    "status": "issue",
                    "expired": true,
                    "missing_scopes": [],
                    "over_privileged_scopes": [],
                    "introspection_checked": false,
                    "introspection_error": null,
                    "findings": ["credential 'acme-jmap' is expired"]
                },
                {
                    "name": "acme-sentry",
                    "provider": "sentry",
                    "kind": "static",
                    "status": "issue",
                    "expired": false,
                    "missing_scopes": ["event:read"],
                    "over_privileged_scopes": ["org:admin"],
                    "introspection_checked": true,
                    "introspection_error": null,
                    "findings": [
                        "credential 'acme-sentry' is missing required scopes: event:read",
                        "credential 'acme-sentry' has over-privileged scopes: org:admin"
                    ]
                }
            ]
        }),
    );

    let output = run_ap(&[
        "doctor",
        "--catalog",
        catalog.path().to_str().unwrap(),
        "--broker-url",
        &broker_url,
        "--broker-token",
        "op_secret_token",
        "--json",
    ]);
    let _ = server.join().unwrap();

    assert!(
        !output.status.success(),
        "expected doctor to fail when credentials have issues"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["credentials_checked"], 2);
    let errors = parsed["errors"].as_array().unwrap();
    assert!(
        errors.iter().any(|e| e.as_str().unwrap().contains("expired")),
        "expected expired error in {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.as_str().unwrap().contains("event:read")),
        "expected missing scope error in {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.as_str().unwrap().contains("org:admin")),
        "expected over-privileged scope error in {errors:?}"
    );
}

#[test]
fn credential_plan_fetches_minimal_provider_native_block_from_broker() {
    let (broker_url, server) = spawn_mock_broker(
        "200 OK",
        json!({
            "template": "web-dev",
            "providers": {
                "github": {
                    "connections": ["acme-github"],
                    "repositories": ["acme/web-app"],
                    "permissions": {
                        "contents": "write",
                        "pull_requests": "write"
                    }
                },
                "sentry": {
                    "connections": ["acme-sentry"],
                    "scopes": ["event:read", "project:read"]
                }
            },
            "mcp": {
                "sentry": {
                    "connection": "acme-sentry",
                    "granted": ["list_issues", "get_issue"],
                    "requestable": ["resolve_issue"]
                }
            }
        }),
    );

    let output = run_ap(&[
        "credential",
        "plan",
        "web-dev",
        "--broker-url",
        &broker_url,
        "--broker-token",
        "op_plan_token",
        "--json",
    ]);

    let req = server.join().unwrap();
    assert_eq!(req.method_and_path, "GET /v1/credentials/plan?template=web-dev");
    assert_eq!(req.authorization, "Bearer op_plan_token");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected credential plan to succeed, stdout={stdout}, stderr={stderr}"
    );
    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["template"], "web-dev");
    assert_eq!(parsed["providers"]["github"]["repositories"], json!(["acme/web-app"]));
    assert_eq!(
        parsed["providers"]["github"]["permissions"]["contents"],
        "write"
    );
    assert_eq!(
        parsed["providers"]["sentry"]["scopes"],
        json!(["event:read", "project:read"])
    );
}

#[test]
fn credential_plan_supports_local_catalog_fallback_with_json_flag() {
    let catalog = tempfile::tempdir().unwrap();
    write_file(
        &catalog.path().join("templates/minimal.yml"),
        r#"name: minimal
grants:
  env:
    GH_TOKEN:
      connection: acme-github
      repositories: [acme/api]
      permissions:
        contents: read
"#,
    );

    let output = run_ap(&[
        "credential",
        "plan",
        "minimal",
        "--catalog",
        catalog.path().to_str().unwrap(),
        "--json",
    ]);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected local credential plan to succeed, stdout={stdout}, stderr={stderr}"
    );
    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["template"], "minimal");
    assert_eq!(parsed["providers"]["github"]["repositories"], json!(["acme/api"]));
    assert_eq!(parsed["providers"]["github"]["permissions"]["contents"], "read");
}
