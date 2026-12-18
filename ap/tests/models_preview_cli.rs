#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const DEVICE_TOKEN: &str = "lab-operator-token-for-models-preview-tests";

struct ModelsPreviewLab {
    home: tempfile::TempDir,
    server: TcpListener,
}

impl ModelsPreviewLab {
    fn new() -> Self {
        let home = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", server.local_addr().unwrap());

        write_private(
            &home.path().join("operator.token"),
            &format!("{DEVICE_TOKEN}\n"),
        );
        fs::write(
            home.path().join("client.json"),
            json!({
                "dispatcher_url": origin,
                "broker_id": "lab-broker",
                "project": "acme/web-app",
                "compartment": "acme",
                "policy_revision": "revision-1",
                "repository": "acme/web-app"
            })
            .to_string(),
        )
        .unwrap();

        Self { home, server }
    }

    fn run_ap(&self, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ap"));
        command
            .arg("--home")
            .arg(self.home.path())
            .args(args)
            .env("http_proxy", "http://127.0.0.1:1")
            .env("HTTP_PROXY", "http://127.0.0.1:1")
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("ALL_PROXY", "http://127.0.0.1:1")
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        command.output().unwrap()
    }

    fn serve_once_in_background(
        &self,
        status: &'static str,
        response_body: Value,
    ) -> thread::JoinHandle<(String, String, Option<String>)> {
        let listener = self.server.try_clone().unwrap();
        thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "timed out waiting for HTTP request");
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("accept failed: {error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let req = read_http_request(&mut stream);
            let body_str = response_body.to_string();
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                body_str.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.flush().unwrap();
            req
        })
    }
}

fn read_http_request(stream: &mut TcpStream) -> (String, String, Option<String>) {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    reader.read_line(&mut request_line).unwrap();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap().to_owned();
    let path = parts.next().unwrap().to_owned();

    let mut auth = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("authorization")
        {
            auth = Some(value.trim().to_owned());
        }
    }

    (method, path, auth)
}

fn write_private(path: &Path, content: &str) {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(content.as_bytes()).unwrap();
}

#[test]
fn models_preview_renders_table_and_explain_reasons() {
    let lab = ModelsPreviewLab::new();
    let handle = lab.serve_once_in_background(
        "200 OK",
        json!({
            "template": "prefer-claude",
            "inference_policy": "usa-no-train",
            "ordered_routes": ["claude-code", "baseten"],
            "default": {
                "model": "claude-sonnet-4-5",
                "thinking_level": "high"
            },
            "models": [
                {
                    "id": "claude-sonnet-4-5",
                    "route": "claude-code",
                    "provider": "claude-code",
                    "thinking_levels": ["low", "medium", "high", "xhigh"],
                    "limit": {"context": 200000, "output": 64000},
                    "cost": {"input": 3.0, "output": 15.0}
                },
                {
                    "id": "day0-new-model",
                    "route": "baseten",
                    "provider": "baseten",
                    "thinking_levels": ["medium"]
                }
            ],
            "excluded": [
                {
                    "id": "claude-sonnet-4-0",
                    "route": "claude-code",
                    "reason": "filtered_by_rule:latest_per_family"
                }
            ]
        }),
    );

    let output = lab.run_ap(&["models", "preview", "prefer-claude", "--explain"]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let (method, path, auth) = handle.join().unwrap();
    assert_eq!(method, "GET");
    assert_eq!(
        path,
        "/v1/models/preview?template=prefer-claude&explain=true"
    );
    assert_eq!(auth.as_deref(), Some(&*format!("Bearer {DEVICE_TOKEN}")));

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Template: prefer-claude (policy: usa-no-train)"));
    assert!(stdout.contains("Route preference: claude-code -> baseten"));
    assert!(stdout.contains("claude-sonnet-4-5"));
    assert!(stdout.contains("claude-code"));
    assert!(stdout.contains("200k"));
    assert!(stdout.contains("$3.00/$15.00"));
    assert!(stdout.contains("day0-new-model"));
    assert!(stdout.contains("Excluded models:"));
    assert!(stdout.contains("claude-sonnet-4-0"));
    assert!(stdout.contains("filtered_by_rule:latest_per_family"));
}

#[test]
fn models_preview_json_outputs_valid_json_and_forwards_harness() {
    let lab = ModelsPreviewLab::new();
    let payload = json!({
        "template": "prefer-baseten",
        "inference_policy": "unrestricted",
        "ordered_routes": ["baseten", "claude-code"],
        "default": {"model": "claude-sonnet-4-5", "thinking_level": "medium"},
        "models": [
            {
                "id": "claude-sonnet-4-5",
                "route": "baseten",
                "provider": "baseten",
                "thinking_levels": ["low", "medium", "high"]
            }
        ]
    });
    let handle = lab.serve_once_in_background("200 OK", payload.clone());

    let output = lab.run_ap(&[
        "models",
        "preview",
        "prefer-baseten",
        "--harness",
        "pi",
        "--json",
    ]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let (method, path, _auth) = handle.join().unwrap();
    assert_eq!(method, "GET");
    assert_eq!(
        path,
        "/v1/models/preview?template=prefer-baseten&harness=pi"
    );

    let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed, payload);
}

#[test]
fn models_preview_surfaces_server_error_message_on_not_found() {
    let lab = ModelsPreviewLab::new();
    let handle = lab.serve_once_in_background(
        "404 Not Found",
        json!({
            "error": "template_not_found",
            "message": "template \"nonexistent-template-xyz\" not found"
        }),
    );

    let output = lab.run_ap(&["models", "preview", "nonexistent-template-xyz", "--harness", "pi"]);
    assert!(!output.status.success());

    let (_method, _path, _auth) = handle.join().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("404") && stderr.contains("nonexistent-template-xyz"),
        "expected HTTP 404 and server error message in stderr, got: {stderr}"
    );
}
