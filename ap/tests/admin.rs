#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const DEVICE_TOKEN: &str = "lab-operator-token-for-admin-tests";

struct AdminLab {
    home: tempfile::TempDir,
    server: TcpListener,
    origin: String,
}

impl AdminLab {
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
                "project": "example",
                "compartment": "lab",
                "policy_revision": "revision-1",
                "repository": "acme/web-app"
            })
            .to_string(),
        )
        .unwrap();

        Self {
            home,
            server,
            origin,
        }
    }

    fn run_ap(&self, args: &[&str], stdin_data: Option<&str>) -> Output {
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
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if stdin_data.is_some() {
            command.stdin(Stdio::piped());
        } else {
            command.stdin(Stdio::null());
        }

        let mut child = command.spawn().unwrap();
        if let Some(input) = stdin_data {
            let _ = child.stdin.as_mut().unwrap().write_all(input.as_bytes());
            drop(child.stdin.take());
        }
        child.wait_with_output().unwrap()
    }

    fn serve_once_in_background(
        &self,
        status: &'static str,
        response_body: Value,
    ) -> thread::JoinHandle<(String, String, Option<Value>)> {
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

fn read_http_request(stream: &mut TcpStream) -> (String, String, Option<Value>) {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    reader.read_line(&mut request_line).unwrap();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap().to_owned();
    let path = parts.next().unwrap().to_owned();

    let mut content_length = 0usize;
    let mut auth = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap();
            } else if name.eq_ignore_ascii_case("authorization") {
                auth = Some(value.trim().to_owned());
            }
        }
    }
    assert_eq!(
        auth.as_deref(),
        Some(format!("Bearer {DEVICE_TOKEN}").as_str())
    );

    let body = if content_length > 0 {
        let mut buf = vec![0u8; content_length];
        reader.read_exact(&mut buf).unwrap();
        Some(serde_json::from_slice(&buf).unwrap())
    } else {
        None
    };

    (method, path, body)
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
fn route_add_api_key_reads_stdin_and_never_leaks_secret() {
    let lab = AdminLab::new();
    let raw_key = "sk-ant-api03-very-secret-test-key-123456";

    let server_listener = lab.server.try_clone().unwrap();
    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match server_listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "timed out waiting for POST /v1/routes");
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let req = read_http_request(&mut stream);
        let body = json!({
            "name": "anthropic",
            "compartment": "lab",
            "provider": "anthropic",
            "billing": "api_key",
            "priority": 10,
            "inference_policies": ["standard", "batch"],
            "allowed_harnesses": [],
            "secret_configured": true,
            "status": "active"
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).unwrap();
        req
    });

    let output = lab.run_ap(
        &[
            "route",
            "add",
            "anthropic",
            "--api-key",
            "--stdin",
            "--provider",
            "anthropic",
            "--policy",
            "standard",
            "--policy",
            "batch",
            "--priority",
            "10",
        ],
        Some(&format!("{raw_key}\n")),
    );

    let (method, path, payload) = handle.join().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(method, "POST");
    assert_eq!(path, "/v1/routes");

    let payload = payload.unwrap();
    assert_eq!(payload["name"], "anthropic");
    assert_eq!(payload["compartment"], "lab");
    assert_eq!(payload["provider"], "anthropic");
    assert_eq!(payload["billing"], "api_key");
    assert_eq!(payload["priority"], 10);
    assert_eq!(payload["inference_policies"], json!(["standard", "batch"]));
    assert_eq!(payload["secret"], raw_key);

    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stdout.contains("Route anthropic added"));
    assert!(stdout.contains("billing=api_key"));
    assert!(stdout.contains("policies=standard,batch"));
    assert!(!stdout.contains(raw_key));
    assert!(!stderr.contains(raw_key));

    // Ensure the raw key was never written to any file in the appliance home.
    for entry in fs::read_dir(lab.home.path()).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let contents = fs::read_to_string(&path).unwrap();
            assert!(
                !contents.contains(raw_key),
                "raw API key leaked to {}",
                path.display()
            );
        }
    }
}

#[test]
fn route_add_subscription_prints_sign_in_url_and_routes_lists_active_routes() {
    let lab = AdminLab::new();
    let origin = lab.origin.clone();

    let server_listener = lab.server.try_clone().unwrap();
    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match server_listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let req = read_http_request(&mut stream);
        let body = json!({
            "name": "claude",
            "compartment": "lab",
            "provider": "claude",
            "billing": "subscription",
            "priority": 5,
            "inference_policies": [],
            "allowed_harnesses": ["claude", "pi"],
            "secret_configured": false,
            "status": "active",
            "sign_in_url": "/operator/routes/claude/sign-in"
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).unwrap();
        req
    });

    let output = lab.run_ap(
        &[
            "route",
            "add",
            "claude",
            "--subscription",
            "--provider",
            "claude",
            "--allowed-harnesses",
            "claude,pi",
            "--priority",
            "5",
        ],
        None,
    );
    let (method, path, payload) = handle.join().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(method, "POST");
    assert_eq!(path, "/v1/routes");

    let payload = payload.unwrap();
    assert_eq!(payload["billing"], "subscription");
    assert_eq!(payload["allowed_harnesses"], json!(["claude", "pi"]));
    assert!(payload.get("secret").is_none());

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Route claude added"));
    assert!(stdout.contains("billing=subscription"));
    assert!(stdout.contains("harnesses=claude,pi"));
    assert!(stdout.contains(&format!("{origin}/operator/routes/claude/sign-in")));

    // Now test `ap routes` listing
    let list_handle = lab.serve_once_in_background(
        "200 OK",
        json!({
            "routes": [
                {
                    "name": "claude",
                    "provider": "claude",
                    "billing": "subscription",
                    "priority": 5,
                    "inference_policies": ["interactive"],
                    "allowed_harnesses": ["claude", "pi"]
                },
                {
                    "name": "anthropic",
                    "provider": "anthropic",
                    "billing": "api_key",
                    "priority": 20,
                    "inference_policies": ["standard", "batch"],
                    "allowed_harnesses": []
                }
            ]
        }),
    );

    let list_output = lab.run_ap(&["routes"], None);
    let (list_method, list_path, _) = list_handle.join().unwrap();
    assert!(list_output.status.success());
    assert_eq!(list_method, "GET");
    assert_eq!(list_path, "/v1/routes");

    let list_stdout = String::from_utf8(list_output.stdout).unwrap();
    let lines: Vec<&str> = list_stdout.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("claude"));
    assert!(lines[0].contains("subscription"));
    assert!(lines[0].contains("priority=5"));
    assert!(lines[0].contains("policies=interactive"));
    assert!(lines[1].contains("anthropic"));
    assert!(lines[1].contains("api_key"));
    assert!(lines[1].contains("priority=20"));
    assert!(lines[1].contains("policies=standard,batch"));
}

#[test]
fn credential_add_and_list_register_scoped_connection_without_leaking_secret() {
    let lab = AdminLab::new();
    let raw_token = "ghp_super_secret_scoped_token_0123456789";

    let server_listener = lab.server.try_clone().unwrap();
    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match server_listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let req = read_http_request(&mut stream);
        let body = json!({
            "name": "github-acme-pr",
            "compartment": "lab",
            "kind": "static_token",
            "service": "github",
            "metadata": { "repository": "acme/web-app" },
            "secret_configured": true,
            "status": "active"
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).unwrap();
        req
    });

    let output = lab.run_ap(
        &[
            "credential",
            "add",
            "github-acme-pr",
            "--capability",
            "github",
            "--repo",
            "acme/web-app",
            "--stdin",
        ],
        Some(&format!("{raw_token}\n")),
    );

    let (method, path, payload) = handle.join().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(method, "POST");
    assert_eq!(path, "/v1/connections");

    let payload = payload.unwrap();
    assert_eq!(payload["name"], "github-acme-pr");
    assert_eq!(payload["compartment"], "lab");
    assert_eq!(payload["kind"], "static_token");
    assert_eq!(payload["service"], "github");
    assert_eq!(payload["metadata"], json!({ "repository": "acme/web-app" }));
    assert_eq!(payload["secret"], raw_token);

    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stdout.contains("Credential github-acme-pr added"));
    assert!(stdout.contains("capability=github"));
    assert!(stdout.contains("scope=repo:acme/web-app"));
    assert!(!stdout.contains(raw_token));
    assert!(!stderr.contains(raw_token));

    // List credentials
    let server_listener = lab.server.try_clone().unwrap();
    let list_handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match server_listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let req = read_http_request(&mut stream);
        let body = json!({
            "connections": [
                {
                    "name": "github-acme-pr",
                    "compartment": "lab",
                    "kind": "static_token",
                    "service": "github",
                    "metadata": { "repository": "acme/web-app" },
                    "secret_configured": true,
                    "status": "active"
                },
                {
                    "name": "acme-sentry",
                    "compartment": "lab",
                    "kind": "static_token",
                    "service": "sentry",
                    "metadata": {},
                    "secret_configured": true,
                    "status": "active"
                }
            ]
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).unwrap();
        req
    });

    let list_output = lab.run_ap(&["credentials"], None);
    let (list_method, list_path, _) = list_handle.join().unwrap();
    assert!(list_output.status.success());
    assert_eq!(list_method, "GET");
    assert_eq!(list_path, "/v1/connections");

    let list_stdout = String::from_utf8(list_output.stdout).unwrap();
    assert!(
        list_stdout.contains("github-acme-pr github static_token active scope=repo:acme/web-app"),
        "stdout was: {list_stdout}"
    );
    assert!(
        list_stdout.contains("acme-sentry sentry static_token active scope=compartment"),
        "stdout was: {list_stdout}"
    );
    assert!(!list_stdout.contains(raw_token));
}

#[test]
fn route_and_credential_cli_rejects_unsafe_or_invalid_invocations() {
    let lab = AdminLab::new();

    // Missing --stdin for --api-key
    let out = lab.run_ap(&["route", "add", "anthropic", "--api-key"], None);
    assert!(!out.status.success());

    // Both --api-key and --subscription
    let out = lab.run_ap(
        &["route", "add", "anthropic", "--api-key", "--subscription", "--stdin"],
        Some("sk-test\n"),
    );
    assert!(!out.status.success());

    // Empty stdin for --api-key
    let out = lab.run_ap(
        &["route", "add", "anthropic", "--api-key", "--stdin"],
        Some("   \n"),
    );
    assert!(!out.status.success());

    // Missing --stdin for credential add
    let out = lab.run_ap(
        &["credential", "add", "github-acme-pr", "--capability", "github"],
        None,
    );
    assert!(!out.status.success());

    // Invalid --repo
    let out = lab.run_ap(
        &[
            "credential",
            "add",
            "github-acme-pr",
            "--capability",
            "github",
            "--repo",
            "not-a-repo",
            "--stdin",
        ],
        Some("secret\n"),
    );
    assert!(!out.status.success());
}
