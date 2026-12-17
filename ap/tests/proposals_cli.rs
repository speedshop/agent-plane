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

const DEVICE_TOKEN: &str = "lab-operator-token-for-proposals-tests";

struct ProposalsLab {
    home: tempfile::TempDir,
    server: TcpListener,
}

impl ProposalsLab {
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
fn proposals_list_fetches_filtered_proposals() {
    let lab = ProposalsLab::new();
    let handle = lab.serve_once_in_background(
        "200 OK",
        json!({
            "proposals": [
                {
                    "proposal_id": "prop_abc123",
                    "session_id": "sess-1",
                    "project": "acme/web-app",
                    "template": "dev",
                    "target_path": "projects.yml",
                    "reason": "Install yarn in setup",
                    "diff_preview": "--- a/projects.yml\n+++ b/projects.yml\n+    setup: yarn install\n",
                    "status": "pending",
                    "commit_sha": null,
                    "snapshot_rebuild_queued": false
                }
            ]
        }),
    );

    let output = lab.run_ap(&["proposals", "list", "--status", "pending"]);
    let (method, path, body) = handle.join().unwrap();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(method, "GET");
    assert_eq!(path, "/v1/catalog/proposals?status=pending");
    assert!(body.is_none());

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("prop_abc123 [pending]"));
    assert!(stdout.contains("target=projects.yml"));
    assert!(stdout.contains("reason: Install yarn in setup"));
    assert!(stdout.contains("+    setup: yarn install"));
}

#[test]
fn proposals_approve_posts_to_approve_endpoint() {
    let lab = ProposalsLab::new();
    let handle = lab.serve_once_in_background(
        "200 OK",
        json!({
            "proposal_id": "prop_abc123",
            "target_path": "projects.yml",
            "status": "applied",
            "commit_sha": "0123456789abcdef0123456789abcdef01234567",
            "snapshot_rebuild_queued": true
        }),
    );

    let output = lab.run_ap(&["proposals", "approve", "prop_abc123"]);
    let (method, path, _body) = handle.join().unwrap();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(method, "POST");
    assert_eq!(path, "/v1/catalog/proposals/prop_abc123/approve");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Proposal prop_abc123 applied"));
    assert!(stdout.contains("commit=0123456789abcdef0123456789abcdef01234567"));
    assert!(stdout.contains("snapshot_rebuild_queued=true"));
}

#[test]
fn proposals_reject_posts_to_reject_endpoint() {
    let lab = ProposalsLab::new();
    let handle = lab.serve_once_in_background(
        "200 OK",
        json!({
            "proposal_id": "prop_xyz789",
            "target_path": "templates/dev.yml",
            "status": "rejected"
        }),
    );

    let output = lab.run_ap(&["proposals", "reject", "prop_xyz789"]);
    let (method, path, _body) = handle.join().unwrap();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(method, "POST");
    assert_eq!(path, "/v1/catalog/proposals/prop_xyz789/reject");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Proposal prop_xyz789 rejected"));
    assert!(stdout.contains("target=templates/dev.yml"));
}

#[test]
fn proposals_rejects_invalid_status_and_path_traversal_id() {
    let lab = ProposalsLab::new();

    let bad_status = lab.run_ap(&["proposals", "list", "--status", "unknown"]);
    assert!(!bad_status.status.success());

    let bad_id = lab.run_ap(&["proposals", "approve", "../evil"]);
    assert!(!bad_id.status.success());
}
