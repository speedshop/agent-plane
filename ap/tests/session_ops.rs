#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::Command,
    sync::{Arc, Mutex},
    thread,
};

const SESSION_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HARNESS_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SANDBOX_ID: &str = "cccccccccccccccccccccccccccccccc";
const REPO: &str = "octocat/Hello-World";
const OPERATOR_TOKEN: &str = "lab-operator-token-for-session-ops-tests";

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

fn setup_home(dispatcher_url: &str) -> tempfile::TempDir {
    let home = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    write_private(
        &home.path().join("operator.token"),
        &format!("{OPERATOR_TOKEN}\n"),
    );
    let key = SigningKey::from_bytes(&[7; 32]);
    write_private(
        &home.path().join("operator-private.pem"),
        &key.to_pkcs8_pem(Default::default()).unwrap(),
    );
    fs::write(
        home.path().join("client.json"),
        json!({
            "dispatcher_url": dispatcher_url,
            "broker_id": "lab-broker",
            "project": "example",
            "compartment": "lab",
            "policy_revision": "revision-1",
            "repository": REPO,
            "models": {"pi": "test/pi", "claude": "test/claude"},
        })
        .to_string(),
    )
    .unwrap();
    home
}

fn ap_cmd(home: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ap"));
    command
        .arg("--home")
        .arg(home)
        .args(args)
        .env("http_proxy", "http://127.0.0.1:1")
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("ALL_PROXY", "http://127.0.0.1:1")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy");
    command
}

type RecordedRequests = Arc<Mutex<Vec<(String, String, String)>>>;

fn handle_connection(mut stream: TcpStream, recorded: &RecordedRequests) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap() == 0 {
        return;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_owned();
    let path = parts[1].to_owned();

    let mut content_length = 0usize;
    let mut auth_ok = false;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if k_lower == "content-length" {
                content_length = v_trim.parse().unwrap_or(0);
            } else if k_lower == "authorization" && v_trim == format!("Bearer {OPERATOR_TOKEN}") {
                auth_ok = true;
            }
        }
    }

    let mut body_bytes = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body_bytes).unwrap();
    }
    let body_str = String::from_utf8_lossy(&body_bytes).to_string();
    recorded
        .lock()
        .unwrap()
        .push((method.clone(), path.clone(), body_str));

    if !auth_ok {
        let resp = r#"{"error":"unauthorized"}"#;
        let _ = write!(
            stream,
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp.len(),
            resp
        );
        return;
    }

    let (status_line, resp_body) = match (method.as_str(), path.as_str()) {
        ("GET", "/v1/sessions?after=0") => (
            "200 OK",
            json!({
                "sessions": [{
                    "session_id": SESSION_ID,
                    "harness_id": HARNESS_ID,
                    "status": "running",
                    "harness": "claude",
                    "interface": "stream-json",
                    "model_id": "test/claude",
                    "sandbox_id": SANDBOX_ID,
                    "resume_from": null,
                    "project": "example",
                    "state": "running"
                }],
                "next_after": null
            })
            .to_string(),
        ),
        ("GET", p) if p == format!("/v1/sessions/{SESSION_ID}") => (
            "200 OK",
            json!({
                "session_id": SESSION_ID,
                "harness_id": HARNESS_ID,
                "status": "running",
                "harness": "claude",
                "interface": "stream-json",
                "model_id": "test/claude",
                "sandbox_id": SANDBOX_ID,
                "resume_from": null,
                "project": "example",
                "state": "finished"
            })
            .to_string(),
        ),
        ("GET", p) if p == format!("/v1/sessions/{SESSION_ID}/transcript") => (
            "200 OK",
            json!({
                "session_id": SESSION_ID,
                "entries": [
                    {
                        "sequence": 1,
                        "role": "user",
                        "content": "Explain the architecture",
                        "harness": "claude"
                    }
                ],
                "next_after": 1
            })
            .to_string(),
        ),
        ("GET", p) if p == format!("/v1/sessions/{SESSION_ID}/transcript?after=1") => (
            "200 OK",
            json!({
                "session_id": SESSION_ID,
                "entries": [
                    {
                        "sequence": 2,
                        "role": "assistant",
                        "content": "The plane separates control and compute.",
                        "harness": "claude"
                    }
                ],
                "next_after": null
            })
            .to_string(),
        ),
        ("GET", p) if p == format!("/v1/sessions/{SESSION_ID}/transcript/export") => (
            "200 OK",
            json!({
                "schema": "agent-plane.transcript.v1",
                "exported_at": "2026-12-17T00:00:00Z",
                "session": {
                    "id": SESSION_ID,
                    "title": "Demo export",
                    "repository": REPO,
                    "harness": "claude"
                },
                "entries": [
                    {
                        "seq": 0,
                        "kind": "user_prompt",
                        "prompt": "Explain the architecture"
                    },
                    {
                        "seq": 1,
                        "kind": "assistant_turn",
                        "blocks": [
                            {"type": "text", "text": "The plane separates control and compute."}
                        ]
                    }
                ]
            })
            .to_string(),
        ),
        ("POST", p) if p == format!("/v1/sessions/{SESSION_ID}/end") => (
            "200 OK",
            json!({
                "session_id": SESSION_ID,
                "ended": true,
                "ended_by": "client",
                "end_reason": "done_testing",
                "closure_confirmed": true,
                "transcript_preserved": true,
                "transcript_entries": 2
            })
            .to_string(),
        ),
        _ => ("404 Not Found", r#"{"error":"not_found"}"#.to_owned()),
    };

    let _ = write!(
        stream,
        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        resp_body.len(),
        resp_body
    );
}

#[test]
fn cli_supports_common_session_ops_start_list_inspect_transcript_and_end() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_srv = Arc::clone(&recorded);

    // Serve 6 HTTP requests: list, inspect, inspect --json, transcript (2 pages), transcript --json (2 pages), end
    let server = thread::spawn(move || {
        for _ in 0..8 {
            if let Ok((stream, _)) = listener.accept() {
                handle_connection(stream, &recorded_srv);
            }
        }
    });

    let home = setup_home(&format!("http://{addr}"));

    // 1. Start (deferred structured session)
    let start_out = ap_cmd(
        home.path(),
        &[
            "new",
            "--github",
            REPO,
            "--harness",
            "claude",
            "--interface",
            "stream-json",
            "--defer",
        ],
    )
    .output()
    .unwrap();
    assert!(
        start_out.status.success(),
        "ap new --defer failed: {}",
        String::from_utf8_lossy(&start_out.stderr)
    );
    let started: Value = serde_json::from_slice(&start_out.stdout).unwrap();
    assert_eq!(started["harness"], "claude");
    assert_eq!(started["interface"], "stream-json");

    // 2. List sessions
    let list_out = ap_cmd(home.path(), &["sessions"]).output().unwrap();
    assert!(
        list_out.status.success(),
        "ap sessions failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_stdout.contains(SESSION_ID));
    assert!(list_stdout.contains("claude"));
    assert!(list_stdout.contains("running"));

    // 3. Inspect session (human-readable + --json)
    let inspect_out = ap_cmd(home.path(), &["inspect", SESSION_ID])
        .output()
        .unwrap();
    assert!(
        inspect_out.status.success(),
        "ap inspect failed: {}",
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let inspect_stdout = String::from_utf8_lossy(&inspect_out.stdout);
    assert!(inspect_stdout.contains(&format!("Session: {SESSION_ID}")));
    assert!(inspect_stdout.contains("Project: example"));
    assert!(inspect_stdout.contains("State: finished"));

    let inspect_json_out = ap_cmd(home.path(), &["inspect", SESSION_ID, "--json"])
        .output()
        .unwrap();
    assert!(inspect_json_out.status.success());
    let inspected: Value = serde_json::from_slice(&inspect_json_out.stdout).unwrap();
    assert_eq!(inspected["session_id"], SESSION_ID);
    assert_eq!(inspected["harness"], "claude");

    // 4. Read transcript (human-readable + --json, across paginated pages)
    let transcript_out = ap_cmd(home.path(), &["transcript", SESSION_ID])
        .output()
        .unwrap();
    assert!(
        transcript_out.status.success(),
        "ap transcript failed: {}",
        String::from_utf8_lossy(&transcript_out.stderr)
    );
    let transcript_stdout = String::from_utf8_lossy(&transcript_out.stdout);
    assert!(transcript_stdout.contains("[#1] user: Explain the architecture"));
    assert!(transcript_stdout.contains("[#2] assistant: The plane separates control and compute."));

    let transcript_json_out =
        ap_cmd(home.path(), &["sessions", "transcript", SESSION_ID, "--json"])
            .output()
            .unwrap();
    assert!(transcript_json_out.status.success());
    let transcript_json: Value = serde_json::from_slice(&transcript_json_out.stdout).unwrap();
    assert_eq!(transcript_json["session_id"], SESSION_ID);
    assert_eq!(transcript_json["entries"].as_array().unwrap().len(), 2);

    // 5. End session
    let end_out = ap_cmd(
        home.path(),
        &["end", SESSION_ID, "--reason", "done_testing", "--json"],
    )
    .output()
    .unwrap();
    assert!(
        end_out.status.success(),
        "ap end failed: {}",
        String::from_utf8_lossy(&end_out.stderr)
    );
    let ended: Value = serde_json::from_slice(&end_out.stdout).unwrap();
    assert_eq!(ended["ended"], true);
    assert_eq!(ended["end_reason"], "done_testing");

    server.join().unwrap();

    let calls = recorded.lock().unwrap();
    assert!(calls.iter().any(|(m, p, _)| m == "GET" && p == "/v1/sessions?after=0"));
    assert!(calls.iter().any(|(m, p, _)| m == "GET" && p == &format!("/v1/sessions/{SESSION_ID}")));
    assert!(calls.iter().any(|(m, p, _)| m == "GET" && p == &format!("/v1/sessions/{SESSION_ID}/transcript")));
    assert!(calls.iter().any(|(m, p, _)| m == "GET" && p == &format!("/v1/sessions/{SESSION_ID}/transcript?after=1")));
    assert!(calls.iter().any(|(m, p, b)| {
        m == "POST"
            && p == &format!("/v1/sessions/{SESSION_ID}/end")
            && b.contains("done_testing")
    }));
}

#[test]
fn cli_exports_and_shares_canonical_single_file_transcript() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_srv = Arc::clone(&recorded);

    let server = thread::spawn(move || {
        for _ in 0..3 {
            if let Ok((stream, _)) = listener.accept() {
                handle_connection(stream, &recorded_srv);
            }
        }
    });

    let home = setup_home(&format!("http://{addr}"));

    // 1. Export to stdout
    let export_out = ap_cmd(home.path(), &["transcript", SESSION_ID, "--export"])
        .output()
        .unwrap();
    assert!(
        export_out.status.success(),
        "ap transcript --export failed: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    let exported: Value = serde_json::from_slice(&export_out.stdout).unwrap();
    assert_eq!(exported["schema"], "agent-plane.transcript.v1");
    assert_eq!(exported["session"]["title"], "Demo export");
    assert_eq!(exported["entries"].as_array().unwrap().len(), 2);

    // 2. Export to file via -o
    let out_file = home.path().join("exported.json");
    let file_out = ap_cmd(
        home.path(),
        &["transcript", SESSION_ID, "-o", out_file.to_str().unwrap()],
    )
    .output()
    .unwrap();
    assert!(
        file_out.status.success(),
        "ap transcript -o failed: {}",
        String::from_utf8_lossy(&file_out.stderr)
    );
    let written: Value = serde_json::from_str(&fs::read_to_string(&out_file).unwrap()).unwrap();
    assert_eq!(written["schema"], "agent-plane.transcript.v1");

    // 3. Share via gh stub
    let gh_stub = home.path().join("gh-stub");
    let captured_stdin = home.path().join("gist-stdin.json");
    fs::write(
        &gh_stub,
        format!(
            "#!/bin/sh\ncat > \"{}\"\necho \"https://gist.github.com/nateberkopec/0123456789abcdef0123456789abcdef\"\n",
            captured_stdin.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&gh_stub, fs::Permissions::from_mode(0o755)).unwrap();

    let share_out = ap_cmd(
        home.path(),
        &[
            "share",
            SESSION_ID,
            "--viewer",
            "https://transcripts.speedshop.co/",
            "--json",
        ],
    )
    .env("AP_GH_BIN", &gh_stub)
    .output()
    .unwrap();
    assert!(
        share_out.status.success(),
        "ap share failed: {}",
        String::from_utf8_lossy(&share_out.stderr)
    );
    let shared: Value = serde_json::from_slice(&share_out.stdout).unwrap();
    assert_eq!(shared["gist_id"], "0123456789abcdef0123456789abcdef");
    assert_eq!(
        shared["viewer_url"],
        "https://transcripts.speedshop.co#gist=0123456789abcdef0123456789abcdef"
    );
    let piped: Value = serde_json::from_str(&fs::read_to_string(&captured_stdin).unwrap()).unwrap();
    assert_eq!(piped["schema"], "agent-plane.transcript.v1");

    server.join().unwrap();
}
