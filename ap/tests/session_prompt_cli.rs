#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
};

fn setup_client_home(base_url: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        dir.path().join("client.json"),
        serde_json::json!({
            "dispatcher_url": base_url,
            "broker_id": "broker-1",
            "project": "agent-plane",
            "compartment": "personal",
            "policy_revision": "rev-1",
            "repository": "puma/puma"
        })
        .to_string(),
    )
    .unwrap();
    let token_path = dir.path().join("operator.token");
    fs::write(&token_path, "a".repeat(48)).unwrap();
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
    dir
}

#[test]
fn ap_sessions_json_and_ap_prompt_submit_invocations() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_prompts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_prompts);

    let session_id = "0123456789abcdef0123456789abcdef";
    let harness_id = "fedcba9876543210fedcba9876543210";

    let server = thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let first_line = req.lines().next().unwrap_or("");
            let (status, body) = if first_line.starts_with("GET /v1/sessions?") {
                (
                    "200 OK",
                    serde_json::json!({
                        "sessions": [{
                            "session_id": session_id,
                            "harness_id": harness_id,
                            "status": "running",
                            "harness": "agy",
                            "interface": "rpc",
                            "model_id": "gemini-4-neon",
                            "sandbox_id": null,
                            "resume_from": null
                        }],
                        "next_after": null
                    })
                    .to_string(),
                )
            } else if first_line.starts_with(&format!("POST /v1/sessions/{session_id}/invocations")) {
                let body_part = req.split("\r\n\r\n").nth(1).unwrap_or("");
                let parsed: serde_json::Value = serde_json::from_str(body_part).unwrap();
                seen_clone
                    .lock()
                    .unwrap()
                    .push(parsed["prompt"].as_str().unwrap().to_owned());
                (
                    "201 Created",
                    serde_json::json!({
                        "invocation_id": "inv_test_123",
                        "session_id": session_id,
                        "status": "running"
                    })
                    .to_string(),
                )
            } else {
                ("404 Not Found", r#"{"error":"not_found"}"#.to_owned())
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });

    let home = setup_client_home(&format!("http://{addr}"));
    let ap_bin = env!("CARGO_BIN_EXE_ap");

    // 1. ap sessions --json
    let out = Command::new(ap_bin)
        .args(["--home", home.path().to_str().unwrap(), "sessions", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let listed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(listed["sessions"][0]["session_id"], session_id);

    // 2. ap prompt SESSION_ID "Check status" --json
    let out = Command::new(ap_bin)
        .args([
            "--home",
            home.path().to_str().unwrap(),
            "prompt",
            session_id,
            "Check status",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let prompted: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(prompted["invocation_id"], "inv_test_123");

    // 3. ap sessions prompt SESSION_ID --stdin
    let mut child = Command::new(ap_bin)
        .args([
            "--home",
            home.path().to_str().unwrap(),
            "sessions",
            "prompt",
            session_id,
            "--stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"Piped prompt from cron")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("inv_test_123"));

    server.join().unwrap();
    assert_eq!(
        *seen_prompts.lock().unwrap(),
        vec!["Check status".to_owned(), "Piped prompt from cron".to_owned()]
    );
}
