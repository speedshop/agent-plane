#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::Command,
    sync::{Arc, Mutex},
    thread,
};

use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use serde_json::json;

// Skipped-for-CI regression tests tracking direct spec contradictions in the `ap` CLI.
// Each test is linked to its corresponding `:failing` Varar rule in test/varar/*.steps.rb.
// Run with `cargo test --test spec_contradictions -- --ignored` to verify it fails on `main`.
// Remove `#[ignore = ...]` as each contradiction is fixed and flip the Varar rule back to `:implemented`.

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

fn handle_sessions_list(mut stream: TcpStream, seen_paths: &Arc<Mutex<Vec<String>>>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap() == 0 {
        return;
    }
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_string();
    seen_paths.lock().unwrap().push(path.clone());
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
            break;
        }
    }
    let (status, body) = if path.starts_with("/v1/sessions") && !path.contains("/pane") && !path.contains("/attach") {
        (
            "200 OK",
            json!({
                "sessions": [
                    {
                        "session_id": "22222222222222222222222222222222",
                        "harness_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "status": "running",
                        "harness": "pi",
                        "interface": "tui",
                        "model_id": "test/pi",
                        "sandbox_id": null,
                        "resume_from": null,
                        "project": "current-project",
                        "state": "running"
                    },
                    {
                        "session_id": "11111111111111111111111111111111",
                        "harness_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        "status": "running",
                        "harness": "pi",
                        "interface": "tui",
                        "model_id": "test/pi",
                        "sandbox_id": null,
                        "resume_from": null,
                        "project": "other-project",
                        "state": "running"
                    }
                ],
                "next_after": null
            })
            .to_string(),
        )
    } else {
        ("500 Internal Server Error", r#"{"error":"stop_after_selection"}"#.to_string())
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
}

// CLI-AP-HARNESS-PASSTHROUGH
#[test]
fn ap_harness_continue_filters_by_current_project() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_clone = Arc::clone(&seen_paths);

    thread::spawn(move || {
        for s in listener.incoming().take(3).flatten() {
            handle_sessions_list(s, &seen_clone);
        }
    });

    let home = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    write_private(&home.path().join("operator.token"), "test-operator-token-with-at-least-32-chars\n");
    let key = SigningKey::from_bytes(&[9; 32]);
    write_private(
        &home.path().join("operator-private.pem"),
        &key.to_pkcs8_pem(Default::default()).unwrap(),
    );
    fs::write(
        home.path().join("client.json"),
        json!({
            "dispatcher_url": format!("http://{addr}"),
            "broker_id": "lab-broker",
            "project": "current-project",
            "compartment": "lab",
            "policy_revision": "rev-1",
            "repository": "owner/current-project",
            "models": {"pi": "test/pi"}
        })
        .to_string(),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_ap"))
        .arg("--home")
        .arg(home.path())
        .args(["pi", "owner/current-project", "--continue"])
        .current_dir(home.path())
        .env("http_proxy", "http://127.0.0.1:1")
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("ALL_PROXY", "http://127.0.0.1:1")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .unwrap();

    let paths = seen_paths.lock().unwrap();
    assert!(
        !paths.is_empty(),
        "expected `ap pi --continue` to query the dispatcher sessions API (status={:?}, stderr={})",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        paths
            .iter()
            .any(|p| p.contains("22222222222222222222222222222222")),
        "expected `ap pi --continue` to resume current-project's session (2222...), got requests: {paths:?}"
    );
}
