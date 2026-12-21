#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    os::unix::fs::symlink,
    path::PathBuf,
    process::{Command, Stdio},
    thread,
};

fn guest_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ap-harness-guest")
}

fn temp_workspace(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ap-guest-helpers-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_sandbox_tool(cwd: &PathBuf, payload: &Value) -> std::process::Output {
    let mut child = Command::new(guest_bin())
        .arg("sandbox-tool")
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(serde_json::to_string(payload).unwrap().as_bytes())
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

#[test]
fn sandbox_tool_handles_write_read_edit_bash_and_guards() {
    let ws = temp_workspace("tool");
    let outside = temp_workspace("outside");
    let outside_file = outside.join("secret.txt");
    fs::write(&outside_file, "top-secret").unwrap();

    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "write", "arguments": {"path": "sub/probe.txt", "content": "red fish"}}),
    );
    assert!(out.status.success(), "{:?}", out);

    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "read", "arguments": {"path": "sub/probe.txt"}}),
    );
    assert!(out.status.success(), "{:?}", out);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "red fish");

    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "edit", "arguments": {"path": "sub/probe.txt", "oldText": "red", "newText": "blue"}}),
    );
    assert!(out.status.success(), "{:?}", out);

    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "read", "arguments": {"path": "sub/probe.txt"}}),
    );
    assert!(out.status.success(), "{:?}", out);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "blue fish");

    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "edit", "arguments": {"path": "sub/probe.txt", "oldText": "missing", "newText": "x"}}),
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("edit must match exactly once"));

    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "read", "arguments": {"path": "../escape.txt"}}),
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("path outside workspace"));

    symlink(&outside_file, ws.join("link-secret.txt")).unwrap();
    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "read", "arguments": {"path": "link-secret.txt"}}),
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("path outside workspace"));

    symlink(outside.join("dangling.txt"), ws.join("dangling-link.txt")).unwrap();
    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "write", "arguments": {"path": "dangling-link.txt", "content": "nope"}}),
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("path outside workspace"));
    assert!(!outside.join("dangling.txt").exists());

    fs::write(ws.join("huge.txt"), vec![b'a'; 262_145]).unwrap();
    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "read", "arguments": {"path": "huge.txt"}}),
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("file exceeds 256 KiB"));

    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "bash", "arguments": {"command": "printf hello-bash && exit 7"}}),
    );
    assert_eq!(out.status.code(), Some(7));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "hello-bash");

    let out = run_sandbox_tool(
        &ws,
        &json!({
            "tool": "bash",
            "arguments": {
                "command": "printf '%s|%s' \"$AP_HARNESS\" \"$AP_MODEL\"",
                "env": {"AP_HARNESS": "claude", "AP_MODEL": "claude-opus-4-6"}
            }
        }),
    );
    assert!(out.status.success(), "{:?}", out);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "claude|claude-opus-4-6");

    let _ = fs::remove_dir_all(&ws);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn sandbox_tool_worker_streams_multiple_operations_and_isolates_errors() {
    let ws = temp_workspace("worker");
    let mut child = Command::new(guest_bin())
        .arg("sandbox-tool-worker")
        .current_dir(&ws)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let mut banner = String::new();
    reader.read_line(&mut banner).unwrap();
    assert_eq!(banner.trim(), r#"{"ready":true}"#);

    let mut roundtrip = |req: Value| -> Value {
        writeln!(stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    let res = roundtrip(json!({"tool": "write", "arguments": {"path": "a.txt", "content": "one two"}}));
    assert_eq!(res["exit_code"], 0);

    let res = roundtrip(json!({"tool": "edit", "arguments": {"path": "a.txt", "oldText": "one", "newText": "uno"}}));
    assert_eq!(res["exit_code"], 0);

    let res = roundtrip(json!({"tool": "read", "arguments": {"path": "a.txt"}}));
    assert_eq!(res["exit_code"], 0);
    assert_eq!(res["stdout"], "uno two");

    let res = roundtrip(json!({"tool": "read", "arguments": {"path": "../outside.txt"}}));
    assert_eq!(res["exit_code"], 1);
    assert!(res["stderr"].as_str().unwrap().contains("path outside workspace"));

    let res = roundtrip(json!({"tool": "read", "arguments": {"path": "a.txt"}}));
    assert_eq!(res["exit_code"], 0);
    assert_eq!(res["stdout"], "uno two");

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn preview_relay_copies_bidirectional_bytes_over_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut req = Vec::new();
        stream.read_to_end(&mut req).unwrap();
        let mut reply = b"ECHO:".to_vec();
        reply.extend_from_slice(&req);
        stream.write_all(&reply).unwrap();
    });

    let mut child = Command::new(guest_bin())
        .args(["preview-relay", &port.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"GET /health HTTP/1.1\r\n\r\n").unwrap();
    }
    let out = child.wait_with_output().unwrap();
    server.join().unwrap();

    assert!(out.status.success(), "{:?}", out);
    assert_eq!(out.stdout, b"ECHO:GET /health HTTP/1.1\r\n\r\n");
}

#[test]
fn confine_exec_rejects_data_dir_without_noexec() {
    let dir = temp_workspace("confine-noexec");
    let out = Command::new(guest_bin())
        .args([
            "confine-exec",
            "--claude",
            "/bin/true",
            "--work",
            dir.to_str().unwrap(),
            "--data",
            dir.to_str().unwrap(),
            "--",
            "/bin/true",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("noexec"),
        "expected noexec error, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}
