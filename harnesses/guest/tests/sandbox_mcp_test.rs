#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    os::unix::net::UnixListener,
    path::PathBuf,
    process::{Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const TEST_TOKEN: &str = "synthetic.sandbox.token.12345";

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "ap-guest-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn start_mock_sandbox(socket_path: PathBuf, token: &'static str) {
    let listener = UnixListener::bind(&socket_path).unwrap();
    let token = Arc::new(token.to_string());
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let token = token.clone();
            thread::spawn(move || {
                let mut stream = stream;
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    return;
                }
                let mut content_length = 0usize;
                let mut auth_ok = false;
                loop {
                    let mut line = String::new();
                    let n = reader.read_line(&mut line).unwrap_or(0);
                    if n == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim().to_ascii_lowercase();
                        let val = v.trim();
                        if key == "content-length" {
                            content_length = val.parse().unwrap_or(0);
                        } else if key == "authorization" {
                            auth_ok = val == format!("Bearer {}", token);
                        }
                    }
                }
                let mut body = vec![0u8; content_length];
                let _ = reader.read_exact(&mut body);
                let (status, reason, resp_body) = if !auth_ok {
                    (401, "Unauthorized", json!({"error": "unauthorized"}))
                } else {
                    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let tool = parsed.get("tool").and_then(Value::as_str).unwrap_or("");
                    let cmd = parsed
                        .get("arguments")
                        .and_then(|a| a.get("command").or_else(|| a.get("path")))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    match (tool, cmd) {
                        ("bash", "ok") => (
                            200,
                            "OK",
                            json!({"stdout": format!("hello {token}"), "stderr": "", "exit_code": 0}),
                        ),
                        ("bash", "setup_fail") => (
                            422,
                            "Unprocessable Entity",
                            json!({
                                "error": "workspace_startup_failed",
                                "detail": format!(".agents/setup failed (exit 1): leaked={token}")
                            }),
                        ),
                        ("read", "rejected") => (
                            503,
                            "Service Unavailable",
                            json!({"error": token.as_str()}),
                        ),
                        ("bash", "big_output") => (
                            200,
                            "OK",
                            json!({
                                "stdout": format!("{}SECRET={token}END", "A".repeat(40 * 1024)),
                                "stderr": "",
                                "exit_code": 0
                            }),
                        ),
                        ("read", "paged.txt") => (
                            200,
                            "OK",
                            json!({
                                "stdout": format!(
                                    "offset={} limit={}",
                                    parsed["arguments"].get("offset").and_then(Value::as_u64).unwrap_or(0),
                                    parsed["arguments"].get("limit").and_then(Value::as_u64).unwrap_or(0)
                                ),
                                "stderr": "",
                                "exit_code": 0
                            }),
                        ),
                        ("bash", slow_cmd) if slow_cmd.starts_with("slow:") => {
                            let started = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap()
                                .as_millis();
                            thread::sleep(Duration::from_millis(250));
                            let finished = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap()
                                .as_millis();
                            (
                                200,
                                "OK",
                                json!({
                                    "stdout": format!("cmd={slow_cmd} start={started} end={finished}"),
                                    "stderr": "",
                                    "exit_code": 0
                                }),
                            )
                        }
                        _ => (
                            200,
                            "OK",
                            json!({"stdout": "default", "stderr": "", "exit_code": 0}),
                        ),
                    }
                };
                let wire = serde_json::to_vec(&resp_body).unwrap();
                let head = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    wire.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&wire);
                let _ = stream.flush();
            });
        }
    });
}

#[test]
fn stdio_sandbox_mcp_handles_tools_and_surfaces_redacted_422_detail() {
    let dir = temp_dir("stdio");
    let sock = dir.join("sandbox.sock");
    let token_path = dir.join("session.token");
    fs::write(&token_path, format!("{TEST_TOKEN}\n")).unwrap();
    start_mock_sandbox(sock.clone(), TEST_TOKEN);

    let mut child = Command::new(env!("CARGO_BIN_EXE_ap-harness-guest"))
        .args([
            "sandbox-mcp",
            "--socket",
            sock.to_str().unwrap(),
            "--token-path",
            token_path.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut rpc = |msg: Value| -> Value {
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    let init = rpc(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-11-25" }
    }));
    assert_eq!(init["result"]["protocolVersion"], "2025-11-25");

    let list = rpc(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }));
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 4);

    let ok = rpc(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "bash", "arguments": { "command": "ok" } }
    }));
    assert_eq!(ok["result"]["isError"], false);
    let ok_text = ok["result"]["content"][0]["text"].as_str().unwrap();
    assert!(ok_text.contains("hello [redacted]"));
    assert!(!ok_text.contains(TEST_TOKEN));

    let err422 = rpc(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "bash", "arguments": { "command": "setup_fail" } }
    }));
    assert_eq!(err422["result"]["isError"], true);
    let err_text = err422["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err_text.contains("HTTP 422"), "got: {err_text}");
    assert!(
        err_text.contains("workspace_startup_failed: .agents/setup failed (exit 1): leaked=[redacted]"),
        "got: {err_text}"
    );
    assert!(!err_text.contains(TEST_TOKEN));

    let err503 = rpc(json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": { "name": "read", "arguments": { "path": "rejected" } }
    }));
    assert_eq!(err503["result"]["isError"], true);
    let err503_text = err503["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err503_text.contains("HTTP 503"));
    assert!(!err503_text.contains(TEST_TOKEN));

    let leaked_arg = rpc(json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": { "name": "bash", "arguments": { "command": TEST_TOKEN } }
    }));
    assert_eq!(leaked_arg["result"]["isError"], true);
    assert!(
        leaked_arg["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("session authentication")
    );

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn http_sandbox_mcp_serves_claude_loopback_bridge() {
    let dir = temp_dir("http");
    let sock = dir.join("sandbox.sock");
    let token_path = dir.join("session.token");
    fs::write(&token_path, format!("{TEST_TOKEN}\n")).unwrap();
    start_mock_sandbox(sock.clone(), TEST_TOKEN);

    let mut child = Command::new(env!("CARGO_BIN_EXE_ap-harness-guest"))
        .args([
            "sandbox-mcp",
            "--http",
            "/secret-mcp",
            "--socket",
            sock.to_str().unwrap(),
            "--token-path",
            token_path.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut port_line = String::new();
    stdout.read_line(&mut port_line).unwrap();
    let port: u16 = port_line.trim().parse().unwrap();

    let post = |path: &str, body: Value| -> (u16, String) {
        let mut conn = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let wire = serde_json::to_vec(&body).unwrap();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            wire.len()
        );
        conn.write_all(req.as_bytes()).unwrap();
        conn.write_all(&wire).unwrap();
        let mut resp = String::new();
        conn.read_to_string(&mut resp).unwrap();
        let (head, resp_body) = resp.split_once("\r\n\r\n").unwrap();
        let code: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
        (code, resp_body.to_string())
    };

    let (code404, _) = post("/wrong", json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}));
    assert_eq!(code404, 404);

    let (code202, _) = post(
        "/secret-mcp",
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    );
    assert_eq!(code202, 202);

    let (code200, body) = post(
        "/secret-mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "bash", "arguments": { "command": "setup_fail" } }
        }),
    );
    assert_eq!(code200, 200);
    let reply: Value = serde_json::from_str(&body).unwrap();
    let text = reply["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("HTTP 422"));
    assert!(text.contains(".agents/setup failed (exit 1): leaked=[redacted]"));
    assert!(!text.contains(TEST_TOKEN));

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&dir);
}

fn parse_slow_window(reply: &Value) -> (u128, u128) {
    let text = reply["result"]["content"][0]["text"].as_str().unwrap();
    let payload: Value = serde_json::from_str(text).unwrap();
    let stdout = payload["stdout"].as_str().unwrap();
    let mut start = None;
    let mut end = None;
    for part in stdout.split_whitespace() {
        if let Some(v) = part.strip_prefix("start=") {
            start = Some(v.parse::<u128>().unwrap());
        } else if let Some(v) = part.strip_prefix("end=") {
            end = Some(v.parse::<u128>().unwrap());
        }
    }
    (start.unwrap(), end.unwrap())
}

#[test]
fn stdio_and_http_sandbox_mcp_execute_tool_calls_concurrently() {
    {
        let dir = temp_dir("stdio-parallel");
        let sock = dir.join("sandbox.sock");
        let token_path = dir.join("session.token");
        fs::write(&token_path, format!("{TEST_TOKEN}\n")).unwrap();
        start_mock_sandbox(sock.clone(), TEST_TOKEN);

        let mut child = Command::new(env!("CARGO_BIN_EXE_ap-harness-guest"))
            .args([
                "sandbox-mcp",
                "--socket",
                sock.to_str().unwrap(),
                "--token-path",
                token_path.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());

        let started = Instant::now();
        for (id, cmd) in [(10, "slow:one"), (11, "slow:two")] {
            let req = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": "bash", "arguments": { "command": cmd } }
            });
            writeln!(stdin, "{req}").unwrap();
        }
        stdin.flush().unwrap();
        drop(stdin);

        let mut replies = Vec::new();
        for _ in 0..2 {
            let mut line = String::new();
            let n = stdout.read_line(&mut line).unwrap();
            assert!(n > 0, "expected 2 JSON-RPC replies before EOF");
            replies.push(serde_json::from_str::<Value>(&line).unwrap());
        }
        let elapsed = started.elapsed();

        let status = child.wait().unwrap();
        assert!(status.success());

        let (s1, e1) = parse_slow_window(&replies[0]);
        let (s2, e2) = parse_slow_window(&replies[1]);
        assert!(
            s1.max(s2) < e1.min(e2),
            "expected stdio tool calls to overlap: ({s1}..{e1}) vs ({s2}..{e2})"
        );
        assert!(
            elapsed < Duration::from_millis(450),
            "expected concurrent stdio wall time < 450ms, got {elapsed:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    {
        let dir = temp_dir("http-parallel");
        let sock = dir.join("sandbox.sock");
        let token_path = dir.join("session.token");
        fs::write(&token_path, format!("{TEST_TOKEN}\n")).unwrap();
        start_mock_sandbox(sock.clone(), TEST_TOKEN);

        let mut child = Command::new(env!("CARGO_BIN_EXE_ap-harness-guest"))
            .args([
                "sandbox-mcp",
                "--http",
                "/secret-mcp",
                "--socket",
                sock.to_str().unwrap(),
                "--token-path",
                token_path.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut port_line = String::new();
        stdout.read_line(&mut port_line).unwrap();
        let port: u16 = port_line.trim().parse().unwrap();

        let post_slow = |id: u64, cmd: &'static str| {
            thread::spawn(move || -> Value {
                let mut conn = TcpStream::connect(("127.0.0.1", port)).unwrap();
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": "bash", "arguments": { "command": cmd } }
                });
                let wire = serde_json::to_vec(&body).unwrap();
                let req = format!(
                    "POST /secret-mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    wire.len()
                );
                conn.write_all(req.as_bytes()).unwrap();
                conn.write_all(&wire).unwrap();
                let mut resp = String::new();
                conn.read_to_string(&mut resp).unwrap();
                let (head, resp_body) = resp.split_once("\r\n\r\n").unwrap();
                let code: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
                assert_eq!(code, 200);
                serde_json::from_str(resp_body).unwrap()
            })
        };

        let started = Instant::now();
        let t1 = post_slow(20, "slow:one");
        let t2 = post_slow(21, "slow:two");
        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        let elapsed = started.elapsed();

        let (s1, e1) = parse_slow_window(&r1);
        let (s2, e2) = parse_slow_window(&r2);
        assert!(
            s1.max(s2) < e1.min(e2),
            "expected http tool calls to overlap: ({s1}..{e1}) vs ({s2}..{e2})"
        );
        assert!(
            elapsed < Duration::from_millis(450),
            "expected concurrent http wall time < 450ms, got {elapsed:?}"
        );

        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn stdio_cancelled_notification_aborts_inflight_tool_call() {
    let dir = temp_dir("stdio-cancel");
    let sock = dir.join("sandbox.sock");
    let tok = dir.join("session.token");
    fs::write(&tok, format!("{TEST_TOKEN}\n")).unwrap();
    start_mock_sandbox(sock.clone(), TEST_TOKEN);
    thread::sleep(Duration::from_millis(50));

    let mut child = Command::new(env!("CARGO_BIN_EXE_ap-harness-guest"))
        .args([
            "sandbox-mcp",
            "--socket",
            sock.to_str().unwrap(),
            "--token-path",
            tok.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let send = |stdin: &mut std::process::ChildStdin, val: Value| {
        writeln!(stdin, "{val}").unwrap();
        stdin.flush().unwrap();
    };

    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": { "name": "bash", "arguments": { "command": "slow:cancel_me" } }
        }),
    );
    thread::sleep(Duration::from_millis(30));
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": 99, "reason": "timed out" }
        }),
    );
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/call",
            "params": { "name": "bash", "arguments": { "command": "ok" } }
        }),
    );
    drop(stdin);

    let mut replies = Vec::new();
    let mut line = String::new();
    while stdout.read_line(&mut line).unwrap() > 0 {
        replies.push(serde_json::from_str::<Value>(line.trim()).unwrap());
        line.clear();
    }
    let status = child.wait().unwrap();
    assert!(status.success());

    assert!(
        replies.iter().any(|r| r["id"] == 100),
        "expected follow-up reply for id 100, got {replies:?}"
    );
    assert!(
        !replies.iter().any(|r| r["id"] == 99),
        "expected cancelled request id 99 to be aborted with no stale reply, got {replies:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sandbox_mcp_preserves_output_over_16kib_with_redaction_and_forwards_read_offset_limit() {
    let dir = temp_dir("stdio-no-16k-cap");
    let sock = dir.join("sandbox.sock");
    let token_path = dir.join("session.token");
    fs::write(&token_path, format!("{TEST_TOKEN}\n")).unwrap();
    start_mock_sandbox(sock.clone(), TEST_TOKEN);

    let mut child = Command::new(env!("CARGO_BIN_EXE_ap-harness-guest"))
        .args([
            "sandbox-mcp",
            "--socket",
            sock.to_str().unwrap(),
            "--token-path",
            token_path.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut rpc = |msg: Value| -> Value {
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    let list = rpc(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }));
    let read_tool = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "read")
        .unwrap();
    assert!(read_tool["inputSchema"]["properties"].get("offset").is_some());
    assert!(read_tool["inputSchema"]["properties"].get("limit").is_some());

    let big = rpc(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "bash", "arguments": { "command": "big_output" } }
    }));
    assert_eq!(big["result"]["isError"], false);
    let payload: Value = serde_json::from_str(big["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let big_stdout = payload["stdout"].as_str().unwrap();
    assert!(big_stdout.len() > 40 * 1024, "expected >40 KiB without 16 KiB truncation, got {} bytes", big_stdout.len());
    assert!(!big_stdout.contains("[output truncated]"));
    assert!(big_stdout.ends_with("SECRET=[redacted]END"));
    assert!(!big_stdout.contains(TEST_TOKEN));

    let paged = rpc(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "read", "arguments": { "path": "paged.txt", "offset": 25, "limit": 50 } }
    }));
    assert_eq!(paged["result"]["isError"], false, "got: {paged}");
    let paged_payload: Value = serde_json::from_str(paged["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(paged_payload["stdout"], "offset=25 limit=50");

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sandbox_mcp_reads_confined_skill_files_and_blocks_escapes() {
    let dir = temp_dir("stdio-skills");
    let sock = dir.join("sandbox.sock");
    let token_path = dir.join("session.token");
    let skills_dir = dir.join("skills");
    let outside_secret = dir.join("outside.txt");
    fs::write(&token_path, format!("{TEST_TOKEN}\n")).unwrap();
    fs::write(&outside_secret, "TOP_SECRET_HOST_FILE").unwrap();
    fs::create_dir_all(skills_dir.join("gtd-context/references")).unwrap();
    fs::write(
        skills_dir.join("gtd-context/references/profile.md"),
        "Home timezone: Asia/Tokyo\n",
    )
    .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_secret, skills_dir.join("gtd-context/escape.md")).unwrap();

    start_mock_sandbox(sock.clone(), TEST_TOKEN);

    let mut child = Command::new(env!("CARGO_BIN_EXE_ap-harness-guest"))
        .args([
            "sandbox-mcp",
            "--socket",
            sock.to_str().unwrap(),
            "--token-path",
            token_path.to_str().unwrap(),
            "--skills-dir",
            skills_dir.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut rpc = |msg: Value| -> Value {
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    let list = rpc(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }));
    let has_read_skill = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["name"] == "read_skill");
    assert!(has_read_skill, "expected read_skill tool in tools/list: {list}");

    let rel = rpc(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "read_skill", "arguments": { "path": "gtd-context/references/profile.md" } }
    }));
    assert_eq!(rel["result"]["isError"], false, "got: {rel}");
    assert!(rel["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Asia/Tokyo"));

    let abs_path = skills_dir.join("gtd-context/references/profile.md");
    let via_read = rpc(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "read", "arguments": { "path": abs_path.to_str().unwrap() } }
    }));
    assert_eq!(via_read["result"]["isError"], false, "got: {via_read}");
    assert!(via_read["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Asia/Tokyo"));

    let traversal = rpc(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "read_skill", "arguments": { "path": "../outside.txt" } }
    }));
    assert_eq!(traversal["result"]["isError"], true, "got: {traversal}");
    assert!(!traversal.to_string().contains("TOP_SECRET_HOST_FILE"));

    let symlink_escape = rpc(json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": { "name": "read_skill", "arguments": { "path": "gtd-context/escape.md" } }
    }));
    assert_eq!(symlink_escape["result"]["isError"], true, "got: {symlink_escape}");
    assert!(!symlink_escape.to_string().contains("TOP_SECRET_HOST_FILE"));

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stdio_sandbox_mcp_routes_through_mcp_gateway_without_session_token() {
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut stream = stream;
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    return;
                }
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    let n = reader.read_line(&mut line).unwrap_or(0);
                    if n == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_length];
                let _ = reader.read_exact(&mut body);
                let rpc: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let id = rpc.get("id").cloned().unwrap_or(json!(1));
                let tool = rpc["params"]["name"].as_str().unwrap_or("");
                let args = &rpc["params"]["arguments"];
                let text = match tool {
                    "exec" => json!({
                        "sandbox_id": "sbx-plugin-1",
                        "exit_code": 0,
                        "stdout": format!("ran:{}", args["command"].as_str().unwrap_or("")),
                        "stderr": ""
                    })
                    .to_string(),
                    "read_file" => json!({
                        "sandbox_id": "sbx-plugin-1",
                        "path": args["path"].as_str().unwrap_or(""),
                        "content": "file-contents-from-plugin\n",
                        "size_bytes": 26
                    })
                    .to_string(),
                    "write_file" if args.get("old_text").is_some() => json!({
                        "sandbox_id": "sbx-plugin-1",
                        "path": args["path"].as_str().unwrap_or(""),
                        "bytes_written": 12
                    })
                    .to_string(),
                    "write_file" => json!({
                        "sandbox_id": "sbx-plugin-1",
                        "path": args["path"].as_str().unwrap_or(""),
                        "status": "written"
                    })
                    .to_string(),
                    "read_tool_output" => json!({
                        "output_id": args["output_id"].as_str().unwrap_or(""),
                        "chunk": "paged-chunk-data",
                        "eof": true
                    })
                    .to_string(),
                    other => format!("unexpected tool: {other}"),
                };
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": text }]
                    }
                });
                let wire = serde_json::to_vec(&resp).unwrap();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    wire.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&wire);
                let _ = stream.flush();
            });
        }
    });

    let mcp_url = format!("http://127.0.0.1:{port}/mcp/sandbox");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ap-harness-guest"))
        .args(["sandbox-mcp", "--mcp-url", &mcp_url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut rpc = |msg: Value| -> Value {
        writeln!(stdin, "{}", serde_json::to_string(&msg).unwrap()).unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    let list = rpc(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}));
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"bash"), "missing bash: {names:?}");
    assert!(names.contains(&"read_tool_output"), "missing read_tool_output: {names:?}");

    let bash_res = rpc(json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": { "name": "bash", "arguments": { "command": "uname -a" } }
    }));
    assert_eq!(bash_res["result"]["isError"], false, "got: {bash_res}");
    assert!(bash_res["result"]["content"][0]["text"].as_str().unwrap().contains("ran:uname -a"));

    let read_res = rpc(json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": { "name": "read", "arguments": { "path": "README.md" } }
    }));
    assert_eq!(read_res["result"]["isError"], false, "got: {read_res}");
    assert_eq!(read_res["result"]["content"][0]["text"].as_str().unwrap(), "file-contents-from-plugin\n");

    let write_res = rpc(json!({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": { "name": "write", "arguments": { "path": "a.txt", "content": "hi" } }
    }));
    assert_eq!(write_res["result"]["isError"], false, "got: {write_res}");

    let edit_res = rpc(json!({
        "jsonrpc": "2.0", "id": 5, "method": "tools/call",
        "params": { "name": "edit", "arguments": { "path": "a.txt", "oldText": "hi", "newText": "bye" } }
    }));
    assert_eq!(edit_res["result"]["isError"], false, "got: {edit_res}");

    let page_res = rpc(json!({
        "jsonrpc": "2.0", "id": 6, "method": "tools/call",
        "params": { "name": "read_tool_output", "arguments": { "output_id": "out_abc123" } }
    }));
    assert_eq!(page_res["result"]["isError"], false, "got: {page_res}");
    assert!(page_res["result"]["content"][0]["text"].as_str().unwrap().contains("paged-chunk-data"));

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());

    let bad = Command::new(env!("CARGO_BIN_EXE_ap-harness-guest"))
        .args(["sandbox-mcp", "--mcp-url", "http://example.com/mcp/sandbox"])
        .output()
        .unwrap();
    assert!(!bad.status.success(), "non-loopback --mcp-url must be rejected");
}
