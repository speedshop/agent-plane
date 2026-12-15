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
    time::{SystemTime, UNIX_EPOCH},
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
