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

fn spawn_mock_mcp_server(tools: &[&str]) -> (String, thread::JoinHandle<(String, String)>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}/mcp/sentry", listener.local_addr().unwrap());
    let tool_entries: Vec<Value> = tools
        .iter()
        .map(|name| json!({ "name": name, "description": format!("Tool {name}") }))
        .collect();
    let response_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": { "tools": tool_entries }
    })
    .to_string();

    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for MCP tools/list request"
                    );
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("accept failed: {err}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let (auth_header, body) = read_http_post(&mut stream);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
            response_body.len()
        );
        stream.write_all(response.as_bytes()).unwrap();
        stream.flush().unwrap();
        (auth_header, body)
    });

    (url, handle)
}

fn read_http_post(stream: &mut TcpStream) -> (String, String) {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    reader.read_line(&mut request_line).unwrap();

    let mut auth = String::new();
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
                auth = value.trim().to_owned();
            } else if name.eq_ignore_ascii_case("content-length") {
                content_len = value.trim().parse().unwrap_or(0);
            }
        }
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).unwrap();
    }
    (auth, String::from_utf8(body).unwrap())
}

#[test]
fn doctor_passes_on_valid_catalog_and_live_mcp_tools() {
    let catalog = tempfile::tempdir().unwrap();
    write_file(
        &catalog.path().join("routes.yml"),
        "claude-code:\n  provider: claude-code\n  inference_provider: anthropic\n  inference_policies: [usa-no-train]\n",
    );
    write_file(
        &catalog.path().join("projects.yml"),
        "default_template: web-dev\nprojects:\n  - name: acme/web-app\n    default_template: web-dev\n",
    );
    write_file(
        &catalog.path().join("templates/web-dev.yml"),
        r#"name: web-dev
harnesses: [claude]
grants:
  inference:
    routes: [claude-code]
    default: {model: claude-opus-5-5}
    policy: usa-no-train
  env:
    GH_TOKEN:
      connection: acme-github
      repositories: [acme/web-app]
      permissions:
        contents: write
        pull_requests: write
  mcp:
    sentry:
      connection: acme-sentry
      granted: [list_issues, get_issue]
      requestable: [resolve_issue]
"#,
    );

    let (mcp_url, server) =
        spawn_mock_mcp_server(&["list_issues", "get_issue", "resolve_issue", "extra_tool"]);

    let output = run_ap(&[
        "doctor",
        "--catalog",
        catalog.path().to_str().unwrap(),
        "--mcp-url",
        &mcp_url,
        "--mcp-token",
        "ap_mcp_doctor_live_token",
    ]);

    let (auth, body) = server.join().unwrap();
    assert_eq!(auth, "Bearer ap_mcp_doctor_live_token");
    assert!(body.contains("\"tools/list\""), "unexpected MCP body: {body}");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected doctor to pass, stdout={stdout}, stderr={stderr}"
    );
    assert!(stdout.contains("Doctor OK"), "stdout={stdout}");
    assert!(stdout.contains("4 live MCP tools"), "stdout={stdout}");
}

#[test]
fn doctor_fails_when_template_tool_missing_from_live_mcp_server() {
    let catalog = tempfile::tempdir().unwrap();
    write_file(
        &catalog.path().join("templates/triage.yml"),
        r#"name: triage
harnesses: [claude]
grants:
  inference:
    routes: [claude-code]
    default: {model: claude-opus-5-5}
    policy: unrestricted
  mcp:
    sentry:
      connection: acme-sentry
      granted: [list_issues, nonexistent_drifted_tool]
"#,
    );

    let (mcp_url, server) = spawn_mock_mcp_server(&["list_issues", "get_issue"]);

    let output = run_ap(&[
        "doctor",
        "--catalog",
        catalog.path().to_str().unwrap(),
        "--mcp-url",
        &mcp_url,
    ]);
    let _ = server.join().unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !output.status.success(),
        "expected doctor to fail on unknown MCP tool, stdout={stdout}"
    );
    assert!(
        stdout.contains("nonexistent_drifted_tool"),
        "expected missing tool name in output, stdout={stdout}"
    );
}

#[test]
fn doctor_flags_unscoped_static_tokens_and_invalid_catalog_references() {
    let catalog = tempfile::tempdir().unwrap();
    write_file(
        &catalog.path().join("projects.yml"),
        "default_template: missing-template\nprojects:\n  - name: acme/web-app\n    default_template: missing-template\n",
    );
    write_file(
        &catalog.path().join("templates/unsafe.yml"),
        r#"name: unsafe
grants:
  env:
    PERSONAL_TOKEN:
      connection: raw-pat
      kind: static_token
"#,
    );

    let output = run_ap(&["doctor", "--catalog", catalog.path().to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !output.status.success(),
        "expected doctor to fail on unscoped static token and broken reference, stdout={stdout}"
    );
    assert!(
        stdout.contains("unscoped static token"),
        "expected unscoped static token error, stdout={stdout}"
    );
    assert!(
        stdout.contains("missing-template"),
        "expected broken template reference error, stdout={stdout}"
    );
}

#[test]
fn credential_plan_prints_minimal_github_permissions_and_mcp_allowlist() {
    let catalog = tempfile::tempdir().unwrap();
    write_file(
        &catalog.path().join("templates/web-dev.yml"),
        r#"name: web-dev
harnesses: [claude]
grants:
  inference:
    routes: [claude-code]
    default: {model: claude-opus-5-5}
    policy: usa-no-train
  env:
    GH_TOKEN:
      connection: acme-github
      repositories: [acme/web-app]
      permissions:
        contents: write
        pull_requests: write
  mcp:
    sentry:
      connection: acme-sentry
      granted: [list_issues, get_issue]
      requestable: [resolve_issue]
"#,
    );

    let json_out = run_ap(&[
        "credential",
        "plan",
        "web-dev",
        "--catalog",
        catalog.path().to_str().unwrap(),
    ]);
    assert!(
        json_out.status.success(),
        "credential plan failed: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let plan: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(plan["template"], "web-dev");
    assert_eq!(plan["providers"]["github"]["connections"], json!(["acme-github"]));
    assert_eq!(plan["providers"]["github"]["repositories"], json!(["acme/web-app"]));
    assert_eq!(plan["providers"]["github"]["permissions"]["contents"], "write");
    assert_eq!(plan["providers"]["github"]["permissions"]["pull_requests"], "write");
    assert_eq!(plan["mcp"]["sentry"]["connection"], "acme-sentry");
    assert_eq!(plan["mcp"]["sentry"]["granted"], json!(["list_issues", "get_issue"]));
    assert_eq!(plan["mcp"]["sentry"]["requestable"], json!(["resolve_issue"]));

    let yaml_out = run_ap(&[
        "credential",
        "plan",
        "web-dev",
        "--catalog",
        catalog.path().to_str().unwrap(),
        "--format",
        "yaml",
    ]);
    assert!(yaml_out.status.success());
    let yaml_text = String::from_utf8(yaml_out.stdout).unwrap();
    assert!(yaml_text.contains("template: web-dev"), "yaml={yaml_text}");
    assert!(yaml_text.contains("pull_requests: write"), "yaml={yaml_text}");
    assert!(yaml_text.contains("list_issues"), "yaml={yaml_text}");
}

#[test]
fn credential_plan_supports_catalog_list_grant_format() {
    let catalog = tempfile::tempdir().unwrap();
    write_file(
        &catalog.path().join("templates/acme.yml"),
        r#"name: acme
repositories:
  - url: https://github.com/acme/web.git
    path: /work/web
grants:
  - capability: github
    resources: [acme/web]
    actions: [read, comment, open_pr]
  - capability: sentry
    resources: [acme]
    actions: [read]
sandbox_grants:
  - capability: git
    resources: [acme/web]
    actions: [fetch, push_branch]
"#,
    );

    let out = run_ap(&[
        "credential",
        "plan",
        "acme",
        "--catalog",
        catalog.path().to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "credential plan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(plan["template"], "acme");
    assert_eq!(
        plan["providers"]["github"]["repositories"],
        json!(["acme/web"])
    );
    assert_eq!(plan["providers"]["github"]["permissions"]["contents"], "write");
    assert_eq!(
        plan["providers"]["github"]["permissions"]["pull_requests"],
        "write"
    );
    assert_eq!(plan["providers"]["github"]["permissions"]["issues"], "write");
    assert_eq!(plan["mcp"]["sentry"]["granted"], json!(["read_*"]));
}

#[test]
fn doctor_fails_on_empty_dir_without_client_json_instead_of_false_ok() {
    let empty_dir = tempfile::tempdir().unwrap();
    let empty_home = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ap"))
        .current_dir(empty_dir.path())
        .args(["--home", empty_home.path().to_str().unwrap(), "doctor"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "doctor must not report OK when zero catalog items and zero remote checks ran; stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("no catalog files found"), "stdout: {stdout}");
}

#[test]
fn doctor_flags_invalid_dispatcher_url_in_client_json() {
    use std::os::unix::fs::PermissionsExt;
    let empty_dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let client_json = json!({
        "dispatcher_url": "http://100.69.122.122:4040",
        "broker_id": "homelab-broker",
        "project": "scratch",
        "compartment": "personal",
        "repository": "scratch",
        "policy_revision": "HEAD"
    });
    fs::write(home.path().join("client.json"), client_json.to_string()).unwrap();
    fs::set_permissions(home.path().join("client.json"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(home.path().join("operator.token"), "a".repeat(64)).unwrap();
    fs::set_permissions(home.path().join("operator.token"), fs::Permissions::from_mode(0o600)).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_ap"))
        .current_dir(empty_dir.path())
        .args(["--home", home.path().to_str().unwrap(), "doctor"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "doctor must fail when client.json has non-HTTPS non-loopback dispatcher_url"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("dispatcher_url must be an HTTPS or literal loopback HTTP origin"),
        "stdout: {stdout}"
    );
}

#[test]
fn session_singular_alias_supports_list_and_broker_commands_use_broker_dispatcher_token() {
    use std::os::unix::fs::PermissionsExt;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");

    let expected_broker_tok = "b".repeat(64);
    let expected_op_tok = "o".repeat(64);

    let home = tempfile::tempdir().unwrap();
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let client_json = json!({
        "dispatcher_url": origin,
        "broker_url": origin,
        "broker_id": "homelab-broker",
        "project": "scratch",
        "compartment": "personal",
        "repository": "scratch",
        "policy_revision": "HEAD"
    });
    fs::write(home.path().join("client.json"), client_json.to_string()).unwrap();
    fs::set_permissions(home.path().join("client.json"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(home.path().join("operator.token"), &expected_op_tok).unwrap();
    fs::set_permissions(home.path().join("operator.token"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(home.path().join("broker-dispatcher.token"), &expected_broker_tok).unwrap();
    fs::set_permissions(home.path().join("broker-dispatcher.token"), fs::Permissions::from_mode(0o600)).unwrap();

    let handle = thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            let mut auth = String::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("authorization")
                {
                    auth = v.trim().to_owned();
                }
            }
            let body = if req_line.contains("/v1/routes") {
                r#"{"routes":[]}"#
            } else {
                r#"{"sessions":[{"session_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","harness_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","status":"starting","harness":"pi","interface":"rpc","model_id":"gemini-4-neon","sandbox_id":null,"resume_from":null,"workspace_seconds":3600,"project":"scratch","state":"finished"}],"next_after":null}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
            seen.push((req_line, auth));
        }
        seen
    });

    let out_sessions = run_ap(&["--home", home.path().to_str().unwrap(), "session", "list"]);
    assert!(
        out_sessions.status.success(),
        "ap session list failed: {}",
        String::from_utf8_lossy(&out_sessions.stderr)
    );

    let out_routes = run_ap(&["--home", home.path().to_str().unwrap(), "route", "list"]);
    assert!(
        out_routes.status.success(),
        "ap route list failed: {}",
        String::from_utf8_lossy(&out_routes.stderr)
    );

    let seen = handle.join().unwrap();
    assert!(seen[0].0.starts_with("GET /v1/sessions"), "req0: {}", seen[0].0);
    assert_eq!(seen[0].1, format!("Bearer {expected_op_tok}"));
    assert!(seen[1].0.starts_with("GET /v1/routes"), "req1: {}", seen[1].0);
    assert_eq!(seen[1].1, format!("Bearer {expected_broker_tok}"));
}

#[test]
fn doctor_probes_remote_projects_routes_and_credentials_for_client_home() {
    use std::os::unix::fs::PermissionsExt;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");

    let empty_dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let client_json = json!({
        "dispatcher_url": origin,
        "broker_url": origin,
        "broker_id": "homelab-broker",
        "project": "scratch",
        "compartment": "personal",
        "repository": "scratch",
        "policy_revision": "HEAD"
    });
    fs::write(home.path().join("client.json"), client_json.to_string()).unwrap();
    fs::set_permissions(home.path().join("client.json"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(home.path().join("operator.token"), "o".repeat(64)).unwrap();
    fs::set_permissions(home.path().join("operator.token"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(home.path().join("broker-dispatcher.token"), "b".repeat(64)).unwrap();
    fs::set_permissions(
        home.path().join("broker-dispatcher.token"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_srv = stop.clone();
    listener.set_nonblocking(true).unwrap();
    let handle = thread::spawn(move || {
        while !stop_srv.load(std::sync::atomic::Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        reader.read_line(&mut line).unwrap();
                        if line.trim().is_empty() {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    if content_len > 0 {
                        let mut buf = vec![0u8; content_len];
                        let _ = std::io::Read::read_exact(&mut reader, &mut buf);
                    }
                    let body = if req_line.contains("GET /health") {
                        r#"{"ok":true}"#
                    } else if req_line.contains("GET /v1/projects") {
                        r#"{"projects":[{"name":"scratch","default_template":"personal-default"},{"name":"agent-plane","default_template":"ruby-dev"}]}"#
                    } else if req_line.contains("GET /v1/routes") {
                        r#"{"routes":[{"name":"claude-code","billing":"subscription","provider":"anthropic","priority":100,"inference_policies":["default"],"allowed_harnesses":["claude-code"]},{"name":"agy","billing":"subscription","provider":"google","priority":100,"inference_policies":["default"],"allowed_harnesses":["agy"]}]}"#
                    } else if req_line.contains("POST /v1/credentials/introspect") {
                        r#"{"checked":2,"healthy":true,"credentials":[{"name":"default-github","provider":"github","kind":"static_token","status":"ok","expired":false,"missing_scopes":[],"over_privileged_scopes":[],"introspection_checked":false,"introspection_error":null,"findings":[]},{"name":"personal-todoist","provider":"todoist","kind":"static_token","status":"ok","expired":false,"missing_scopes":[],"over_privileged_scopes":[],"introspection_checked":false,"introspection_error":null,"findings":[]}]}"#
                    } else {
                        r#"{"error":"not_found"}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let out = Command::new(env!("CARGO_BIN_EXE_ap"))
        .current_dir(empty_dir.path())
        .args(["--home", home.path().to_str().unwrap(), "doctor", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = handle.join();

    assert!(
        out.status.success(),
        "doctor failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["projects_checked"], 2, "report={report}");
    assert_eq!(report["templates_checked"], 2, "report={report}");
    assert_eq!(report["routes_checked"], 2, "report={report}");
    assert_eq!(report["credentials_checked"], 2, "report={report}");
}

#[test]
fn doctor_fails_loudly_when_broker_reports_expired_route_oauth_token() {
    use std::os::unix::fs::PermissionsExt;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");

    let empty_dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let client_json = json!({
        "dispatcher_url": origin,
        "broker_url": origin,
        "broker_id": "homelab-broker",
        "project": "scratch",
        "compartment": "personal",
        "repository": "scratch",
        "policy_revision": "HEAD"
    });
    fs::write(home.path().join("client.json"), client_json.to_string()).unwrap();
    fs::set_permissions(home.path().join("client.json"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(home.path().join("operator.token"), "o".repeat(64)).unwrap();
    fs::set_permissions(home.path().join("operator.token"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(home.path().join("broker-dispatcher.token"), "b".repeat(64)).unwrap();
    fs::set_permissions(
        home.path().join("broker-dispatcher.token"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_srv = stop.clone();
    listener.set_nonblocking(true).unwrap();
    let handle = thread::spawn(move || {
        while !stop_srv.load(std::sync::atomic::Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        reader.read_line(&mut line).unwrap();
                        if line.trim().is_empty() {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    if content_len > 0 {
                        let mut buf = vec![0u8; content_len];
                        let _ = std::io::Read::read_exact(&mut reader, &mut buf);
                    }
                    let body = if req_line.contains("GET /health") {
                        r#"{"ok":true}"#
                    } else if req_line.contains("GET /v1/projects") {
                        r#"{"projects":[{"name":"scratch","default_template":"personal-default"}]}"#
                    } else if req_line.contains("GET /v1/routes") {
                        r#"{"routes":[{"name":"chatgpt","billing":"subscription","provider":"openai"}]}"#
                    } else if req_line.contains("POST /v1/credentials/introspect") {
                        r#"{"checked":1,"healthy":false,"credentials":[{"name":"route:chatgpt","provider":"openai","kind":"route_oauth","status":"issue","expired":true,"missing_scopes":[],"over_privileged_scopes":[],"introspection_checked":true,"introspection_error":null,"findings":["route 'chatgpt' OAuth token is expired (no refresh token configured)"]}]}"#
                    } else {
                        r#"{"error":"not_found"}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let out = Command::new(env!("CARGO_BIN_EXE_ap"))
        .current_dir(empty_dir.path())
        .args(["--home", home.path().to_str().unwrap(), "doctor"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = handle.join();

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success(),
        "doctor must fail when route OAuth token is expired; stdout={stdout}"
    );
    assert!(
        stdout.contains("route 'chatgpt' OAuth token is expired"),
        "expected clear route finding in doctor output; stdout={stdout}"
    );
}

#[test]
fn doctor_discovers_catalog_in_initialized_daemon_home() {
    let empty_dir = tempfile::tempdir().unwrap();
    let home_parent = tempfile::tempdir().unwrap();
    let home = home_parent.path().join("local-home");

    let init_out = Command::new(env!("CARGO_BIN_EXE_ap"))
        .args([
            "--home",
            home.to_str().unwrap(),
            "init",
            "--skip-download",
            "--no-register",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "ap init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let out = Command::new(env!("CARGO_BIN_EXE_ap"))
        .current_dir(empty_dir.path())
        .args(["--home", home.to_str().unwrap(), "doctor"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "ap --home <initialized> doctor should inspect <home>/catalog and pass when daemon is stopped; stdout={stdout}, stderr={stderr}"
    );
    assert!(
        stdout.contains("Checked 1 templates, 1 projects, 0 routes"),
        "expected starter catalog to be checked; stdout={stdout}"
    );
    assert!(stdout.contains("Doctor OK"), "stdout={stdout}");
}
