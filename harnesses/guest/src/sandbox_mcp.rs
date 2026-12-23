use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value, json};
use std::{
    collections::HashMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UnixStream},
    sync::Mutex,
    time::timeout,
};

const DEFAULT_SANDBOX_SOCKET: &str = "/run/agent-plane/sandbox.sock";
const DEFAULT_TOKEN_PATH: &str = "/config/session.token";
const DEFAULT_SESSION_PATH: &str = "/config/session.json";
const DEFAULT_SKILLS_DIR: &str = "/config/skills";
const MAX_TOKEN_BYTES: usize = 8192;
const MAX_MESSAGE_BYTES: usize = 128 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 4096;
const MAX_SKILL_FILE_BYTES: u64 = 512 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(600);

const PROTOCOL_VERSIONS: &[&str] = &[
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
];

#[derive(Clone)]
struct McpEndpoint {
    host_port: String,
    path: String,
}

struct Config {
    socket_path: PathBuf,
    token: String,
    mcp_endpoint: Option<McpEndpoint>,
    skills_dir: Option<PathBuf>,
}

fn parse_loopback_mcp_url(raw: &str) -> Result<McpEndpoint> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .context("sandbox MCP URL must use http:// loopback")?;
    ensure!(
        !rest.contains('@') && !rest.contains('?') && !rest.contains('#'),
        "sandbox MCP URL must not contain credentials, query, or fragment"
    );
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port_str) = if let Some(after) = authority.strip_prefix('[') {
        let end = after.find(']').context("invalid IPv6 loopback host")?;
        let host = &after[..end];
        let port = after[end + 1..]
            .strip_prefix(':')
            .unwrap_or("80");
        (host, port)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h, p)
    } else {
        (authority, "80")
    };
    let is_loopback = host == "::1"
        || (host.starts_with("127.")
            && host.split('.').count() == 4
            && host.split('.').all(|oct| oct.parse::<u8>().is_ok()));
    ensure!(is_loopback, "sandbox MCP URL must target loopback (127.0.0.0/8 or ::1)");
    let port: u16 = port_str.parse().context("invalid sandbox MCP port")?;
    ensure!(port > 0, "invalid sandbox MCP port");
    let host_port = if host == "::1" {
        format!("[::1]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok(McpEndpoint {
        host_port,
        path: path.to_string(),
    })
}

fn read_session_sandbox_mcp_url(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let parsed: Value = serde_json::from_str(&raw).ok()?;
    parsed
        .get("sandbox_mcp_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

struct ToolSpec {
    required_strings: &'static [&'static str],
    optional_positive_ints: &'static [&'static str],
}

fn tool_spec(name: &str, has_skills: bool) -> Option<ToolSpec> {
    match name {
        "bash" => Some(ToolSpec {
            required_strings: &["command"],
            optional_positive_ints: &[],
        }),
        "read" => Some(ToolSpec {
            required_strings: &["path"],
            optional_positive_ints: &["offset", "limit"],
        }),
        "write" => Some(ToolSpec {
            required_strings: &["path", "content"],
            optional_positive_ints: &[],
        }),
        "edit" => Some(ToolSpec {
            required_strings: &["path", "oldText", "newText"],
            optional_positive_ints: &[],
        }),
        "read_skill" if has_skills => Some(ToolSpec {
            required_strings: &["path"],
            optional_positive_ints: &[],
        }),
        _ => None,
    }
}

fn tools_schema(config: &Config) -> Value {
    let mut tools = vec![
        json!({
            "name": "bash",
            "description": "Execute a shell command in the remote sandbox, never on the harness host. Output is tail-truncated to the last 2000 lines or 50KB (full output saved to a /tmp file when truncated).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "Shell command to execute" }
                },
                "required": ["command"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "read",
            "description": "Read a text file in the remote sandbox, never on the harness host. Output is truncated to 2000 lines or 50KB (whichever is hit first). Use offset/limit to paginate large files.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to the file to read" },
                    "offset": { "type": "integer", "minimum": 1, "description": "Line number to start reading from (1-indexed)" },
                    "limit": { "type": "integer", "minimum": 1, "description": "Maximum number of lines to read" }
                },
                "required": ["path"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "write",
            "description": "Write a file in the remote sandbox, never on the harness host.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "content": { "type": "string" }
                },
                "required": ["path", "content"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "edit",
            "description": "Edit a file in the remote sandbox using exact (or fuzzy whitespace/punctuation fallback) text replacement and return a unified diff.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "oldText": { "type": "string" },
                    "newText": { "type": "string" }
                },
                "required": ["path", "oldText", "newText"],
                "additionalProperties": false
            }
        }),
    ];
    if config.mcp_endpoint.is_some() {
        tools.push(json!({
            "name": "read_tool_output",
            "description": "Read or search a buffered oversized MCP tool output from the current session using its output_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "output_id": { "type": "string", "description": "Opaque output_id returned in a truncated tool response." },
                    "offset": { "type": "integer", "minimum": 0, "description": "Byte offset to start reading from (default 0)." },
                    "limit": { "type": "integer", "minimum": 1, "description": "Maximum bytes to return in this chunk." },
                    "query": { "type": "string", "description": "Optional case-insensitive substring filter returning matching lines." }
                },
                "required": ["output_id"]
            }
        }));
    }
    if config.skills_dir.is_some() {
        tools.push(json!({
            "name": "read_skill",
            "description": "Read a skill file (SKILL.md or references/*.md) from the template skills directory. Accepts a relative path such as 'gtd-context/references/profile.md' or an absolute path inside the skills directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative or absolute path to a file inside the template skills directory" }
                },
                "required": ["path"],
                "additionalProperties": false
            }
        }));
    }
    json!({ "tools": tools })
}

fn read_session_token(path: &Path) -> Result<String> {
    let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let trimmed = raw.strip_suffix('\n').unwrap_or(&raw);
    ensure!(
        !trimmed.is_empty()
            && trimmed.len() <= MAX_TOKEN_BYTES
            && trimmed.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'_' | b'.' | b'~' | b'+' | b'/' | b'-' | b'=')
            }),
        "Invalid sandbox session token"
    );
    Ok(trimmed.to_string())
}

fn redact(text: &str, token: &str) -> String {
    if token.is_empty() {
        text.to_string()
    } else {
        text.replace(token, "[redacted]")
    }
}

fn tool_result(text: &str, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error
    })
}

fn format_error_detail(raw_bytes: &[u8], token: &str) -> String {
    let raw = String::from_utf8_lossy(raw_bytes);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let detail = match serde_json::from_str::<Value>(trimmed) {
        Ok(Value::Object(map)) => {
            let parts: Vec<&str> = ["error", "detail"]
                .iter()
                .filter_map(|k| map.get(*k).and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            parts.join(": ")
        }
        _ => trimmed.to_string(),
    };
    if detail.is_empty() {
        String::new()
    } else {
        redact(&detail, token)
    }
}

async fn read_http_response<S>(
    stream: &mut S,
    max_body: usize,
) -> Result<(u16, Vec<u8>)>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .context("missing HTTP status")?
        .parse()
        .context("invalid HTTP status")?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut header_bytes = status_line.len();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        header_bytes += n;
        ensure!(header_bytes <= 8192, "Sandbox response headers exceed limit");
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_length = Some(val.parse().context("invalid Content-Length")?);
            } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }

    let limit = if status == 200 {
        max_body
    } else {
        MAX_ERROR_BODY_BYTES
    };
    let mut body = Vec::new();
    if chunked {
        loop {
            let mut size_line = String::new();
            let n = reader.read_line(&mut size_line).await?;
            if n == 0 {
                break;
            }
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(size_hex, 16).context("invalid chunk size")?;
            if chunk_len == 0 {
                break;
            }
            let mut chunk = vec![0u8; chunk_len];
            reader.read_exact(&mut chunk).await?;
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf).await;
            if status == 200 {
                if body.len() + chunk.len() > limit {
                    bail!("Sandbox response exceeds the size limit");
                }
                body.extend_from_slice(&chunk);
            } else if body.len() < limit {
                let keep = (limit - body.len()).min(chunk.len());
                body.extend_from_slice(&chunk[..keep]);
            }
        }
    } else if let Some(len) = content_length {
        if status == 200 && len > limit {
            bail!("Sandbox response exceeds the size limit");
        }
        let to_read = len.min(limit);
        body.resize(to_read, 0);
        if to_read > 0 {
            reader.read_exact(&mut body).await?;
        }
    } else {
        let mut buf = [0u8; 4096];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if status == 200 {
                if body.len() + n > limit {
                    bail!("Sandbox response exceeds the size limit");
                }
                body.extend_from_slice(&buf[..n]);
            } else if body.len() < limit {
                let keep = (limit - body.len()).min(n);
                body.extend_from_slice(&buf[..keep]);
            }
        }
    }
    Ok((status, body))
}

async fn post_sandbox_tool(
    config: &Config,
    name: &str,
    args: &Map<String, Value>,
) -> Result<Value, String> {
    let payload = json!({ "tool": name, "arguments": args });
    let body = serde_json::to_vec(&payload).map_err(|_| "Invalid sandbox tool arguments".to_string())?;
    if body.len() > MAX_MESSAGE_BYTES {
        return Err("Sandbox tool arguments exceed the size limit".to_string());
    }

    let exchange = async {
        let max_attempts = 4usize;
        let mut backoff_ms = 1000u64;
        for attempt in 1..=max_attempts {
            let mut stream = match UnixStream::connect(&config.socket_path).await {
                Ok(s) => s,
                Err(_) if attempt < max_attempts => {
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    backoff_ms = (backoff_ms * 2).min(4000);
                    continue;
                }
                Err(_) => return Err("Sandbox endpoint failed".to_string()),
            };
            let head = format!(
                "POST /v1/tools HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                config.token,
                body.len()
            );
            stream
                .write_all(head.as_bytes())
                .await
                .map_err(|_| "Sandbox endpoint failed".to_string())?;
            stream
                .write_all(&body)
                .await
                .map_err(|_| "Sandbox endpoint failed".to_string())?;
            stream
                .flush()
                .await
                .map_err(|_| "Sandbox endpoint failed".to_string())?;

            let (status, resp_body) = read_http_response(&mut stream, MAX_MESSAGE_BYTES)
                .await
                .map_err(|e| {
                    let msg = e.to_string();
                    if msg.contains("size limit") {
                        "Sandbox response exceeds the size limit".to_string()
                    } else {
                        "Sandbox connection failed".to_string()
                    }
                })?;

            if status == 503 && attempt < max_attempts {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(4000);
                continue;
            }

            if status != 200 {
                let detail = format_error_detail(&resp_body, &config.token);
                let msg = if detail.is_empty() {
                    format!("Sandbox endpoint rejected the request (HTTP {status})")
                } else {
                    format!("Sandbox endpoint rejected the request (HTTP {status}): {detail}")
                };
                return Err(msg);
            }

            let parsed: Value = serde_json::from_slice(&resp_body)
                .map_err(|_| "Invalid sandbox response".to_string())?;
            let obj = parsed
                .as_object()
                .ok_or_else(|| "Invalid sandbox response".to_string())?;
            let stdout = obj
                .get("stdout")
                .and_then(Value::as_str)
                .ok_or_else(|| "Invalid sandbox response".to_string())?;
            let stderr = obj
                .get("stderr")
                .and_then(Value::as_str)
                .ok_or_else(|| "Invalid sandbox response".to_string())?;
            let exit_code = obj
                .get("exit_code")
                .and_then(Value::as_i64)
                .ok_or_else(|| "Invalid sandbox response".to_string())?;

            return Ok(json!({
                "stdout": redact(stdout, &config.token),
                "stderr": redact(stderr, &config.token),
                "exit_code": exit_code
            }));
        }
        Err("Sandbox endpoint rejected the request (HTTP 503)".to_string())
    };

    timeout(REQUEST_TIMEOUT, exchange)
        .await
        .map_err(|_| "Sandbox endpoint failed".to_string())?
}

fn path_targets_skills_dir(skills_dir: &Path, raw_path: &str) -> bool {
    let p = Path::new(raw_path);
    if !p.is_absolute() {
        return false;
    }
    if p.starts_with(skills_dir) || p.starts_with(DEFAULT_SKILLS_DIR) {
        return true;
    }
    if let Ok(real_root) = fs::canonicalize(skills_dir) {
        return p.starts_with(&real_root);
    }
    false
}

fn read_confined_skill(skills_dir: &Path, raw_path: &str) -> Result<String, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("Skill path is required".to_string());
    }
    let real_root = fs::canonicalize(skills_dir)
        .map_err(|_| "Template skills directory is unavailable".to_string())?;
    let requested = Path::new(trimmed);
    let candidate = if requested.is_absolute() {
        if let Ok(rel) = requested.strip_prefix(skills_dir) {
            real_root.join(rel)
        } else if let Ok(rel) = requested.strip_prefix(&real_root) {
            real_root.join(rel)
        } else if let Ok(rel) = requested.strip_prefix(DEFAULT_SKILLS_DIR) {
            real_root.join(rel)
        } else {
            return Err("Skill path must be inside the template skills directory".to_string());
        }
    } else {
        real_root.join(requested)
    };
    let real_target = fs::canonicalize(&candidate)
        .map_err(|_| format!("Skill file not found: {trimmed}"))?;
    if !real_target.starts_with(&real_root) || real_target == real_root {
        return Err("Skill path escapes the template skills directory".to_string());
    }
    let meta = fs::metadata(&real_target)
        .map_err(|_| format!("Skill file unreadable: {trimmed}"))?;
    if !meta.is_file() {
        return Err(format!("Skill path is not a regular file: {trimmed}"));
    }
    if meta.len() > MAX_SKILL_FILE_BYTES {
        return Err("Skill file exceeds size limit".to_string());
    }
    fs::read_to_string(&real_target).map_err(|_| format!("Failed to read skill file: {trimmed}"))
}

async fn post_sandbox_mcp(
    ep: &McpEndpoint,
    name: &str,
    args: &Map<String, Value>,
) -> Value {
    let (mcp_tool, mcp_args) = match name {
        "bash" => (
            "exec",
            json!({ "command": args.get("command").and_then(Value::as_str).unwrap_or("") }),
        ),
        "read" => {
            let mut m = Map::new();
            if let Some(p) = args.get("path") {
                m.insert("path".to_string(), p.clone());
            }
            if let Some(o) = args.get("offset") {
                m.insert("offset".to_string(), o.clone());
            }
            if let Some(l) = args.get("limit") {
                m.insert("limit".to_string(), l.clone());
            }
            ("read_file", Value::Object(m))
        }
        "write" => (
            "write_file",
            json!({
                "path": args.get("path").and_then(Value::as_str).unwrap_or(""),
                "content": args.get("content").and_then(Value::as_str).unwrap_or("")
            }),
        ),
        "edit" => (
            "write_file",
            json!({
                "path": args.get("path").and_then(Value::as_str).unwrap_or(""),
                "old_text": args.get("oldText").and_then(Value::as_str).unwrap_or(""),
                "new_text": args.get("newText").and_then(Value::as_str).unwrap_or("")
            }),
        ),
        "read_tool_output" => ("read_tool_output", Value::Object(args.clone())),
        _ => return tool_result("Invalid sandbox tool or arguments", true),
    };

    let rpc = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": mcp_tool,
            "arguments": mcp_args
        }
    });
    let Ok(body) = serde_json::to_vec(&rpc) else {
        return tool_result("Invalid sandbox tool arguments", true);
    };
    if body.len() > MAX_MESSAGE_BYTES {
        return tool_result("Sandbox tool arguments exceed the size limit", true);
    }

    let exchange = async {
        let max_attempts = 4usize;
        let mut backoff_ms = 500u64;
        for attempt in 1..=max_attempts {
            let mut stream = match TcpStream::connect(&ep.host_port).await {
                Ok(s) => s,
                Err(_) if attempt < max_attempts => {
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    backoff_ms = (backoff_ms * 2).min(4000);
                    continue;
                }
                Err(_) => return Err("Sandbox MCP gateway connection failed".to_string()),
            };
            let head = format!(
                "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                ep.path,
                ep.host_port,
                body.len()
            );
            if stream.write_all(head.as_bytes()).await.is_err()
                || stream.write_all(&body).await.is_err()
                || stream.flush().await.is_err()
            {
                if attempt < max_attempts {
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    backoff_ms = (backoff_ms * 2).min(4000);
                    continue;
                }
                return Err("Sandbox MCP gateway request failed".to_string());
            }

            let (status, resp_body) = match read_http_response(&mut stream, MAX_MESSAGE_BYTES).await {
                Ok(r) => r,
                Err(_) if attempt < max_attempts => {
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    backoff_ms = (backoff_ms * 2).min(4000);
                    continue;
                }
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("size limit") {
                        return Err("Sandbox response exceeds the size limit".to_string());
                    }
                    return Err("Sandbox MCP gateway connection failed".to_string());
                }
            };

            if matches!(status, 502 | 503 | 504) && attempt < max_attempts {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(4000);
                continue;
            }
            if status != 200 {
                let detail = format_error_detail(&resp_body, "");
                let msg = if detail.is_empty() {
                    format!("Sandbox MCP gateway rejected the request (HTTP {status})")
                } else {
                    format!("Sandbox MCP gateway rejected the request (HTTP {status}): {detail}")
                };
                return Err(msg);
            }
            return Ok(resp_body);
        }
        Err("Sandbox MCP gateway unavailable".to_string())
    };

    let raw = match timeout(REQUEST_TIMEOUT, exchange).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(msg)) => return tool_result(&msg, true),
        Err(_) => return tool_result("Sandbox MCP gateway request timed out", true),
    };

    let parsed: Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(_) => {
            let text = String::from_utf8_lossy(&raw);
            let mut last_json = None;
            for line in text.lines() {
                if let Some(data) = line.strip_prefix("data:") {
                    let trimmed = data.trim();
                    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                        last_json = Some(v);
                    }
                }
            }
            match last_json {
                Some(v) => v,
                None => return tool_result("Invalid sandbox MCP response", true),
            }
        }
    };

    if let Some(err) = parsed.get("error") {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("Sandbox MCP error");
        return tool_result(msg, true);
    }

    let Some(result) = parsed.get("result") else {
        return tool_result("Invalid sandbox MCP response", true);
    };
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let text = result
        .get("content")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();

    if is_error || name == "read_tool_output" {
        return tool_result(&text, is_error);
    }

    if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&text) {
        match name {
            "bash" => {
                if let (Some(stdout), Some(stderr), Some(exit_code)) = (
                    obj.get("stdout").and_then(Value::as_str),
                    obj.get("stderr").and_then(Value::as_str),
                    obj.get("exit_code").and_then(Value::as_i64),
                ) {
                    let formatted = json!({
                        "stdout": stdout,
                        "stderr": stderr,
                        "exit_code": exit_code
                    });
                    return tool_result(&formatted.to_string(), exit_code != 0);
                }
            }
            "read" => {
                if let Some(content) = obj.get("content").and_then(Value::as_str) {
                    return tool_result(content, false);
                }
            }
            "write" | "edit" => {
                let path = obj.get("path").and_then(Value::as_str).unwrap_or("");
                if !path.is_empty() {
                    let verb = if name == "write" { "Wrote" } else { "Edited" };
                    return tool_result(&format!("{verb} {path}"), false);
                }
            }
            _ => {}
        }
    }

    tool_result(&text, is_error)
}

async fn call_tool(config: &Config, params: Option<&Value>) -> Value {
    let Some(params_obj) = params.and_then(Value::as_object) else {
        return tool_result("Invalid sandbox tool call", true);
    };
    let name = params_obj.get("name").and_then(Value::as_str);
    let args = params_obj.get("arguments").and_then(Value::as_object);
    let (Some(name), Some(args)) = (name, args) else {
        return tool_result("Invalid sandbox tool or arguments", true);
    };
    if name == "read_tool_output" {
        let Some(ep) = config.mcp_endpoint.as_ref() else {
            return tool_result("Invalid sandbox tool or arguments", true);
        };
        return post_sandbox_mcp(ep, name, args).await;
    }
    let Some(spec) = tool_spec(name, config.skills_dir.is_some()) else {
        return tool_result("Invalid sandbox tool or arguments", true);
    };
    for key in args.keys() {
        if !spec.required_strings.contains(&key.as_str())
            && !spec.optional_positive_ints.contains(&key.as_str())
        {
            return tool_result("Invalid sandbox tool or arguments", true);
        }
    }
    let mut clean_args = Map::new();
    for &k in spec.required_strings {
        let Some(val) = args.get(k).and_then(Value::as_str) else {
            return tool_result("Invalid sandbox tool or arguments", true);
        };
        if !config.token.is_empty() && val.contains(&config.token) {
            return tool_result("Sandbox tool arguments contain session authentication", true);
        }
        clean_args.insert(k.to_string(), Value::String(val.to_string()));
    }
    for &k in spec.optional_positive_ints {
        match args.get(k) {
            None | Some(Value::Null) => {}
            Some(v) => {
                let Some(n) = v.as_u64().filter(|&n| n >= 1) else {
                    return tool_result("Invalid sandbox tool or arguments", true);
                };
                clean_args.insert(k.to_string(), Value::from(n));
            }
        }
    }

    if name == "read_skill" {
        let Some(skills_dir) = config.skills_dir.as_deref() else {
            return tool_result("Template skills directory is unavailable", true);
        };
        let path = clean_args.get("path").and_then(Value::as_str).unwrap_or("");
        return match read_confined_skill(skills_dir, path) {
            Ok(text) => tool_result(&text, false),
            Err(message) => tool_result(&message, true),
        };
    }

    if name == "read"
        && let Some(skills_dir) = config.skills_dir.as_deref()
        && let Some(path) = clean_args.get("path").and_then(Value::as_str)
        && path_targets_skills_dir(skills_dir, path)
    {
        return match read_confined_skill(skills_dir, path) {
            Ok(text) => tool_result(&text, false),
            Err(message) => tool_result(&message, true),
        };
    }

    if let Some(ep) = config.mcp_endpoint.as_ref() {
        return post_sandbox_mcp(ep, name, &clean_args).await;
    }

    match post_sandbox_tool(config, name, &clean_args).await {
        Ok(result) => {
            let is_err = result.get("exit_code").and_then(Value::as_i64).unwrap_or(1) != 0;
            tool_result(&result.to_string(), is_err)
        }
        Err(message) => tool_result(&message, true),
    }
}

async fn handle_message(config: &Config, message: &Value) -> Option<Value> {
    let obj = message.as_object()?;
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return None;
    }
    let id = obj.get("id").cloned();
    let is_notification = matches!(id, None | Some(Value::Null));
    let method = obj.get("method").and_then(Value::as_str).unwrap_or("");
    let params = obj.get("params");

    match method {
        "initialize" => {
            let requested = params
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let version = if PROTOCOL_VERSIONS.contains(&requested) {
                requested
            } else {
                "2025-11-25"
            };
            if is_notification {
                return None;
            }
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": version,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "agent-plane-sandbox", "version": "1" }
                }
            }))
        }
        "notifications/initialized" | "notifications/cancelled" => None,
        "ping" => {
            if is_notification {
                None
            } else {
                Some(json!({ "jsonrpc": "2.0", "id": id, "result": {} }))
            }
        }
        "tools/list" => {
            if is_notification {
                None
            } else {
                Some(json!({ "jsonrpc": "2.0", "id": id, "result": tools_schema(config) }))
            }
        }
        "tools/call" => {
            let result = call_tool(config, params).await;
            if is_notification {
                None
            } else {
                Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
            }
        }
        _ => {
            if is_notification {
                None
            } else {
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": format!("Method not found: {method}") }
                }))
            }
        }
    }
}

async fn run_stdio(config: Config) -> Result<ExitCode> {
    let config = Arc::new(config);
    let stdout = Arc::new(Mutex::new(tokio::io::stdout()));
    let inflight: Arc<Mutex<HashMap<String, tokio::task::AbortHandle>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut reader = BufReader::new(tokio::io::stdin());
    let mut handles = Vec::new();
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(message) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if message.get("method").and_then(Value::as_str) == Some("notifications/cancelled") {
            if let Some(req_id) = message.get("params").and_then(|p| p.get("requestId"))
                && !req_id.is_null()
                && let Some(handle) = inflight.lock().await.remove(&req_id.to_string())
            {
                handle.abort();
            }
            continue;
        }
        if handles.len() >= 64 {
            handles.retain(|h: &tokio::task::JoinHandle<()>| !h.is_finished());
        }
        let req_key = message
            .get("id")
            .filter(|id| !id.is_null())
            .map(Value::to_string);
        let cfg = config.clone();
        let out = stdout.clone();
        let inflight_ref = inflight.clone();
        let req_key_clone = req_key.clone();
        let join = tokio::spawn(async move {
            let reply = handle_message(&cfg, &message).await;
            if let Some(key) = req_key_clone {
                inflight_ref.lock().await.remove(&key);
            }
            if let Some(reply) = reply {
                let mut wire = reply.to_string();
                wire.push('\n');
                let mut guard = out.lock().await;
                if guard.write_all(wire.as_bytes()).await.is_ok() {
                    let _ = guard.flush().await;
                }
            }
        });
        if let Some(key) = req_key {
            inflight.lock().await.insert(key, join.abort_handle());
        }
        handles.push(join);
    }

    for handle in handles {
        let _ = handle.await;
    }
    Ok(ExitCode::SUCCESS)
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: Option<&[u8]>,
) -> io::Result<()> {
    let bytes = body.unwrap_or(&[]);
    let content_type = if body.is_some() {
        "Content-Type: application/json\r\n"
    } else {
        ""
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n{content_type}Content-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(head.as_bytes()).await?;
    if !bytes.is_empty() {
        stream.write_all(bytes).await?;
    }
    stream.flush().await
}

async fn handle_http_client(mut stream: TcpStream, config: &Config, expected_path: &str) {
    let mut reader = BufReader::new(&mut stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
        return;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.unwrap_or(0);
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
            && let Ok(parsed) = v.trim().parse::<usize>()
        {
            content_length = parsed;
        }
    }

    if path != expected_path {
        let _ = write_http_response(&mut stream, 404, "Not Found", None).await;
        return;
    }
    if method != "POST" {
        let _ = write_http_response(&mut stream, 405, "Method Not Allowed", None).await;
        return;
    }
    if content_length > MAX_MESSAGE_BYTES {
        let _ = write_http_response(&mut stream, 413, "Payload Too Large", None).await;
        return;
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 && reader.read_exact(&mut body).await.is_err() {
        let _ = write_http_response(&mut stream, 400, "Bad Request", None).await;
        return;
    }

    let Ok(message) = serde_json::from_slice::<Value>(&body) else {
        let _ = write_http_response(&mut stream, 400, "Bad Request", None).await;
        return;
    };

    match handle_message(config, &message).await {
        Some(reply) => {
            let wire = serde_json::to_vec(&reply).unwrap_or_default();
            let _ = write_http_response(&mut stream, 200, "OK", Some(&wire)).await;
        }
        None => {
            let _ = write_http_response(&mut stream, 202, "Accepted", None).await;
        }
    }
}

async fn run_http(config: Config, path: String) -> Result<ExitCode> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    println!("{port}");
    io::stdout().flush()?;

    let config = std::sync::Arc::new(config);
    let path = std::sync::Arc::new(path);
    loop {
        let (stream, _) = listener.accept().await?;
        let cfg = config.clone();
        let expected = path.clone();
        tokio::spawn(async move {
            handle_http_client(stream, &cfg, &expected).await;
        });
    }
}

pub fn run(args: &[&str]) -> Result<ExitCode> {
    let mut socket_path = PathBuf::from(DEFAULT_SANDBOX_SOCKET);
    let mut explicit_socket = false;
    let mut token_path = PathBuf::from(DEFAULT_TOKEN_PATH);
    let mut mcp_url: Option<String> = None;
    let mut skills_dir: Option<PathBuf> = None;
    let mut http_path: Option<String> = None;
    let mut parent_pid: Option<u32> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--socket" => {
                i += 1;
                ensure!(i < args.len(), "missing --socket value");
                socket_path = PathBuf::from(args[i]);
                explicit_socket = true;
            }
            "--token-path" => {
                i += 1;
                ensure!(i < args.len(), "missing --token-path value");
                token_path = PathBuf::from(args[i]);
            }
            "--mcp-url" => {
                i += 1;
                ensure!(i < args.len(), "missing --mcp-url value");
                mcp_url = Some(args[i].to_string());
            }
            "--skills-dir" => {
                i += 1;
                ensure!(i < args.len(), "missing --skills-dir value");
                skills_dir = Some(PathBuf::from(args[i]));
            }
            "--http" => {
                i += 1;
                ensure!(i < args.len(), "missing --http path");
                ensure!(args[i].starts_with('/'), "--http path must start with /");
                http_path = Some(args[i].to_string());
            }
            "--parent-pid" => {
                i += 1;
                ensure!(i < args.len(), "missing --parent-pid value");
                parent_pid = Some(args[i].parse().context("invalid --parent-pid value")?);
            }
            other => bail!("unknown sandbox-mcp argument: {other}"),
        }
        i += 1;
    }

    if mcp_url.is_none() && !explicit_socket {
        mcp_url = read_session_sandbox_mcp_url(Path::new(DEFAULT_SESSION_PATH));
    }

    let mcp_endpoint = match mcp_url.as_deref() {
        Some(raw) => Some(parse_loopback_mcp_url(raw)?),
        None => None,
    };

    if skills_dir.is_none() {
        let default_dir = PathBuf::from(DEFAULT_SKILLS_DIR);
        if default_dir.is_dir() {
            skills_dir = Some(default_dir);
        }
    }

    if let Some(pid) = parent_pid {
        crate::confine::set_pdeathsig(pid)?;
    }

    let token = if mcp_endpoint.is_some() {
        String::new()
    } else {
        read_session_token(&token_path)?
    };
    let config = Config {
        socket_path,
        token,
        mcp_endpoint,
        skills_dir,
    };

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async move {
            if let Some(path) = http_path {
                run_http(config, path).await
            } else {
                run_stdio(config).await
            }
        })
}
