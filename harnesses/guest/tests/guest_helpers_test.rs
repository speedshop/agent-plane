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
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Could not find the exact text"),
        "got: {}",
        String::from_utf8_lossy(&out.stderr)
    );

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
    assert!(out.status.success(), "{:?}", out);
    let huge_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        huge_stdout.contains("[Line 1 is 256.0KB, exceeds 50.0KB limit. Use bash: sed -n '1p' huge.txt | head -c 51200]"),
        "got: {huge_stdout}"
    );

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
fn sandbox_tool_bash_executes_real_bash_with_shell_env() {
    let ws = temp_workspace("bash-shell");
    let script = r#"
set -o pipefail
! (false | true)
test -n "$BASH_VERSION"
printf '%s|%s|%s' "$SHELL" "$(echo {a,b})" "$(cat <(printf ok))"
"#;
    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "bash", "arguments": {"command": script}}),
    );
    let _ = fs::remove_dir_all(&ws);
    assert!(
        out.status.success(),
        "expected bash command to succeed, stdout={:?}, stderr={:?}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "/bin/bash|a b|ok");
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

#[test]
fn sandbox_tool_read_supports_offset_limit_and_pi_truncation_hints() {
    let ws = temp_workspace("read-pi");

    let many_lines: String = (1..=2500).map(|i| format!("line-{i:04}\n")).collect();
    fs::write(ws.join("many.txt"), &many_lines).unwrap();

    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "read", "arguments": {"path": "many.txt"}}),
    );
    assert!(out.status.success(), "{:?}", out);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.starts_with("line-0001\n"));
    assert!(text.contains("line-2000\n\n[Showing lines 1-2000 of 2501. Use offset=2001 to continue.]"), "got tail: {}", &text[text.len().saturating_sub(160)..]);

    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "read", "arguments": {"path": "many.txt", "offset": 2001, "limit": 100}}),
    );
    assert!(out.status.success(), "{:?}", out);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.starts_with("line-2001\n"));
    assert!(text.contains("line-2100\n\n[401 more lines in file. Use offset=2101 to continue.]"), "got tail: {}", &text[text.len().saturating_sub(160)..]);

    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "read", "arguments": {"path": "many.txt", "offset": 9999}}),
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Offset 9999 is beyond end of file"));

    let big_bytes: String = (1..=1000)
        .map(|i| format!("row-{i:04}-{}", "x".repeat(300)))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(big_bytes.len() > 262_144);
    fs::write(ws.join("big-bytes.txt"), &big_bytes).unwrap();

    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "read", "arguments": {"path": "big-bytes.txt"}}),
    );
    assert!(out.status.success(), "{:?}", out);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("(50.0KB limit). Use offset="), "got tail: {}", &text[text.len().saturating_sub(160)..]);

    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "read", "arguments": {"path": "big-bytes.txt", "offset": 999, "limit": 2}}),
    );
    assert!(out.status.success(), "{:?}", out);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("row-0999-"));
    assert!(text.contains("row-1000-"));

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn sandbox_tool_bash_tail_truncates_and_spills_full_output_to_tmp() {
    let ws = temp_workspace("bash-spill");

    let out = run_sandbox_tool(
        &ws,
        &json!({
            "tool": "bash",
            "arguments": {
                "command": "i=1; while [ $i -le 2500 ]; do printf 'bash-line-%04d\\n' $i; i=$((i+1)); done"
            }
        }),
    );
    assert!(out.status.success(), "{:?}", out);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("bash-line-0001\n"), "head should have been dropped");
    assert!(text.contains("bash-line-2500"), "tail should be preserved");
    assert!(text.contains("[Showing lines 501-2500 of 2500. Full output: /tmp/pi-bash-"), "got tail: {}", &text[text.len().saturating_sub(200)..]);

    let spill_path = text
        .split("Full output: ")
        .nth(1)
        .unwrap()
        .trim_end_matches(']')
        .trim();
    let full = fs::read_to_string(spill_path).unwrap();
    assert!(full.starts_with("bash-line-0001\n"));
    assert!(full.ends_with("bash-line-2500\n"));
    let _ = fs::remove_file(spill_path);

    let out = run_sandbox_tool(
        &ws,
        &json!({
            "tool": "bash",
            "arguments": {
                "command": "i=1; while [ $i -le 400 ]; do printf 'chunk-%04d-%0200d\\n' $i 0; i=$((i+1)); done"
            }
        }),
    );
    assert!(out.status.success(), "{:?}", out);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("chunk-0400-"));
    assert!(text.contains("(50.0KB limit). Full output: /tmp/pi-bash-"), "got tail: {}", &text[text.len().saturating_sub(200)..]);
    let spill_path2 = text
        .split("Full output: ")
        .nth(1)
        .unwrap()
        .trim_end_matches(']')
        .trim();
    assert!(fs::metadata(spill_path2).unwrap().len() > 80_000);
    let _ = fs::remove_file(spill_path2);

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn sandbox_tool_edit_mirrors_pi_fuzzy_matching_crlf_bom_and_unified_diff() {
    let ws = temp_workspace("edit-pi");

    let initial = "\u{feff}keep \u{201c}smart\u{201d}\r\nhello \u{2014} \u{2018}world\u{2019}   \r\nfooter\r\n";
    fs::write(ws.join("doc.txt"), initial).unwrap();

    let out = run_sandbox_tool(
        &ws,
        &json!({
            "tool": "edit",
            "arguments": {
                "path": "doc.txt",
                "oldText": "hello - 'world'",
                "newText": "hello - 'pi'\nextra"
            }
        }),
    );
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let diff = String::from_utf8_lossy(&out.stdout);
    assert!(diff.contains("--- doc.txt\n+++ doc.txt\n"), "expected unified diff header, got: {diff}");
    assert!(diff.contains("@@ "), "expected hunk header, got: {diff}");
    assert!(diff.contains("+hello - 'pi'\n+extra"), "expected added lines in diff, got: {diff}");

    let updated = fs::read_to_string(ws.join("doc.txt")).unwrap();
    assert_eq!(
        updated,
        "\u{feff}keep \u{201c}smart\u{201d}\r\nhello - 'pi'\r\nextra\r\nfooter\r\n"
    );

    fs::write(ws.join("dup.txt"), "same\nsame\n").unwrap();
    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "edit", "arguments": {"path": "dup.txt", "oldText": "same", "newText": "other"}}),
    );
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Found 2 occurrences"),
        "got: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_sandbox_tool(
        &ws,
        &json!({"tool": "edit", "arguments": {"path": "doc.txt", "oldText": "footer", "newText": "footer"}}),
    );
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("No changes made"),
        "got: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let _ = fs::remove_dir_all(&ws);
}
