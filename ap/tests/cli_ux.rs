#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use serde_json::json;
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    thread,
};
use tempfile::TempDir;

fn ap() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ap"))
}

#[test]
fn bare_ap_prints_grouped_help_and_exits_zero_without_agent_plane_file() {
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("home");
    let output = ap()
        .current_dir(dir.path())
        .args(["--home", home.to_str().unwrap()])
        .env_remove("AP_FORCE_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .output()
        .unwrap();

    assert!(output.status.success(), "bare `ap` should exit 0");
    assert!(output.stderr.is_empty(), "bare `ap` should not write stderr");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Agent Plane CLI"), "{stdout}");
    assert!(stdout.contains("Launch a session"), "{stdout}");
    assert!(stdout.contains("Sessions"), "{stdout}");
    assert!(stdout.contains("Workspaces & Previews"), "{stdout}");
    assert!(stdout.contains("Admin & Catalog"), "{stdout}");
    assert!(stdout.contains("Appliance & Host"), "{stdout}");
    assert!(stdout.contains("ap init"), "{stdout}");
    assert!(!stdout.contains("Error:"), "{stdout}");
    assert!(
        !stdout.contains("AllowStreamLocalForwarding"),
        "top-level help should not dump Nomad/SSH prose"
    );
    assert!(
        !stdout.contains('\x1b'),
        "non-TTY help should not emit ANSI escapes"
    );
}

#[test]
fn per_subcommand_help_version_completions_and_typo_suggestions() {
    for sub in [
        &["deploy", "--help"][..],
        &["install", "--help"][..],
        &["sessions", "--help"][..],
        &["route", "add", "--help"][..],
        &["credential", "login", "--help"][..],
        &["claude", "--help"][..],
    ] {
        let out = ap().args(sub).output().unwrap();
        assert!(out.status.success(), "`ap {}` failed", sub.join(" "));
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.contains("Usage: ap"), "{stdout}");
    }

    let version = ap().arg("--version").output().unwrap();
    assert!(version.status.success());
    let v_str = String::from_utf8(version.stdout).unwrap();
    assert!(v_str.starts_with("ap "), "{v_str}");

    let comp = ap().args(["completions", "zsh"]).output().unwrap();
    assert!(comp.status.success());
    let comp_str = String::from_utf8(comp.stdout).unwrap();
    assert!(comp_str.contains("#compdef ap"), "{comp_str}");

    let typo = ap().arg(concat!("ses", "ions")).output().unwrap();
    assert_eq!(typo.status.code(), Some(1));
    let stderr = String::from_utf8(typo.stderr).unwrap();
    assert!(stderr.contains("sessions"), "{stderr}");
}

#[test]
fn missing_home_errors_hide_os_noise_and_show_actionable_hint() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("does-not-exist");

    let status = ap()
        .args(["--home", missing.to_str().unwrap(), "status"])
        .env_remove("AP_DEBUG")
        .output()
        .unwrap();
    assert_eq!(status.status.code(), Some(1));
    let stderr = String::from_utf8(status.stderr).unwrap();
    assert!(stderr.contains("error:"), "{stderr}");
    assert!(stderr.contains("hint:"), "{stderr}");
    assert!(stderr.contains("ap init"), "{stderr}");
    assert!(
        !stderr.contains("os error 2"),
        "default error should suppress os error 2 noise: {stderr}"
    );

    let verbose = ap()
        .args(["--home", missing.to_str().unwrap(), "--verbose", "status"])
        .output()
        .unwrap();
    assert_eq!(verbose.status.code(), Some(1));
    let v_stderr = String::from_utf8(verbose.stderr).unwrap();
    assert!(
        v_stderr.contains("os error 2") || v_stderr.contains("No such file"),
        "verbose error should include full cause chain: {v_stderr}"
    );
}

fn setup_mock_client_home(base: &Path, server_url: &str) {
    fs::create_dir_all(base).unwrap();
    fs::set_permissions(base, fs::Permissions::from_mode(0o700)).unwrap();
    let config = json!({
        "dispatcher_url": server_url,
        "broker_id": "lab-broker",
        "project": "demo",
        "compartment": "dev",
        "policy_revision": "rev-1",
        "repository": "speedshop/agent-plane"
    });
    fs::write(base.join("client.json"), config.to_string()).unwrap();
    fs::set_permissions(base.join("client.json"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(
        base.join("operator.token"),
        "test-operator-token-for-cli-ux-integration-tests\n",
    )
    .unwrap();
    fs::set_permissions(
        base.join("operator.token"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
}

fn spawn_one_shot_json_server(body: String) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    return;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => return,
            }
        }
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn route_list_and_credential_list_aliases_render_styled_tables_and_respect_no_color() {
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("ap-home");

    // 1. `ap route list` with AP_FORCE_COLOR=1 renders styled table
    let routes_body = json!({
        "routes": [{
            "name": "anthropic-direct",
            "provider": "anthropic",
            "billing": "api_key",
            "priority": 10,
            "inference_policies": ["default"],
            "allowed_harnesses": []
        }]
    })
    .to_string();
    let (url, server) = spawn_one_shot_json_server(routes_body);
    setup_mock_client_home(&home, &url);

    let pretty = ap()
        .args(["--home", home.to_str().unwrap(), "route", "list"])
        .env("AP_FORCE_COLOR", "1")
        .env_remove("NO_COLOR")
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(
        pretty.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&pretty.stderr)
    );
    let stdout = String::from_utf8(pretty.stdout).unwrap();
    assert!(stdout.contains("NAME"), "{stdout}");
    assert!(stdout.contains("anthropic-direct"), "{stdout}");
    assert!(stdout.contains('\x1b'), "expected ANSI styling: {stdout}");

    // 2. `ap credential list` with NO_COLOR=1 suppresses ANSI even if AP_FORCE_COLOR=1
    let creds_body = json!({
        "connections": [{
            "name": "gh-prod",
            "service": "github",
            "kind": "static_token",
            "status": "active",
            "metadata": { "repository": "speedshop/agent-plane" }
        }]
    })
    .to_string();
    let (url2, server2) = spawn_one_shot_json_server(creds_body);
    setup_mock_client_home(&home, &url2);

    let plain = ap()
        .args(["--home", home.to_str().unwrap(), "credential", "list"])
        .env("AP_FORCE_COLOR", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    server2.join().unwrap();
    assert!(plain.status.success());
    let stdout2 = String::from_utf8(plain.stdout).unwrap();
    assert!(stdout2.contains("gh-prod"), "{stdout2}");
    assert!(
        !stdout2.contains('\x1b'),
        "NO_COLOR=1 must disable ANSI escapes: {stdout2}"
    );
}
