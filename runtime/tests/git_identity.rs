#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use ap_runtime::lease::Lease;
use ap_runtime::scripts::{git_egress_instead_of_bootstrap, git_identity_bootstrap};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn sign_lease(key: &SigningKey, payload: &Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let message = format!("{header}.{body}");
    let signature = URL_SAFE_NO_PAD.encode(key.sign(message.as_bytes()).to_bytes());
    format!("{message}.{signature}")
}

fn base_workspace_lease(git: Option<Value>) -> Value {
    let now = now_secs();
    let mut workspace = json!({
        "id": "a".repeat(32),
        "session_id": "b".repeat(32),
        "project": "speedshop/agent-plane",
        "compartment": "speedshop",
        "token_sha256": "c".repeat(64),
        "resume_from": null
    });
    if let Some(g) = git {
        workspace["git"] = g;
    }
    json!({
        "aud": "runtime-test",
        "jti": "d".repeat(32),
        "sub": "a".repeat(32),
        "iat": now - 1,
        "exp": now + 60,
        "repository": "speedshop/agent-plane",
        "cpus": 1,
        "memory_mib": 512,
        "workspace": workspace
    })
}

fn git_cmd(repo: &std::path::Path, config_file: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .current_dir(repo)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", config_file)
        .args(args)
        .output()
        .unwrap()
}

#[tokio::test]
async fn lease_verifies_valid_git_identity_and_rejects_invalid() {
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let verifying = key.verifying_key();

    let split = base_workspace_lease(Some(json!({
        "author": {"name": "Nate Berkopec", "email": "nate.berkopec@gmail.com"},
        "committer": {"name": "agentplane-for-agentplane[bot]", "email": "6205839+agentplane-for-agentplane[bot]@users.noreply.github.com"},
        "co_author": {"name": "claude-sonnet-4-6 (claude)", "email": "noreply@anthropic.com"}
    })));
    let verified = Lease::verify(&sign_lease(&key, &split), &verifying, "runtime-test")
        .await
        .expect("split git lease should verify");
    let git = verified.workspace.unwrap().git.unwrap();
    assert_eq!(git.author.unwrap().email, "nate.berkopec@gmail.com");
    assert_eq!(git.committer.unwrap().name, "agentplane-for-agentplane[bot]");
    assert_eq!(git.co_author.unwrap().name, "claude-sonnet-4-6 (claude)");

    let co_author_only = base_workspace_lease(Some(json!({
        "co_author": {"name": "gpt-5.3-codex (codex)", "email": "noreply@openai.com"}
    })));
    assert!(
        Lease::verify(&sign_lease(&key, &co_author_only), &verifying, "runtime-test")
            .await
            .is_ok()
    );

    let invalid_cases = vec![
        json!({}),
        json!({"committer": {"name": "bot", "email": "bot@example.com"}}),
        json!({"author": {"name": "", "email": "nate@example.com"}}),
        json!({"author": {"name": "Nate <bad>", "email": "nate@example.com"}}),
        json!({"author": {"name": "Nate\nInjected", "email": "nate@example.com"}}),
    ];
    for bad_git in invalid_cases {
        let payload = base_workspace_lease(Some(bad_git));
        assert!(
            Lease::verify(&sign_lease(&key, &payload), &verifying, "runtime-test")
                .await
                .is_err(),
            "expected invalid git config to fail verification"
        );
    }
}

#[tokio::test]
async fn command_lease_verifies_top_level_git_stand_in_token() {
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let verifying = key.verifying_key();
    let now = now_secs();
    let token = format!("ap_si_{}", "a".repeat(32));
    let payload = json!({
        "aud": "runtime-test",
        "jti": "d".repeat(32),
        "sub": "a".repeat(32),
        "iat": now - 1,
        "exp": now + 60,
        "repository": "speedshop/private-repo",
        "command": "echo hi",
        "cpus": 1,
        "memory_mib": 512,
        "git": {
            "stand_in_token": token
        }
    });
    let verified = Lease::verify(&sign_lease(&key, &payload), &verifying, "runtime-test")
        .await
        .expect("command lease with top-level git stand_in_token should verify");
    assert_eq!(verified.git_stand_in_token(), Some(token.as_str()));

    let authed = verified
        .git_clone_urls(Some("http://100.69.122.122:4070/"))
        .expect("authenticated clone urls");
    assert_eq!(
        authed.clone_url,
        format!("http://x-access-token:{token}@100.69.122.122:4070/speedshop/private-repo.git")
    );
    assert_eq!(
        authed.auth_base.as_deref(),
        Some(format!("http://x-access-token:{token}@100.69.122.122:4070").as_str())
    );
    assert_eq!(
        authed.github_url,
        "https://github.com/speedshop/private-repo.git"
    );

    let fallback = verified
        .git_clone_urls(None)
        .expect("fallback clone urls without egress gateway");
    assert_eq!(
        fallback.clone_url,
        "https://github.com/speedshop/private-repo.git"
    );
    assert_eq!(fallback.auth_base, None);
}

#[test]
fn bootstrap_configures_split_author_committer_and_deduped_co_author_hook() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path().join("repo");
    let cfg = dir.path().join("gitconfig");
    let hooks = dir.path().join("git-hooks");
    fs::create_dir_all(&repo).unwrap();

    assert!(git_cmd(&repo, &cfg, &["init", "-q"]).status.success());

    let status = Command::new("/bin/sh")
        .args([
            "-ec",
            git_identity_bootstrap(),
            "sh",
            cfg.to_str().unwrap(),
            hooks.to_str().unwrap(),
            "Nate Berkopec",
            "nate.berkopec@gmail.com",
            "agentplane-for-agentplane[bot]",
            "6205839+agentplane-for-agentplane[bot]@users.noreply.github.com",
            "claude-sonnet-4-6 (claude)",
            "noreply@anthropic.com",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    fs::write(repo.join("a.txt"), "one\n").unwrap();
    assert!(git_cmd(&repo, &cfg, &["add", "a.txt"]).status.success());
    let commit1 = git_cmd(&repo, &cfg, &["commit", "-q", "-m", "First change"]);
    assert!(
        commit1.status.success(),
        "commit1 failed: {}",
        String::from_utf8_lossy(&commit1.stderr)
    );

    let log1 = git_cmd(
        &repo,
        &cfg,
        &["log", "-1", "--format=%an <%ae>|%cn <%ce>|%B"],
    );
    let log1_text = String::from_utf8(log1.stdout).unwrap();
    assert!(
        log1_text.starts_with(
            "Nate Berkopec <nate.berkopec@gmail.com>|agentplane-for-agentplane[bot] <6205839+agentplane-for-agentplane[bot]@users.noreply.github.com>|"
        ),
        "unexpected split identity: {log1_text}"
    );
    assert!(
        log1_text.contains("Co-authored-by: claude-sonnet-4-6 (claude) <noreply@anthropic.com>"),
        "expected co-author trailer in: {log1_text}"
    );

    fs::write(repo.join("b.txt"), "two\n").unwrap();
    assert!(git_cmd(&repo, &cfg, &["add", "b.txt"]).status.success());
    let commit2 = git_cmd(
        &repo,
        &cfg,
        &[
            "commit",
            "-q",
            "-m",
            "Second change\n\nCo-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>",
        ],
    );
    assert!(commit2.status.success());
    let body2 = String::from_utf8(git_cmd(&repo, &cfg, &["log", "-1", "--format=%B"]).stdout).unwrap();
    let co_lines: Vec<&str> = body2
        .lines()
        .filter(|line| line.to_ascii_lowercase().starts_with("co-authored-by:"))
        .collect();
    assert_eq!(co_lines.len(), 1, "expected no duplicate trailer: {body2}");

    fs::write(repo.join("c.txt"), "three\n").unwrap();
    assert!(git_cmd(&repo, &cfg, &["add", "c.txt"]).status.success());
    let commit3 = git_cmd(
        &repo,
        &cfg,
        &[
            "commit",
            "-q",
            "-m",
            "Third change\n\nCo-authored-by: Alice <alice@example.com>",
        ],
    );
    assert!(commit3.status.success());
    let body3 = String::from_utf8(git_cmd(&repo, &cfg, &["log", "-1", "--format=%B"]).stdout).unwrap();
    assert!(body3.contains("Co-authored-by: Alice <alice@example.com>"));
    assert!(body3.contains("Co-authored-by: claude-sonnet-4-6 (claude) <noreply@anthropic.com>"));
}

#[test]
fn bootstrap_without_committer_sets_author_for_both() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path().join("repo");
    let cfg = dir.path().join("gitconfig");
    let hooks = dir.path().join("git-hooks");
    fs::create_dir_all(&repo).unwrap();

    assert!(git_cmd(&repo, &cfg, &["init", "-q"]).status.success());

    let status = Command::new("/bin/sh")
        .args([
            "-ec",
            git_identity_bootstrap(),
            "sh",
            cfg.to_str().unwrap(),
            hooks.to_str().unwrap(),
            "Nate Berkopec",
            "nate.berkopec@gmail.com",
            "",
            "",
            "",
            "",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    fs::write(repo.join("a.txt"), "one\n").unwrap();
    assert!(git_cmd(&repo, &cfg, &["add", "a.txt"]).status.success());
    let commit = git_cmd(&repo, &cfg, &["commit", "-q", "-m", "Author only"]);
    assert!(
        commit.status.success(),
        "commit failed: {}",
        String::from_utf8_lossy(&commit.stderr)
    );
    let log = String::from_utf8(
        git_cmd(&repo, &cfg, &["log", "-1", "--format=%an <%ae>|%cn <%ce>"]).stdout,
    )
    .unwrap();
    assert_eq!(
        log.trim(),
        "Nate Berkopec <nate.berkopec@gmail.com>|Nate Berkopec <nate.berkopec@gmail.com>"
    );
}

#[test]
fn git_egress_instead_of_bootstrap_replaces_stale_port_and_purges_old_token() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path().join("repo");
    let cfg = dir.path().join("gitconfig");
    fs::create_dir_all(&repo).unwrap();
    assert!(git_cmd(&repo, &cfg, &["init", "-q"]).status.success());

    let initial_base = "http://x-access-token:ap_si_old_token_111111111111@10.200.0.5:31001";
    let woken_base = "http://x-access-token:ap_si_new_token_222222222222@10.200.0.5:42002";

    let run_script = |base: &str| {
        let out = Command::new("/bin/sh")
            .args([
                "-ec",
                git_egress_instead_of_bootstrap(),
                "sh",
                repo.to_str().unwrap(),
                base,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "bootstrap failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_script(initial_base);
    let config_after_initial = fs::read_to_string(repo.join(".git/config")).unwrap();
    assert!(config_after_initial.contains(initial_base));

    run_script(woken_base);
    let config_after_wake = fs::read_to_string(repo.join(".git/config")).unwrap();
    assert!(
        config_after_wake.contains(woken_base),
        "expected new auth base in .git/config:\n{config_after_wake}"
    );
    assert!(
        !config_after_wake.contains("ap_si_old_token_111111111111"),
        "stale stand-in token must be purged from .git/config on wake:\n{config_after_wake}"
    );
    assert!(
        !config_after_wake.contains("31001"),
        "stale ephemeral port must be purged from .git/config on wake:\n{config_after_wake}"
    );

    let effective = git_cmd(
        &repo,
        &cfg,
        &["config", "--local", "--get-regexp", r"^url\..*\.insteadof$"],
    );
    let lines: Vec<&str> = std::str::from_utf8(&effective.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(
        lines,
        vec![format!("url.{woken_base}/.insteadof https://github.com/")],
        "expected exactly one active insteadOf entry"
    );

    run_script("");
    let config_cleared = fs::read_to_string(repo.join(".git/config")).unwrap();
    assert!(
        !config_cleared.contains("ap_si_new_token_222222222222"),
        "empty auth_base should clear stale stand-in config:\n{config_cleared}"
    );
}
