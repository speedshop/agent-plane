#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use ap_runtime::lease::Lease;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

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

fn base_command_lease() -> Value {
    let now = now_secs();
    json!({
        "aud": "runtime-test",
        "jti": "1".repeat(32),
        "sub": "2".repeat(32),
        "iat": now - 1,
        "exp": now + 60,
        "repository": "speedshop/agent-plane",
        "command": "cargo test",
        "cpus": 2,
        "memory_mib": 1024
    })
}

fn base_workspace_lease() -> Value {
    let now = now_secs();
    json!({
        "aud": "runtime-test",
        "jti": "3".repeat(32),
        "sub": "a".repeat(32),
        "iat": now - 1,
        "exp": now + 60,
        "repository": "speedshop/agent-plane",
        "cpus": 2,
        "memory_mib": 2048,
        "workspace": {
            "id": "a".repeat(32),
            "session_id": "b".repeat(32),
            "project": "speedshop/agent-plane",
            "compartment": "speedshop",
            "token_sha256": "c".repeat(64),
            "resume_from": null
        }
    })
}

#[tokio::test]
async fn legacy_leases_without_unified_sandbox_fields_remain_backwards_compatible() {
    let key = SigningKey::from_bytes(&[11u8; 32]);
    let verifying = key.verifying_key();

    let cmd = Lease::verify(
        &sign_lease(&key, &base_command_lease()),
        &verifying,
        "runtime-test",
    )
    .await
    .expect("legacy command lease should verify");
    assert!(cmd.artifacts.is_empty());
    assert_eq!(cmd.scratch_git_url, None);
    assert_eq!(cmd.git_ref, None);

    let ws_lease = Lease::verify(
        &sign_lease(&key, &base_workspace_lease()),
        &verifying,
        "runtime-test",
    )
    .await
    .expect("legacy workspace lease should verify");
    assert_eq!(ws_lease.effective_scratch_git(), None);
    let ws = ws_lease.workspace.expect("workspace present");
    assert!(ws.artifacts.is_empty());
    assert_eq!(ws.scratch_git_url, None);
    assert_eq!(ws.git_ref, None);
}

#[tokio::test]
async fn unified_sandbox_lease_accepts_artifacts_scratch_git_url_and_git_ref() {
    let key = SigningKey::from_bytes(&[19u8; 32]);
    let verifying = key.verifying_key();

    let mut cmd_payload = base_command_lease();
    cmd_payload["artifacts"] = json!(["tmp/screenshots/**", "junit.xml"]);
    cmd_payload["scratch_git_url"] = json!("http://127.0.0.1:9418/scratch/sess-1.git");
    cmd_payload["git_ref"] = json!("refs/scratch/snap-001");

    let cmd = Lease::verify(&sign_lease(&key, &cmd_payload), &verifying, "runtime-test")
        .await
        .expect("unified command lease should verify");
    assert_eq!(cmd.artifacts, vec!["tmp/screenshots/**", "junit.xml"]);
    assert_eq!(
        cmd.scratch_git_url.as_deref(),
        Some("http://127.0.0.1:9418/scratch/sess-1.git")
    );
    assert_eq!(cmd.git_ref.as_deref(), Some("refs/scratch/snap-001"));

    let mut ws_payload = base_workspace_lease();
    ws_payload["workspace"]["artifacts"] = json!(["coverage/**"]);
    ws_payload["workspace"]["scratch_git_url"] =
        json!("https://scratch.internal.agent-plane/sessions/b.git");
    ws_payload["workspace"]["git_ref"] = json!("main");

    let ws_lease = Lease::verify(&sign_lease(&key, &ws_payload), &verifying, "runtime-test")
        .await
        .expect("unified workspace lease should verify");
    assert_eq!(
        ws_lease.effective_scratch_git(),
        Some(("https://scratch.internal.agent-plane/sessions/b.git", "main"))
    );
    let ws = ws_lease.workspace.expect("workspace present");
    assert_eq!(ws.artifacts, vec!["coverage/**"]);
    assert_eq!(
        ws.scratch_git_url.as_deref(),
        Some("https://scratch.internal.agent-plane/sessions/b.git")
    );
    assert_eq!(ws.git_ref.as_deref(), Some("main"));
}

#[tokio::test]
async fn unified_sandbox_lease_rejects_invalid_artifacts_scratch_url_and_git_ref() {
    let key = SigningKey::from_bytes(&[23u8; 32]);
    let verifying = key.verifying_key();

    let mut bad_artifact_traversal = base_command_lease();
    bad_artifact_traversal["artifacts"] = json!(["../etc/passwd"]);
    assert!(
        Lease::verify(
            &sign_lease(&key, &bad_artifact_traversal),
            &verifying,
            "runtime-test"
        )
        .await
        .is_err()
    );

    let mut bad_artifact_abs = base_command_lease();
    bad_artifact_abs["artifacts"] = json!(["/etc/passwd"]);
    assert!(
        Lease::verify(
            &sign_lease(&key, &bad_artifact_abs),
            &verifying,
            "runtime-test"
        )
        .await
        .is_err()
    );

    let mut bad_scratch_url = base_command_lease();
    bad_scratch_url["scratch_git_url"] = json!("file:///var/lib/git/repo.git");
    assert!(
        Lease::verify(
            &sign_lease(&key, &bad_scratch_url),
            &verifying,
            "runtime-test"
        )
        .await
        .is_err()
    );

    let mut bad_git_ref = base_workspace_lease();
    bad_git_ref["workspace"]["git_ref"] = json!("refs/heads/../../evil");
    assert!(
        Lease::verify(
            &sign_lease(&key, &bad_git_ref),
            &verifying,
            "runtime-test"
        )
        .await
        .is_err()
    );
}
