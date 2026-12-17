#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use ap_runtime::{
    lease::Lease,
    nomad_resources::{
        build_dispatch_payload, dispatch_meta_for_lease, dispatch_meta_for_resources,
    },
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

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

fn lease_payload(sub: &str, cpus: u8, memory_mib: u32) -> Value {
    let now = now_secs();
    json!({
        "aud": "runtime-nomad-test",
        "jti": "1".repeat(32),
        "sub": sub,
        "iat": now - 1,
        "exp": now + 60,
        "repository": "speedshop/agent-plane",
        "command": "cargo test",
        "cpus": cpus,
        "memory_mib": memory_mib
    })
}

#[test]
fn dispatch_meta_for_resources_computes_dynamic_profiles() {
    let profiles = [
        (1_u32, 2048_u32, "1000", "2048"),
        (4_u32, 8192_u32, "4000", "8192"),
        (8_u32, 16384_u32, "8000", "16384"),
    ];

    for (cpus, memory_mib, expected_cpu_mhz, expected_memory_mb) in profiles {
        let meta = dispatch_meta_for_resources(cpus, memory_mib);
        assert_eq!(meta.get("cpus").map(String::as_str), Some(cpus.to_string().as_str()));
        assert_eq!(
            meta.get("memory_mib").map(String::as_str),
            Some(memory_mib.to_string().as_str())
        );
        assert_eq!(meta.get("cpu_mhz").map(String::as_str), Some(expected_cpu_mhz));
        assert_eq!(meta.get("memory_mb").map(String::as_str), Some(expected_memory_mb));
    }
}

#[tokio::test]
async fn dispatch_meta_for_verified_leases_preserves_existing_keys_and_honors_profile() {
    let key = SigningKey::from_bytes(&[42u8; 32]);
    let verifying = key.verifying_key();

    let cases = [
        ("a".repeat(32), 1_u8, 512_u32, "1000", "512"),
        ("b".repeat(32), 2_u8, 2048_u32, "2000", "2048"),
        ("c".repeat(32), 4_u8, 4096_u32, "4000", "4096"),
    ];

    for (sub, cpus, memory_mib, expected_mhz, expected_mb) in cases {
        let token = sign_lease(&key, &lease_payload(&sub, cpus, memory_mib));
        let verified = Lease::verify(&token, &verifying, "runtime-nomad-test")
            .await
            .expect("broker lease should verify");

        let mut existing = BTreeMap::new();
        existing.insert("placement".to_string(), sub.clone());
        existing.insert("kind".to_string(), "sandbox".to_string());
        existing.insert("node_pool".to_string(), "default".to_string());

        let meta = dispatch_meta_for_lease(&verified, Some(&existing));

        assert_eq!(meta.get("placement").map(String::as_str), Some(sub.as_str()));
        assert_eq!(meta.get("kind").map(String::as_str), Some("sandbox"));
        assert_eq!(meta.get("node_pool").map(String::as_str), Some("default"));
        assert_eq!(meta.get("cpus").map(String::as_str), Some(cpus.to_string().as_str()));
        assert_eq!(
            meta.get("memory_mib").map(String::as_str),
            Some(memory_mib.to_string().as_str())
        );
        assert_eq!(meta.get("cpu_mhz").map(String::as_str), Some(expected_mhz));
        assert_eq!(meta.get("memory_mb").map(String::as_str), Some(expected_mb));
    }
}

#[test]
fn build_dispatch_payload_formats_nomad_meta_for_sandbox_and_harness() {
    let mut extra = BTreeMap::new();
    extra.insert("kind".to_string(), "harness".to_string());

    let payload = build_dispatch_payload(&"f".repeat(32), 4, 8192, Some(&extra));
    let meta = payload
        .get("Meta")
        .and_then(Value::as_object)
        .expect("Meta object present");

    assert_eq!(
        meta.get("placement").and_then(Value::as_str),
        Some("f".repeat(32).as_str())
    );
    assert_eq!(meta.get("kind").and_then(Value::as_str), Some("harness"));
    assert_eq!(meta.get("cpus").and_then(Value::as_str), Some("4"));
    assert_eq!(meta.get("cpu_mhz").and_then(Value::as_str), Some("4000"));
    assert_eq!(meta.get("memory_mib").and_then(Value::as_str), Some("8192"));
    assert_eq!(meta.get("memory_mb").and_then(Value::as_str), Some("8192"));
}
