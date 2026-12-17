#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use ap_runtime::lease::{Lease, SandboxNetworkPolicy, network_args};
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
        "command": "echo ok",
        "cpus": 2,
        "memory_mib": 1024
    })
}

fn policy(
    mode: &str,
    allow_hosts: &[&str],
    allow_patterns: &[&str],
    allow_private: &[&str],
    deny_cidrs: &[&str],
) -> SandboxNetworkPolicy {
    SandboxNetworkPolicy {
        mode: mode.to_owned(),
        allow_hosts: allow_hosts.iter().map(|s| (*s).to_owned()).collect(),
        allow_patterns: allow_patterns.iter().map(|s| (*s).to_owned()).collect(),
        allow_private: allow_private.iter().map(|s| (*s).to_owned()).collect(),
        deny_cidrs: deny_cidrs.iter().map(|s| (*s).to_owned()).collect(),
    }
}

#[tokio::test]
async fn lease_verification_accepts_valid_network_policies() {
    let key = SigningKey::from_bytes(&[31u8; 32]);
    let verifying = key.verifying_key();

    // Omitted network claim
    let omitted = Lease::verify(
        &sign_lease(&key, &base_command_lease()),
        &verifying,
        "runtime-test",
    )
    .await
    .expect("omitted network claim should verify");
    assert_eq!(omitted.network, None);

    // Explicit mode: "none"
    let mut none_payload = base_command_lease();
    none_payload["network"] = json!({ "mode": "none" });
    let none_lease = Lease::verify(&sign_lease(&key, &none_payload), &verifying, "runtime-test")
        .await
        .expect("mode=none should verify");
    assert_eq!(
        none_lease.network,
        Some(policy("none", &[], &[], &[], &[]))
    );

    // mode: "public" with allow_private and deny_cidrs
    let mut public_payload = base_command_lease();
    public_payload["network"] = json!({
        "mode": "public",
        "allow_private": ["10.0.0.0/8", "100.64.0.1/32", "fd7a:115c:a1e0::1/128"],
        "deny_cidrs": ["198.51.100.0/24"]
    });
    let public_lease = Lease::verify(
        &sign_lease(&key, &public_payload),
        &verifying,
        "runtime-test",
    )
    .await
    .expect("mode=public with valid private CIDRs should verify");
    assert_eq!(
        public_lease.network,
        Some(policy(
            "public",
            &[],
            &[],
            &["10.0.0.0/8", "100.64.0.1/32", "fd7a:115c:a1e0::1/128"],
            &["198.51.100.0/24"],
        ))
    );

    // mode: "allowlist" with hosts, patterns, private CIDRs, and deny CIDRs
    let mut allowlist_payload = base_command_lease();
    allowlist_payload["network"] = json!({
        "mode": "allowlist",
        "allow_hosts": ["github.com", "api.github.com", "registry.npmjs.org"],
        "allow_patterns": ["*.github.com", "*.s3.amazonaws.com"],
        "allow_private": ["192.168.10.0/24", "172.16.0.0/12"],
        "deny_cidrs": ["203.0.113.0/24"]
    });
    let allowlist_lease = Lease::verify(
        &sign_lease(&key, &allowlist_payload),
        &verifying,
        "runtime-test",
    )
    .await
    .expect("mode=allowlist should verify");
    assert_eq!(
        allowlist_lease.network,
        Some(policy(
            "allowlist",
            &["github.com", "api.github.com", "registry.npmjs.org"],
            &["*.github.com", "*.s3.amazonaws.com"],
            &["192.168.10.0/24", "172.16.0.0/12"],
            &["203.0.113.0/24"],
        ))
    );
}

#[tokio::test]
async fn lease_verification_rejects_invalid_network_policies() {
    let key = SigningKey::from_bytes(&[37u8; 32]);
    let verifying = key.verifying_key();

    let invalid_cases = [
        // Unknown mode
        json!({ "mode": "open" }),
        // Unknown field (deny_unknown_fields)
        json!({ "mode": "none", "extra_field": true }),
        // mode=none with non-empty allow lists
        json!({ "mode": "none", "allow_hosts": ["github.com"] }),
        json!({ "mode": "none", "allow_patterns": ["*.github.com"] }),
        json!({ "mode": "none", "allow_private": ["10.0.0.1/32"] }),
        // mode=public with allow_hosts or allow_patterns
        json!({ "mode": "public", "allow_hosts": ["github.com"] }),
        json!({ "mode": "public", "allow_patterns": ["*.github.com"] }),
        // Loopback CIDRs in allow_private
        json!({ "mode": "public", "allow_private": ["127.0.0.1/32"] }),
        json!({ "mode": "public", "allow_private": ["127.0.0.0/8"] }),
        json!({ "mode": "public", "allow_private": ["::1/128"] }),
        json!({ "mode": "public", "allow_private": ["::ffff:127.0.0.1/128"] }),
        // Unspecified CIDRs in allow_private
        json!({ "mode": "public", "allow_private": ["0.0.0.0/8"] }),
        json!({ "mode": "public", "allow_private": ["0.0.0.0/0"] }),
        json!({ "mode": "public", "allow_private": ["::/128"] }),
        json!({ "mode": "public", "allow_private": ["::/0"] }),
        // Cloud metadata / link-local CIDRs in allow_private
        json!({ "mode": "public", "allow_private": ["169.254.169.254/32"] }),
        json!({ "mode": "public", "allow_private": ["169.254.0.0/16"] }),
        json!({ "mode": "public", "allow_private": ["169.0.0.0/8"] }),
        json!({ "mode": "public", "allow_private": ["fe80::1/128"] }),
        json!({ "mode": "public", "allow_private": ["fe80::/10"] }),
        // Invalid allow_patterns (globs)
        json!({ "mode": "allowlist", "allow_patterns": ["*.com"] }),
        json!({ "mode": "allowlist", "allow_patterns": ["*.*.github.com"] }),
        json!({ "mode": "allowlist", "allow_patterns": ["github.com"] }),
        json!({ "mode": "allowlist", "allow_patterns": ["foo*.github.com"] }),
        json!({ "mode": "allowlist", "allow_patterns": ["*."] }),
        // Invalid allow_hosts
        json!({ "mode": "allowlist", "allow_hosts": ["*.github.com"] }),
        json!({ "mode": "allowlist", "allow_hosts": [".github.com"] }),
        json!({ "mode": "allowlist", "allow_hosts": ["github.com."] }),
        json!({ "mode": "allowlist", "allow_hosts": ["-github.com"] }),
        json!({ "mode": "allowlist", "allow_hosts": ["github.com-"] }),
        json!({ "mode": "allowlist", "allow_hosts": ["foo..bar.com"] }),
        json!({ "mode": "allowlist", "allow_hosts": [""] }),
        // Invalid CIDRs
        json!({ "mode": "allowlist", "allow_private": ["10.0.0.1"] }),
        json!({ "mode": "allowlist", "allow_private": ["10.0.0.1/33"] }),
        json!({ "mode": "allowlist", "deny_cidrs": ["not-a-cidr"] }),
        json!({ "mode": "allowlist", "deny_cidrs": ["10.0.0.1/+32"] }),
    ];

    for bad_network in invalid_cases {
        let mut payload = base_command_lease();
        payload["network"] = bad_network.clone();
        let res = Lease::verify(&sign_lease(&key, &payload), &verifying, "runtime-test").await;
        assert!(
            res.is_err(),
            "expected invalid network policy to be rejected: {bad_network}"
        );
    }
}

#[test]
fn network_args_airgapped_for_none_without_egress_gateway() {
    assert_eq!(network_args(None, None), Vec::<String>::new());

    let p = policy("none", &[], &[], &[], &[]);
    assert_eq!(network_args(Some(&p), None), Vec::<String>::new());
}

#[test]
fn network_args_none_with_egress_gateway_only_allows_gateway() {
    let p = policy("none", &[], &[], &[], &[]);

    assert_eq!(
        network_args(Some(&p), Some("http://100.64.0.1:8080")),
        vec![
            "--block-private",
            "--allow-private",
            "100.64.0.1/32",
            "--allow-cidr",
            "100.64.0.1/32",
        ]
    );

    assert_eq!(
        network_args(None, Some("http://[fd7a:115c:a1e0::1]:8080")),
        vec![
            "--block-private",
            "--allow-private",
            "fd7a:115c:a1e0::1/128",
            "--allow-cidr",
            "fd7a:115c:a1e0::1/128",
        ]
    );

    assert_eq!(
        network_args(Some(&p), Some("https://egress.internal:443")),
        vec!["--block-private", "--allow-host", "egress.internal"]
    );
}

#[test]
fn network_args_public_never_adds_allow_host_or_allow_cidr() {
    let p = policy(
        "public",
        &[],
        &[],
        &["10.0.0.0/8"],
        &["198.51.100.0/24"],
    );

    let args = network_args(Some(&p), Some("http://100.64.0.1:8080"));
    assert_eq!(
        args,
        vec![
            "--block-private",
            "--allow-private",
            "10.0.0.0/8",
            "--deny-cidr",
            "fd7a:115c:a1e0::/48",
            "--deny-cidr",
            "198.51.100.0/24",
            "--allow-private",
            "100.64.0.1/32",
        ]
    );
    assert!(!args.iter().any(|a| a == "--allow-host"));
    assert!(!args.iter().any(|a| a == "--allow-cidr"));

    // Without an egress gateway, Tailscale CGNAT is explicitly denied in addition to --block-private
    let args_no_gw = network_args(Some(&p), None);
    assert!(args_no_gw.windows(2).any(|w| w == ["--deny-cidr", "100.64.0.0/10"]));

    // Hostname egress gateway in public mode also must not add --allow-host
    let args_host_gw = network_args(Some(&p), Some("https://egress.example.com"));
    assert!(!args_host_gw.iter().any(|a| a == "--allow-host"));
    assert!(!args_host_gw.iter().any(|a| a == "--allow-cidr"));
}

#[test]
fn network_args_allowlist_emits_hosts_patterns_private_deny_and_gateway() {
    let p = policy(
        "allowlist",
        &["github.com", "crates.io"],
        &["*.github.com"],
        &["10.20.0.0/16"],
        &["203.0.113.0/24"],
    );

    assert_eq!(
        network_args(Some(&p), Some("http://100.64.0.1:8080")),
        vec![
            "--block-private",
            "--allow-host",
            "github.com",
            "--allow-host",
            "crates.io",
            "--allow-host-pattern",
            "*.github.com",
            "--allow-private",
            "10.20.0.0/16",
            "--allow-cidr",
            "10.20.0.0/16",
            "--deny-cidr",
            "fd7a:115c:a1e0::/48",
            "--deny-cidr",
            "203.0.113.0/24",
            "--allow-private",
            "100.64.0.1/32",
            "--allow-cidr",
            "100.64.0.1/32",
        ]
    );

    assert_eq!(
        network_args(Some(&p), Some("https://egress.internal:8443")),
        vec![
            "--block-private",
            "--allow-host",
            "github.com",
            "--allow-host",
            "crates.io",
            "--allow-host-pattern",
            "*.github.com",
            "--allow-private",
            "10.20.0.0/16",
            "--allow-cidr",
            "10.20.0.0/16",
            "--deny-cidr",
            "100.64.0.0/10",
            "--deny-cidr",
            "fd7a:115c:a1e0::/48",
            "--deny-cidr",
            "203.0.113.0/24",
            "--allow-host",
            "egress.internal",
        ]
    );
}
