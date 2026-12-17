#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use ap_runtime::{
    harness_adapter::{
        SUPPORTED_HARNESSES, build_adapter_launch_spec, is_supported_harness,
        validate_harness_interface,
    },
    scripts::should_rerun_setup,
};

#[test]
fn setup_rerun_only_triggers_when_commit_differs_from_snapshot() {
    assert!(!should_rerun_setup(
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    ));
    assert!(should_rerun_setup(
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
    ));
    assert!(should_rerun_setup(
        None,
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    ));
    assert!(should_rerun_setup(
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        None,
    ));
}

#[test]
fn uniform_harness_adapter_spec_supports_all_four_harnesses_in_sandbox_optional_mode() {
    assert_eq!(SUPPORTED_HARNESSES, &["pi", "claude", "codex", "agy"]);
    assert!(!is_supported_harness("unknown-harness"));

    let cases = [
        ("pi", "rpc", "http://127.0.0.1:18267/v1"),
        ("claude", "stream-json", "http://127.0.0.1:18267"),
        ("codex", "rpc", "http://127.0.0.1:18267/v1"),
        ("agy", "stream-json", "http://127.0.0.1:18267/v1"),
    ];

    for (harness, iface, expected_model_url) in cases {
        assert!(is_supported_harness(harness));
        assert!(validate_harness_interface(harness, iface).is_ok());

        // Sandbox-optional mode: sandbox_endpoint is None
        let spec = build_adapter_launch_spec(
            harness,
            iface,
            "11111111-1111-1111-1111-111111111111",
            "test/model-1",
            None,
            None,
            Some("http://127.0.0.1:18268/mcp"),
            &["linear".to_owned()],
        )
        .unwrap();

        assert!(spec.runs_outside_sandbox);
        assert!(!spec.sandbox);
        assert!(spec.sandbox_endpoint.is_none());
        assert_eq!(spec.model_url, expected_model_url);

        let json = spec.session_config_json();
        assert_eq!(json["sandbox"], false);
        assert_eq!(json["model_url"], expected_model_url);
        assert_eq!(json["mcp_url"], "http://127.0.0.1:18268/mcp");
        assert_eq!(json["mcp_servers"], serde_json::json!(["linear"]));
    }

    assert!(
        build_adapter_launch_spec(
            "unsupported",
            "rpc",
            "11111111-1111-1111-1111-111111111111",
            "test/model-1",
            None,
            None,
            None,
            &[],
        )
        .is_err()
    );
}
