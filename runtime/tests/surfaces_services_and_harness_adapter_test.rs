#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use ap_runtime::{
    harness_adapter::{
        SUPPORTED_HARNESSES, build_adapter_launch_spec, is_supported_harness,
        validate_harness_interface,
    },
    scripts::{prepare_workspace_lifecycle, should_rerun_setup},
};
use std::{fs, os::unix::fs::PermissionsExt, time::Duration};
use tempfile::TempDir;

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

#[tokio::test]
async fn workspace_lifecycle_reruns_setup_on_commit_diff_starts_services_with_readiness_and_runs_resume() {
    let dir = TempDir::new().unwrap();
    let agents_dir = dir.path().join(".agents");
    fs::create_dir_all(&agents_dir).unwrap();

    let setup_script = agents_dir.join("setup");
    fs::write(&setup_script, "#!/bin/sh\necho setup >> .lifecycle.log\n").unwrap();
    fs::set_permissions(&setup_script, fs::Permissions::from_mode(0o755)).unwrap();

    let resume_script = agents_dir.join("resume");
    fs::write(&resume_script, "#!/bin/sh\necho resume >> .lifecycle.log\n").unwrap();
    fs::set_permissions(&resume_script, fs::Permissions::from_mode(0o755)).unwrap();

    let services_yaml = agents_dir.join("services.yaml");
    fs::write(
        &services_yaml,
        r#"services:
  worker:
    command: "echo WORKER_UP; touch .worker_ready; sleep 30"
    until: "WORKER_UP"
    ready_cmd: "test -f .worker_ready"
"#,
    )
    .unwrap();

    // 1. Warm snapshot match: setup does NOT run, service starts and passes readiness, resume runs.
    let mut warm = prepare_workspace_lifecycle(
        dir.path(),
        Some("1111111111111111111111111111111111111111"),
        Some("1111111111111111111111111111111111111111"),
        None,
        None,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert!(!warm.setup_ran);
    assert!(warm.supervisor.is_running("worker").unwrap());
    let log = fs::read_to_string(dir.path().join(".lifecycle.log")).unwrap();
    assert_eq!(log.trim(), "resume");
    warm.supervisor.stop_all().await.unwrap();
    assert!(!warm.supervisor.is_running("worker").unwrap());

    // 2. Commit mismatch: setup DOES rerun before services and resume.
    fs::remove_file(dir.path().join(".lifecycle.log")).unwrap();
    fs::remove_file(dir.path().join(".worker_ready")).unwrap();
    let mut cold = prepare_workspace_lifecycle(
        dir.path(),
        Some("1111111111111111111111111111111111111111"),
        Some("2222222222222222222222222222222222222222"),
        None,
        None,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert!(cold.setup_ran);
    assert!(cold.supervisor.is_running("worker").unwrap());
    let log = fs::read_to_string(dir.path().join(".lifecycle.log")).unwrap();
    assert_eq!(log.lines().collect::<Vec<_>>(), vec!["setup", "resume"]);
    cold.supervisor.stop_all().await.unwrap();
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
