#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use ap_runtime::scripts::{
    MAX_OUTPUT_BYTES, RestartPolicy, ScriptPlan, ServiceSupervisor, SupervisorConfig, run_resume,
    run_setup, snapshot_setup_command,
};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tempfile::TempDir;

fn write_executable(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[allow(unsafe_code)]
fn process_alive(pid: u32) -> bool {
    // SAFETY: Signal 0 only checks process existence and has no memory-safety preconditions.
    let rc = unsafe { libc::kill(pid as i32, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[tokio::test]
async fn discovers_and_executes_default_setup_and_resume_scripts() {
    let repo = TempDir::new().unwrap();
    write_executable(
        &repo.path().join(".agents/setup"),
        "#!/bin/sh\nset -eu\necho setup-ok\necho setup >> state.log\n",
    );
    write_executable(
        &repo.path().join(".agents/resume"),
        "#!/bin/sh\nset -eu\necho resume-ok\necho resume >> state.log\n",
    );

    let plan = ScriptPlan::discover(repo.path(), None, None).unwrap();
    assert!(plan.setup.is_some());
    assert!(plan.resume.is_some());
    assert!(plan.services.is_empty());

    let setup_out = run_setup(repo.path(), &plan, Duration::from_secs(5))
        .await
        .unwrap()
        .expect("setup output");
    assert_eq!(setup_out.exit_code, 0);
    assert_eq!(setup_out.stdout.trim(), "setup-ok");

    // Simulate two wakes running resume.
    for _ in 0..2 {
        let resume_out = run_resume(repo.path(), &plan, Duration::from_secs(5))
            .await
            .unwrap()
            .expect("resume output");
        assert_eq!(resume_out.exit_code, 0);
        assert_eq!(resume_out.stdout.trim(), "resume-ok");
    }

    assert_eq!(
        fs::read_to_string(repo.path().join("state.log")).unwrap(),
        "setup\nresume\nresume\n"
    );
}

#[tokio::test]
async fn project_config_overrides_take_precedence_and_missing_override_fails_closed() {
    let repo = TempDir::new().unwrap();
    write_executable(
        &repo.path().join(".agents/setup"),
        "#!/bin/sh\necho default-setup\n",
    );
    write_executable(
        &repo.path().join("scripts/custom-setup.sh"),
        "#!/bin/sh\necho override-setup\n",
    );
    write_executable(
        &repo.path().join(".agents/resume"),
        "#!/bin/sh\necho default-resume\n",
    );
    write_executable(
        &repo.path().join("scripts/custom-resume.sh"),
        "#!/bin/sh\necho override-resume\n",
    );

    let plan = ScriptPlan::discover(
        repo.path(),
        Some("scripts/custom-setup.sh"),
        Some("scripts/custom-resume.sh"),
    )
    .unwrap();

    let setup_out = run_setup(repo.path(), &plan, Duration::from_secs(5))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(setup_out.stdout.trim(), "override-setup");

    let resume_out = run_resume(repo.path(), &plan, Duration::from_secs(5))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resume_out.stdout.trim(), "override-resume");

    let missing = ScriptPlan::discover(repo.path(), Some("scripts/does-not-exist.sh"), None);
    assert!(missing.is_err());

    let cmd = snapshot_setup_command(Some("scripts/custom-setup.sh")).unwrap();
    assert!(cmd.contains("scripts/custom-setup.sh"));
    assert!(snapshot_setup_command(Some("../escape.sh")).is_err());
}

#[tokio::test]
async fn parses_services_yaml_renders_supervisord_conf_and_supervises_live_processes() {
    let repo = TempDir::new().unwrap();
    fs::create_dir_all(repo.path().join("apps/worker")).unwrap();
    fs::create_dir_all(repo.path().join(".agents")).unwrap();
    fs::write(
        repo.path().join(".agents/services.yaml"),
        r#"
services:
  bg-worker:
    command: 'printf "%s:%s\n" "$WORKER_TAG" "$(pwd)" > ready.txt.tmp && mv ready.txt.tmp ready.txt; exec sleep 60'
    working_dir: apps/worker
    env:
      WORKER_TAG: "alpha-100%"
    restart: on-failure
  ticker:
    command: "exec sleep 60"
    restart: no
"#,
    )
    .unwrap();

    let plan = ScriptPlan::discover(repo.path(), None, None).unwrap();
    assert_eq!(plan.services.len(), 2);
    assert_eq!(plan.services[0].name, "bg-worker");
    assert_eq!(plan.services[0].restart, RestartPolicy::OnFailure);
    assert_eq!(plan.services[1].name, "ticker");
    assert_eq!(plan.services[1].restart, RestartPolicy::No);

    let rendered = SupervisorConfig::render(&plan.services).unwrap();
    assert!(rendered.contains("[supervisord]"));
    assert!(rendered.contains("[program:bg-worker]"));
    assert!(rendered.contains("autorestart=unexpected"));
    assert!(rendered.contains("WORKER_TAG=\"alpha-100%%\""));
    assert!(rendered.contains("[program:ticker]"));
    assert!(rendered.contains("autorestart=false"));

    let mut supervisor = ServiceSupervisor::start(repo.path(), &plan.services)
        .await
        .unwrap();
    let pids = supervisor.running_pids();
    assert_eq!(pids.len(), 2);
    assert!(supervisor.is_running("bg-worker").unwrap());
    assert!(supervisor.is_running("ticker").unwrap());

    let ready_file = repo.path().join("apps/worker/ready.txt");
    let deadline = Instant::now() + Duration::from_secs(5);
    let ready = loop {
        if let Ok(contents) = fs::read_to_string(&ready_file)
            && !contents.trim().is_empty()
        {
            break contents;
        }
        assert!(Instant::now() < deadline, "service did not write ready.txt");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let canonical_worker = fs::canonicalize(repo.path().join("apps/worker")).unwrap();
    assert_eq!(
        ready.trim(),
        format!("alpha-100%:{}", canonical_worker.display())
    );

    supervisor.stop_all().await.unwrap();
    assert!(supervisor.running_pids().is_empty());
    for (_, pid) in pids {
        assert!(!process_alive(pid), "service pid {pid} should be stopped");
    }
}

#[tokio::test]
async fn rejects_symlink_escapes_and_non_executable_scripts() {
    let outside = TempDir::new().unwrap();
    let outside_script = outside.path().join("evil.sh");
    write_executable(&outside_script, "#!/bin/sh\necho escaped\n");

    let repo = TempDir::new().unwrap();
    fs::create_dir_all(repo.path().join(".agents")).unwrap();
    symlink(&outside_script, repo.path().join(".agents/setup")).unwrap();

    let err = ScriptPlan::discover(repo.path(), None, None).unwrap_err();
    assert!(err.to_string().contains("escapes workspace root"), "{err}");

    fs::remove_file(repo.path().join(".agents/setup")).unwrap();
    fs::write(repo.path().join(".agents/setup"), "#!/bin/sh\necho hi\n").unwrap();
    fs::set_permissions(
        repo.path().join(".agents/setup"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let err = ScriptPlan::discover(repo.path(), None, None).unwrap_err();
    assert!(err.to_string().contains("not executable"), "{err}");

    // Absolute and parent-dir overrides must also fail closed.
    let err = ScriptPlan::discover(repo.path(), Some("../outside.sh"), None).unwrap_err();
    assert!(err.to_string().contains("escapes workspace"), "{err}");
    let err = ScriptPlan::discover(repo.path(), Some("/bin/sh"), None).unwrap_err();
    assert!(err.to_string().contains("must be relative"), "{err}");
}

#[tokio::test]
async fn rejects_malformed_services_yaml_and_unsafe_service_fields() {
    let outside = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    fs::create_dir_all(repo.path().join(".agents")).unwrap();

    let cases = [
        ("malformed yaml", "services: [unclosed"),
        ("unknown top-level field", "services: {}\nextra: true\n"),
        (
            "empty command",
            "services:\n  web:\n    command: \"   \"\n",
        ),
        (
            "working_dir traversal",
            "services:\n  web:\n    command: sleep 1\n    working_dir: ../outside\n",
        ),
        (
            "invalid env key",
            "services:\n  web:\n    command: sleep 1\n    env:\n      1BAD: val\n",
        ),
        (
            "blocked env key",
            "services:\n  web:\n    command: sleep 1\n    env:\n      LD_PRELOAD: /tmp/lib.so\n",
        ),
    ];

    for (label, yaml) in cases {
        fs::write(repo.path().join(".agents/services.yaml"), yaml).unwrap();
        let res = ScriptPlan::discover(repo.path(), None, None);
        assert!(res.is_err(), "expected failure for {label}");
    }

    // Symlink escape via working_dir.
    symlink(outside.path(), repo.path().join("escape_dir")).unwrap();
    fs::write(
        repo.path().join(".agents/services.yaml"),
        "services:\n  web:\n    command: sleep 1\n    working_dir: escape_dir\n",
    )
    .unwrap();
    assert!(ScriptPlan::discover(repo.path(), None, None).is_err());

    // Symlink escape on .agents/services.yaml itself.
    fs::remove_file(repo.path().join(".agents/services.yaml")).unwrap();
    fs::write(outside.path().join("services.yaml"), "services: {}\n").unwrap();
    symlink(
        outside.path().join("services.yaml"),
        repo.path().join(".agents/services.yaml"),
    )
    .unwrap();
    assert!(ScriptPlan::discover(repo.path(), None, None).is_err());
}

#[tokio::test]
async fn fails_closed_on_nonzero_exit_timeout_and_bounds_output() {
    let repo = TempDir::new().unwrap();

    // Non-zero exit fails closed.
    write_executable(
        &repo.path().join(".agents/setup"),
        "#!/bin/sh\necho boom >&2\nexit 23\n",
    );
    let plan = ScriptPlan::discover(repo.path(), None, None).unwrap();
    let err = run_setup(repo.path(), &plan, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("exit code 23"), "{err}");

    // Timeout kills process group and fails closed.
    write_executable(
        &repo.path().join(".agents/resume"),
        "#!/bin/sh\nsleep 30 &\necho $! > child.pid\nwait\n",
    );
    let plan = ScriptPlan::discover(repo.path(), None, None).unwrap();
    let err = run_resume(repo.path(), &plan, Duration::from_millis(250))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    if let Ok(pid_str) = fs::read_to_string(repo.path().join("child.pid"))
        && let Ok(pid) = pid_str.trim().parse::<u32>()
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !process_alive(pid),
            "timed-out child process {pid} should be terminated"
        );
    }

    // Large output is bounded.
    write_executable(
        &repo.path().join(".agents/setup"),
        "#!/bin/sh\nhead -c 400000 /dev/zero | tr '\\0' 'a'\n",
    );
    let plan = ScriptPlan::discover(repo.path(), None, None).unwrap();
    let out = run_setup(repo.path(), &plan, Duration::from_secs(5))
        .await
        .unwrap()
        .unwrap();
    assert!(out.stdout.len() <= MAX_OUTPUT_BYTES + 32);
    assert!(out.stdout.ends_with("[output truncated]\n"));
}

#[test]
fn discovers_repo_self_hosting_setup_script() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let plan = ScriptPlan::discover(&repo_root, None, None).unwrap();
    assert_eq!(
        plan.setup.as_deref(),
        Some(fs::canonicalize(repo_root.join(".agents/setup")).unwrap().as_path())
    );
}
