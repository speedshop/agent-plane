use ap_runtime::{
    lease::{Lease, MAX_SCRIPT_BYTES},
    scripts::{
        DEFAULT_RESUME_PATH, DEFAULT_SETUP_PATH, ScriptSource, guest_hook_with_catalog_fallback,
        select_script,
    },
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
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

fn base_snapshot_build_lease() -> Value {
    let now = now_secs();
    json!({
        "aud": "runtime-test",
        "jti": "1".repeat(32),
        "sub": "2".repeat(32),
        "iat": now - 1,
        "exp": now + 60,
        "repository": "speedshop/agent-plane",
        "cpus": 2,
        "memory_mib": 1024,
        "snapshot": {
            "project": "speedshop/agent-plane",
            "compartment": "speedshop",
            "build": true
        }
    })
}

fn init_git_repo(dir: &Path) {
    let status = Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir)
        .status()
        .expect("git init");
    assert!(status.success());
    let status = Command::new("git")
        .args(["config", "user.name", "Test"])
        .current_dir(dir)
        .status()
        .expect("git config user.name");
    assert!(status.success());
    let status = Command::new("git")
        .args(["config", "user.email", "test@example.com"])
        .current_dir(dir)
        .status()
        .expect("git config user.email");
    assert!(status.success());
    fs::write(dir.join("README.md"), "hello\n").unwrap();
    let status = Command::new("git")
        .args(["add", "README.md"])
        .current_dir(dir)
        .status()
        .expect("git add");
    assert!(status.success());
    let status = Command::new("git")
        .args(["commit", "-q", "-m", "initial"])
        .current_dir(dir)
        .status()
        .expect("git commit");
    assert!(status.success());
}

fn git_status_porcelain(dir: &Path) -> String {
    let out = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(dir)
        .output()
        .expect("git status");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn run_guest_hook(repo: &Path, hook_path: &str, catalog_body: &str) -> std::process::Output {
    let mut child = Command::new("/bin/sh")
        .args([
            "-ec",
            guest_hook_with_catalog_fallback(),
            "sh",
            hook_path,
        ])
        .current_dir(repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn /bin/sh");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(catalog_body.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[tokio::test]
async fn lease_verify_accepts_valid_and_omitted_setup_and_resume_scripts() {
    let key = SigningKey::from_bytes(&[31u8; 32]);
    let verifying = key.verifying_key();

    // Legacy lease omitting setup_script and resume_script.
    let legacy = base_snapshot_build_lease();
    let verified = Lease::verify(&sign_lease(&key, &legacy), &verifying, "runtime-test")
        .await
        .expect("legacy lease should verify");
    assert_eq!(verified.setup_script, None);
    assert_eq!(verified.resume_script, None);

    // Valid setup_script and resume_script, including exact 64 KiB boundary.
    let mut valid = base_snapshot_build_lease();
    let max_script = "a".repeat(MAX_SCRIPT_BYTES);
    valid["setup_script"] = json!(max_script);
    valid["resume_script"] = json!("#!/bin/sh\necho resume\n");
    let verified = Lease::verify(&sign_lease(&key, &valid), &verifying, "runtime-test")
        .await
        .expect("valid scripts should verify");
    assert_eq!(verified.setup_script.as_deref(), Some(max_script.as_str()));
    assert_eq!(
        verified.resume_script.as_deref(),
        Some("#!/bin/sh\necho resume\n")
    );
}

#[tokio::test]
async fn lease_verify_rejects_empty_nul_and_oversized_scripts() {
    let key = SigningKey::from_bytes(&[37u8; 32]);
    let verifying = key.verifying_key();

    let bad_values = [
        ("empty", String::new()),
        ("whitespace-only", "   \n\t ".to_owned()),
        ("nul-byte", "echo hi\0echo bye".to_owned()),
        ("oversized", "x".repeat(MAX_SCRIPT_BYTES + 1)),
    ];

    for field in ["setup_script", "resume_script"] {
        for (label, value) in &bad_values {
            let mut payload = base_snapshot_build_lease();
            payload[field] = json!(value);
            let res = Lease::verify(&sign_lease(&key, &payload), &verifying, "runtime-test").await;
            assert!(
                res.is_err(),
                "expected Lease::verify to reject {label} {field}"
            );
        }
    }
}

#[test]
fn select_script_prefers_repo_over_catalog_and_never_composes_both() {
    assert_eq!(
        select_script(true, Some("echo catalog")),
        ScriptSource::Repo
    );
    assert_eq!(select_script(true, None), ScriptSource::Repo);
    assert_eq!(
        select_script(false, Some("echo catalog")),
        ScriptSource::Catalog("echo catalog")
    );
    assert_eq!(select_script(false, None), ScriptSource::None);
}

#[test]
fn guest_hook_runs_only_repo_script_when_both_exist_and_keeps_repo_clean() {
    let repo = TempDir::new().unwrap();
    init_git_repo(repo.path());

    fs::create_dir_all(repo.path().join(".agents")).unwrap();
    let setup_path = repo.path().join(DEFAULT_SETUP_PATH);
    fs::write(&setup_path, "#!/bin/sh\necho from-repo\n").unwrap();
    fs::set_permissions(&setup_path, fs::Permissions::from_mode(0o755)).unwrap();
    Command::new("git")
        .args(["add", DEFAULT_SETUP_PATH])
        .current_dir(repo.path())
        .status()
        .unwrap();
    Command::new("git")
        .args(["commit", "-q", "-m", "add repo setup"])
        .current_dir(repo.path())
        .status()
        .unwrap();

    let out = run_guest_hook(
        repo.path(),
        DEFAULT_SETUP_PATH,
        "#!/bin/sh\necho from-catalog\nexit 99\n",
    );
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.trim(), "from-repo");
    assert!(!stdout.contains("from-catalog"));
    assert_eq!(git_status_porcelain(repo.path()), "");
}

#[test]
fn guest_hook_runs_catalog_script_when_repo_lacks_hook_without_dirtying_repo() {
    let repo = TempDir::new().unwrap();
    init_git_repo(repo.path());

    // With shebang.
    let out = run_guest_hook(
        repo.path(),
        DEFAULT_SETUP_PATH,
        "#!/bin/sh\nset -eu\nprintf 'catalog:%s\n' \"$(basename \"$(pwd)\")\"\n",
    );
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .starts_with("catalog:")
    );
    assert_eq!(git_status_porcelain(repo.path()), "");

    // Without shebang (plain shell script) on resume hook.
    let out = run_guest_hook(
        repo.path(),
        DEFAULT_RESUME_PATH,
        "printf 'resume-no-shebang\n'",
    );
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "resume-no-shebang"
    );
    assert_eq!(git_status_porcelain(repo.path()), "");

    // Failing catalog script propagates non-zero exit code.
    let out = run_guest_hook(repo.path(), DEFAULT_SETUP_PATH, "#!/bin/sh\nexit 17\n");
    assert_eq!(out.status.code(), Some(17));
    assert_eq!(git_status_porcelain(repo.path()), "");
}

#[tokio::test]
async fn command_lease_with_catalog_setup_or_gh_standin_requires_standalone_path() {
    let key = SigningKey::from_bytes(&[19u8; 32]);
    let verifying = key.verifying_key();
    let now = now_secs();

    let base_cmd = json!({
        "aud": "runtime-test",
        "jti": "3".repeat(32),
        "sub": "4".repeat(32),
        "iat": now - 1,
        "exp": now + 60,
        "repository": "speedshop/speedshop",
        "cpus": 1,
        "memory_mib": 512,
        "command": "gh --version"
    });

    // Plain command lease without setup/resume/skip_setup/gh-standin can use machine::run.
    let plain = Lease::verify(&sign_lease(&key, &base_cmd), &verifying, "runtime-test")
        .await
        .expect("plain command lease");
    assert!(!plain.requires_standalone());

    // Command lease with catalog setup_script must route to workspace::standalone.
    let mut with_setup = base_cmd.clone();
    with_setup["setup_script"] = json!("#!/bin/sh\napt-get install -y gh\n");
    let lease_setup = Lease::verify(&sign_lease(&key, &with_setup), &verifying, "runtime-test")
        .await
        .expect("setup command lease");
    assert!(lease_setup.requires_standalone());

    // Command lease with catalog resume_script must route to workspace::standalone.
    let mut with_resume = base_cmd.clone();
    with_resume["resume_script"] = json!("#!/bin/sh\necho resume\n");
    let lease_resume = Lease::verify(&sign_lease(&key, &with_resume), &verifying, "runtime-test")
        .await
        .expect("resume command lease");
    assert!(lease_resume.requires_standalone());

    // Command lease with skip_setup=true must route to workspace::standalone.
    let mut with_skip = base_cmd.clone();
    with_skip["skip_setup"] = json!(true);
    let lease_skip = Lease::verify(&sign_lease(&key, &with_skip), &verifying, "runtime-test")
        .await
        .expect("skip_setup command lease");
    assert!(lease_skip.requires_standalone());

    // Command lease with GitHub stand-in token must route to workspace::standalone (starts gh TLS proxy).
    let mut with_gh = base_cmd.clone();
    with_gh["git"] = json!({ "stand_in_token": "ap_si_test_token_1234" });
    let lease_gh = Lease::verify(&sign_lease(&key, &with_gh), &verifying, "runtime-test")
        .await
        .expect("gh stand-in command lease");
    assert!(lease_gh.requires_standalone());
}
