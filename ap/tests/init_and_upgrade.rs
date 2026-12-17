#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use ed25519_dalek::{
    SigningKey,
    pkcs8::{DecodePrivateKey, EncodePublicKey},
};
use serde_json::json;
use std::{
    fs::{self, Permissions},
    io,
    net::TcpListener,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn ap_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ap")
}

fn reserve_loopback_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral loopback port");
    listener.local_addr().unwrap().port()
}

fn write_executable(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).expect("write script");
    fs::set_permissions(&path, Permissions::from_mode(0o700)).expect("chmod script");
    path
}

#[allow(unsafe_code)]
fn pid_alive(pid: i32) -> bool {
    // SAFETY: `kill(pid, 0)` only probes process existence without delivering a signal.
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct PidGuard(Option<i32>);

impl Drop for PidGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if let Some(pid) = self.0.take() {
            // SAFETY: `pid` is the PID of a test-spawned process tracked by `PidGuard`.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

fn walk_contains_nomad(root: &Path) -> bool {
    let Ok(entries) = fs::read_dir(root) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.contains("nomad") {
            return true;
        }
        let path = entry.path();
        if path.is_dir() && walk_contains_nomad(&path) {
            return true;
        }
    }
    false
}

#[test]
fn ap_init_creates_private_home_keypair_catalog_manifest_and_unit_without_nomad() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let home = tmp.path().join("appliance-home");

    let out = Command::new(ap_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "init",
            "--skip-download",
            "--no-register",
        ])
        .output()
        .expect("run ap init");
    assert!(
        out.status.success(),
        "ap init failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let home_meta = fs::symlink_metadata(&home).expect("stat home");
    assert!(home_meta.is_dir());
    assert_eq!(home_meta.mode() & 0o777, 0o700);

    // Operator Ed25519 keypair + bearer token
    let priv_path = home.join("operator-private.pem");
    let pub_path = home.join("operator.pem");
    let token_path = home.join("operator.token");

    assert_eq!(
        fs::symlink_metadata(&priv_path).unwrap().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::symlink_metadata(&token_path).unwrap().mode() & 0o777,
        0o600
    );

    let priv_pem = fs::read_to_string(&priv_path).unwrap();
    let pub_pem = fs::read_to_string(&pub_path).unwrap();
    let token = fs::read_to_string(&token_path).unwrap();
    assert!(token.trim().len() >= 32);

    let signing =
        SigningKey::from_pkcs8_pem(priv_pem.trim()).expect("valid PKCS#8 Ed25519 private key");
    let derived_pub = signing
        .verifying_key()
        .to_public_key_pem(Default::default())
        .unwrap();
    assert_eq!(pub_pem.trim(), derived_pub.trim());

    // Starter local Git template catalog
    let catalog = home.join("catalog");
    assert!(
        catalog.join(".git").is_dir(),
        "catalog should be a git repo"
    );
    let projects_yml = fs::read_to_string(catalog.join("projects.yml")).unwrap();
    assert!(projects_yml.contains("owner: \"*\""));
    assert!(projects_yml.contains("visibility: public"));
    assert!(projects_yml.contains("name: scratch"));
    let default_tpl = fs::read_to_string(catalog.join("templates/default.yml")).unwrap();
    assert!(default_tpl.contains("name: default"));

    let git_log = Command::new("git")
        .args(["-C", catalog.to_str().unwrap(), "log", "-1", "--oneline"])
        .output()
        .expect("git log on starter catalog");
    assert!(
        git_log.status.success(),
        "git log failed: {}",
        String::from_utf8_lossy(&git_log.stderr)
    );

    // Daemon manifest + OS service unit
    let manifest_path = home.join("daemon/services.json");
    assert_eq!(
        fs::symlink_metadata(&manifest_path).unwrap().mode() & 0o777,
        0o600
    );
    let manifest_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    assert!(manifest_json["services"].is_array());

    #[cfg(target_os = "macos")]
    let unit_path = home.join("daemon/dev.agent-plane.daemon.plist");
    #[cfg(target_os = "linux")]
    let unit_path = home.join("daemon/agent-plane-daemon.service");

    assert!(
        unit_path.is_file(),
        "missing OS service unit at {}",
        unit_path.display()
    );
    assert_eq!(
        fs::symlink_metadata(&unit_path).unwrap().mode() & 0o777,
        0o600
    );
    let unit_content = fs::read_to_string(&unit_path).unwrap();
    assert!(unit_content.contains("daemon"));
    assert!(unit_content.contains(home.canonicalize().unwrap().to_str().unwrap()));

    // No Nomad installation or cluster files
    assert!(!home.join("cluster").exists());
    assert!(!walk_contains_nomad(&home));

    // Idempotency: running ap init again preserves existing keypair and token
    let out2 = Command::new(ap_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "init",
            "--skip-download",
            "--no-register",
        ])
        .output()
        .expect("run second ap init");
    assert!(out2.status.success());
    assert_eq!(fs::read_to_string(&priv_path).unwrap(), priv_pem);
    assert_eq!(fs::read_to_string(&pub_path).unwrap(), pub_pem);
    assert_eq!(fs::read_to_string(&token_path).unwrap(), token);
}

#[test]
fn ap_init_with_bundle_populates_daemon_manifest() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let home = tmp.path().join("home");
    let bundle = tmp.path().join("bundle");
    fs::create_dir(&bundle).unwrap();
    fs::write(
        bundle.join("services.json"),
        serde_json::to_vec_pretty(&json!({
            "services": [
                {
                    "name": "dispatcher",
                    "command": "/bin/sleep",
                    "args": ["60"],
                    "version": "1.2.3"
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let out = Command::new(ap_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "init",
            "--bundle",
            bundle.to_str().unwrap(),
            "--no-register",
        ])
        .output()
        .expect("run ap init --bundle");
    assert!(
        out.status.success(),
        "ap init --bundle failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(home.join("daemon/services.json")).unwrap()).unwrap();
    assert_eq!(manifest["services"][0]["name"], "dispatcher");
    assert_eq!(manifest["services"][0]["version"], "1.2.3");
    assert!(!walk_contains_nomad(&home));
}

fn health_server_script(
    port: u16,
    status_code: u16,
    body: &str,
    detached_pid_file: Option<&Path>,
) -> String {
    let detach_block = match detached_pid_file {
        Some(pid_file) => format!(
            concat!(
                "p = subprocess.Popen(['/bin/sleep', '60'], start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n",
                "with open({:?}, 'w') as f:\n",
                "    f.write(str(p.pid))\n",
            ),
            pid_file.to_str().unwrap()
        ),
        None => String::new(),
    };
    format!(
        concat!(
            "#!/usr/bin/env python3\n",
            "import http.server, socketserver, subprocess\n",
            "{detach_block}",
            "class ReusableTCPServer(socketserver.TCPServer):\n",
            "    allow_reuse_address = True\n",
            "class Handler(http.server.BaseHTTPRequestHandler):\n",
            "    def do_GET(self):\n",
            "        self.send_response({status_code})\n",
            "        self.end_headers()\n",
            "        self.wfile.write({body:?}.encode('utf-8'))\n",
            "    def log_message(self, format, *args):\n",
            "        pass\n",
            "with ReusableTCPServer(('127.0.0.1', {port}), Handler) as httpd:\n",
            "    httpd.serve_forever()\n",
        ),
        detach_block = detach_block,
        status_code = status_code,
        body = body,
        port = port,
    )
}

#[test]
fn ap_daemon_and_upgrade_succeeds_rolls_back_on_broken_healthcheck_and_leaves_detached_process_alive()
 {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let home = tmp.path().join("home");
    let scripts_dir = tmp.path().join("scripts");
    fs::create_dir(&scripts_dir).unwrap();

    let init_out = Command::new(ap_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "init",
            "--skip-download",
            "--no-register",
        ])
        .output()
        .expect("run ap init");
    assert!(
        init_out.status.success(),
        "ap init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let port = reserve_loopback_port();
    let detached_pid_file = tmp.path().join("detached.pid");

    let v1_script = write_executable(
        &scripts_dir,
        "svc_v1.py",
        &health_server_script(port, 200, "v1", Some(&detached_pid_file)),
    );
    let v2_script = write_executable(
        &scripts_dir,
        "svc_v2.py",
        &health_server_script(port, 200, "v2", None),
    );
    let broken_script = write_executable(
        &scripts_dir,
        "svc_broken.py",
        &health_server_script(port, 500, "broken", None),
    );

    let health_url = format!("http://127.0.0.1:{port}/health");
    let v1_manifest = json!({
        "services": [
            {
                "name": "dispatcher",
                "command": v1_script.to_str().unwrap(),
                "args": [],
                "version": "1.0.0",
                "health": {
                    "type": "http",
                    "url": health_url
                }
            }
        ]
    });
    let manifest_path = home.join("daemon/services.json");
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&v1_manifest).unwrap(),
    )
    .unwrap();
    fs::set_permissions(&manifest_path, Permissions::from_mode(0o600)).unwrap();

    // Boot real `ap daemon`
    let daemon_child = Command::new(ap_bin())
        .args(["--home", home.to_str().unwrap(), "daemon"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn ap daemon");
    let mut daemon_guard = ChildGuard(Some(daemon_child));

    // Wait for daemon socket, detached PID file, and healthy status
    let socket = home.join("daemon/daemon.sock");
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if socket.exists() && detached_pid_file.exists() {
            let status_out = Command::new(ap_bin())
                .args(["--home", home.to_str().unwrap(), "status"])
                .output()
                .expect("run ap status");
            let stdout = String::from_utf8_lossy(&status_out.stdout);
            if status_out.status.success()
                && stdout.contains("dispatcher")
                && stdout.contains("health=Healthy")
                && stdout.contains("version=1.0.0")
            {
                break;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }

    let detached_pid: i32 = fs::read_to_string(&detached_pid_file)
        .unwrap_or_else(|e| {
            let log = fs::read_to_string(home.join("daemon/logs/dispatcher.log"))
                .unwrap_or_else(|le| format!("<no log: {le}>"));
            panic!(
                "detached.pid missing ({e}); socket exists={}; dispatcher.log={log}",
                socket.exists()
            );
        })
        .trim()
        .parse()
        .expect("valid detached PID");
    let _pid_guard = PidGuard(Some(detached_pid));
    assert!(pid_alive(detached_pid), "detached process should be alive");

    // 1. Successful upgrade via `ap upgrade --bundle <DIR>`
    let bundle_v2 = tmp.path().join("bundle-v2");
    fs::create_dir(&bundle_v2).unwrap();
    fs::write(
        bundle_v2.join("services.json"),
        serde_json::to_vec_pretty(&json!({
            "services": [
                {
                    "name": "dispatcher",
                    "command": v2_script.to_str().unwrap(),
                    "args": [],
                    "version": "2.0.0",
                    "health": {
                        "type": "http",
                        "url": health_url
                    }
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let up_v2 = Command::new(ap_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "upgrade",
            "--bundle",
            bundle_v2.to_str().unwrap(),
            "--timeout-ms",
            "5000",
        ])
        .output()
        .expect("run ap upgrade --bundle");
    assert!(
        up_v2.status.success(),
        "ap upgrade v2 failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&up_v2.stdout),
        String::from_utf8_lossy(&up_v2.stderr)
    );
    assert!(String::from_utf8_lossy(&up_v2.stdout).contains("upgraded dispatcher -> 2.0.0"));
    assert!(
        pid_alive(detached_pid),
        "detached process must survive successful upgrade"
    );

    let status_v2 = Command::new(ap_bin())
        .args(["--home", home.to_str().unwrap(), "status"])
        .output()
        .expect("run ap status after v2");
    assert!(status_v2.status.success());
    let status_v2_out = String::from_utf8_lossy(&status_v2.stdout);
    assert!(status_v2_out.contains("version=2.0.0"));
    assert!(status_v2_out.contains("health=Healthy"));

    // 2. Broken healthcheck upgrade via `ap upgrade --manifest <JSON> --service dispatcher`
    //    must fail, surface automatic rollback, keep v2.0.0 healthy, and leave detached PID alive!
    let broken_manifest = tmp.path().join("broken-manifest.json");
    fs::write(
        &broken_manifest,
        serde_json::to_vec_pretty(&json!({
            "services": [
                {
                    "name": "dispatcher",
                    "command": broken_script.to_str().unwrap(),
                    "args": [],
                    "version": "3.0.0-broken",
                    "health": {
                        "type": "http",
                        "url": health_url
                    }
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let up_broken = Command::new(ap_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "upgrade",
            "--manifest",
            broken_manifest.to_str().unwrap(),
            "--service",
            "dispatcher",
            "--timeout-ms",
            "1000",
        ])
        .output()
        .expect("run ap upgrade --manifest broken");
    assert!(
        !up_broken.status.success(),
        "broken upgrade must exit non-zero"
    );
    let broken_stderr = String::from_utf8_lossy(&up_broken.stderr);
    assert!(
        broken_stderr.contains("rolled back") && broken_stderr.contains("2.0.0"),
        "expected rollback message in stderr, got: {broken_stderr}"
    );
    assert!(
        pid_alive(detached_pid),
        "detached process must survive failed upgrade + rollback"
    );

    let status_after_rollback = Command::new(ap_bin())
        .args(["--home", home.to_str().unwrap(), "status"])
        .output()
        .expect("run ap status after rollback");
    assert!(status_after_rollback.status.success());
    let rollback_out = String::from_utf8_lossy(&status_after_rollback.stdout);
    assert!(
        rollback_out.contains("version=2.0.0") && rollback_out.contains("health=Healthy"),
        "expected rolled-back v2.0.0 healthy, got: {rollback_out}"
    );

    // 3. Stop daemon cleanly and verify detached process is still untouched
    let stop_out = Command::new(ap_bin())
        .args(["--home", home.to_str().unwrap(), "stop"])
        .output()
        .expect("run ap stop");
    assert!(
        stop_out.status.success(),
        "ap stop failed: {}",
        String::from_utf8_lossy(&stop_out.stderr)
    );
    if let Some(mut child) = daemon_guard.0.take() {
        let exit = child.wait().expect("wait for daemon exit");
        assert!(exit.success(), "daemon should exit cleanly on stop");
    }
    assert!(
        pid_alive(detached_pid),
        "detached process must survive daemon stop"
    );
}
