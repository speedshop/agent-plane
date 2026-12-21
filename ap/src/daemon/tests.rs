use super::client::{render_launchd_plist, render_systemd_unit};
use super::supervisor::compute_backoff;
use super::types::{DaemonStatus, StopResponse, UpgradeResponse};
use super::*;
use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, Permissions},
    io,
    net::TcpListener,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::Notify, time::sleep};

fn test_config() -> DaemonConfig {
    DaemonConfig {
        initial_backoff: Duration::from_millis(30),
        max_backoff: Duration::from_millis(120),
        stop_timeout: Duration::from_secs(2),
        default_upgrade_timeout: Duration::from_secs(3),
        poll_interval: Duration::from_millis(20),
        startup_grace: Duration::from_millis(80),
        healthy_reset_after: Duration::from_secs(60),
    }
}

fn make_private_daemon_dir() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("d");
    DirBuilder::new().mode(0o700).create(&dir).unwrap();
    (tmp, dir)
}

async fn send_control_request(
    socket: &Path,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> (u16, Vec<u8>) {
    let client = reqwest::Client::builder()
        .unix_socket(socket.to_path_buf())
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut req = client
        .request(method.parse().unwrap(), format!("http://localhost{path}"))
        .header("Content-Type", "application/json");
    if let Some(payload) = body {
        req = req.body(payload.to_vec());
    }
    let resp = req.send().await.unwrap();
    let code = resp.status().as_u16();
    let bytes = resp.bytes().await.unwrap().to_vec();
    (code, bytes)
}

fn reserve_loopback_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.local_addr().unwrap().port()
}

fn write_executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
    path
}

#[allow(unsafe_code)]
fn pid_alive(pid: i32) -> bool {
    // SAFETY: `kill(pid, 0)` only checks process existence without delivering a signal.
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[test]
fn backoff_is_exponential_and_bounded() {
    let init = Duration::from_millis(100);
    let max = Duration::from_millis(500);
    assert_eq!(compute_backoff(init, max, 0), Duration::ZERO);
    assert_eq!(compute_backoff(init, max, 1), Duration::from_millis(100));
    assert_eq!(compute_backoff(init, max, 2), Duration::from_millis(200));
    assert_eq!(compute_backoff(init, max, 3), Duration::from_millis(400));
    assert_eq!(compute_backoff(init, max, 4), Duration::from_millis(500));
    assert_eq!(compute_backoff(init, max, 100), Duration::from_millis(500));
}

#[tokio::test]
async fn daemon_supervises_services_reports_status_and_stops_cleanly_without_touching_detached_processes()
 {
    let (_tmp, daemon_dir) = make_private_daemon_dir();
    let detached_pid_file = daemon_dir.join("detached.pid");

    let svc_script = write_executable_script(
        &daemon_dir,
        "svc.sh",
        &format!(
            "#!/bin/sh\n\
             /usr/bin/python3 -c 'import os, subprocess, sys; p = subprocess.Popen([\"/bin/sleep\", \"30\"], start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); open(sys.argv[1], \"w\").write(str(p.pid))' \"{}\"\n\
             exec /bin/sleep 30\n",
            detached_pid_file.display()
        ),
    );

    let manifest = Manifest {
        services: vec![ServiceSpec {
            name: "dispatcher".to_owned(),
            command: svc_script.to_string_lossy().into_owned(),
            args: vec![],
            env: BTreeMap::new(),
            working_dir: None,
            version: "1.0.0".to_owned(),
            health: None,
        }],
    };
    manifest
        .save_atomic(&daemon_dir.join(MANIFEST_FILE))
        .unwrap();

    let ready = Arc::new(Notify::new());
    let daemon_handle = tokio::spawn(serve_daemon(
        daemon_dir.clone(),
        test_config(),
        Some(Arc::clone(&ready)),
    ));
    ready.notified().await;

    let sock = daemon_dir.join(SOCKET_FILE);
    let sock_meta = fs::symlink_metadata(&sock).unwrap();
    assert_eq!(sock_meta.mode() & 0o777, 0o600);

    let deadline = Instant::now() + Duration::from_secs(3);
    let detached_pid: i32 = loop {
        if let Ok(contents) = fs::read_to_string(&detached_pid_file)
            && let Ok(pid) = contents.trim().parse::<i32>()
        {
            break pid;
        }
        assert!(Instant::now() < deadline, "detached PID file never written");
        sleep(Duration::from_millis(25)).await;
    };
    assert!(pid_alive(detached_pid));

    let (code, body) = send_control_request(&sock, "GET", "/v1/status", None).await;
    assert_eq!(code, 200);
    let status: DaemonStatus = serde_json::from_slice(&body).unwrap();
    assert_eq!(status.state, "running");
    assert_eq!(status.services.len(), 1);
    assert_eq!(status.services[0].name, "dispatcher");
    assert_eq!(status.services[0].version, "1.0.0");
    assert_eq!(status.services[0].state, ServiceState::Running);
    assert_eq!(status.services[0].health, HealthStatus::Healthy);
    assert_eq!(status.services[0].restart_count, 0);
    let supervised_pid = status.services[0].pid.unwrap() as i32;
    assert!(pid_alive(supervised_pid));

    let (code, body) = send_control_request(&sock, "POST", "/v1/stop", None).await;
    assert_eq!(code, 200);
    let stop_resp: StopResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(stop_resp.status, "stopping");
    assert_eq!(stop_resp.stopped_services, vec!["dispatcher".to_owned()]);

    daemon_handle.await.unwrap().unwrap();
    assert!(!sock.exists());

    assert!(!pid_alive(supervised_pid));
    assert!(
        pid_alive(detached_pid),
        "detached process must not be killed by POST /v1/stop"
    );

    #[allow(unsafe_code)]
    // SAFETY: `detached_pid` is the PID of the test-spawned detached helper process.
    unsafe {
        libc::kill(detached_pid, libc::SIGKILL);
    }
}

#[tokio::test]
async fn daemon_restarts_crashed_service_with_backoff() {
    let (_tmp, daemon_dir) = make_private_daemon_dir();
    let counter_file = daemon_dir.join("starts.txt");
    let crash_script = write_executable_script(
        &daemon_dir,
        "crasher.sh",
        &format!(
            "#!/bin/sh\n\
             echo x >> \"{}\"\n\
             count=$(wc -l < \"{}\")\n\
             if [ \"$count\" -lt 3 ]; then\n\
               exit 1\n\
             fi\n\
             exec /bin/sleep 30\n",
            counter_file.display(),
            counter_file.display(),
        ),
    );

    let manifest = Manifest {
        services: vec![ServiceSpec {
            name: "broker".to_owned(),
            command: crash_script.to_string_lossy().into_owned(),
            args: vec![],
            env: BTreeMap::new(),
            working_dir: None,
            version: "0.1.0".to_owned(),
            health: None,
        }],
    };
    manifest
        .save_atomic(&daemon_dir.join(MANIFEST_FILE))
        .unwrap();

    let ready = Arc::new(Notify::new());
    let daemon_handle = tokio::spawn(serve_daemon(
        daemon_dir.clone(),
        test_config(),
        Some(Arc::clone(&ready)),
    ));
    ready.notified().await;

    let sock = daemon_dir.join(SOCKET_FILE);
    let deadline = Instant::now() + Duration::from_secs(5);
    let final_status = loop {
        let (code, body) = send_control_request(&sock, "GET", "/v1/status", None).await;
        assert_eq!(code, 200);
        let status: DaemonStatus = serde_json::from_slice(&body).unwrap();
        let svc = &status.services[0];
        if svc.restart_count >= 2 && svc.state == ServiceState::Running && svc.pid.is_some() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "service did not recover after crashes: {svc:?}"
        );
        sleep(Duration::from_millis(30)).await;
    };

    assert_eq!(final_status.services[0].restart_count, 2);
    assert_eq!(final_status.services[0].health, HealthStatus::Healthy);

    let (code, _) = send_control_request(&sock, "POST", "/v1/stop", None).await;
    assert_eq!(code, 200);
    daemon_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn daemon_upgrades_healthy_service_and_rolls_back_on_failed_healthcheck() {
    let (_tmp, daemon_dir) = make_private_daemon_dir();
    let port = reserve_loopback_port();

    let http_server_script = write_executable_script(
        &daemon_dir,
        "http_svc.py",
        r#"#!/usr/bin/env python3
import http.server, socketserver, sys
port = int(sys.argv[1])
code = int(sys.argv[2])
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(code)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, format, *args):
        pass
socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(("127.0.0.1", port), Handler) as httpd:
    httpd.serve_forever()
"#,
    );

    let health = HealthCheck::Http {
        url: format!("http://127.0.0.1:{port}/health"),
        expected_status: Some(200),
    };

    let manifest = Manifest {
        services: vec![ServiceSpec {
            name: "provisioner".to_owned(),
            command: "/usr/bin/python3".to_owned(),
            args: vec![
                http_server_script.to_string_lossy().into_owned(),
                port.to_string(),
                "200".to_owned(),
            ],
            env: BTreeMap::new(),
            working_dir: None,
            version: "1.0.0".to_owned(),
            health: Some(health.clone()),
        }],
    };
    manifest
        .save_atomic(&daemon_dir.join(MANIFEST_FILE))
        .unwrap();

    let ready = Arc::new(Notify::new());
    let daemon_handle = tokio::spawn(serve_daemon(
        daemon_dir.clone(),
        test_config(),
        Some(Arc::clone(&ready)),
    ));
    ready.notified().await;

    let sock = daemon_dir.join(SOCKET_FILE);
    let deadline = Instant::now() + Duration::from_secs(5);
    let initial_pid = loop {
        let (code, body) = send_control_request(&sock, "GET", "/v1/status", None).await;
        assert_eq!(code, 200);
        let status: DaemonStatus = serde_json::from_slice(&body).unwrap();
        if status.services[0].health == HealthStatus::Healthy {
            break status.services[0].pid.unwrap();
        }
        assert!(Instant::now() < deadline, "v1.0.0 never became healthy");
        sleep(Duration::from_millis(30)).await;
    };

    let upgrade_ok = UpgradeRequest {
        name: "provisioner".to_owned(),
        command: None,
        args: Some(vec![
            http_server_script.to_string_lossy().into_owned(),
            port.to_string(),
            "200".to_owned(),
        ]),
        env: None,
        working_dir: None,
        version: "2.0.0".to_owned(),
        health: None,
        timeout_ms: Some(3000),
    };
    let (code, body) = send_control_request(
        &sock,
        "POST",
        "/v1/upgrade",
        Some(&serde_json::to_vec(&upgrade_ok).unwrap()),
    )
    .await;
    assert_eq!(
        code,
        200,
        "upgrade response: {}",
        String::from_utf8_lossy(&body)
    );
    let resp: UpgradeResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(resp.status, "upgraded");
    assert_eq!(resp.version, "2.0.0");
    assert_ne!(resp.pid.unwrap(), initial_pid);

    let saved = Manifest::load(&daemon_dir.join(MANIFEST_FILE)).unwrap();
    assert_eq!(saved.services[0].version, "2.0.0");

    let upgrade_bad = UpgradeRequest {
        name: "provisioner".to_owned(),
        command: None,
        args: Some(vec![
            http_server_script.to_string_lossy().into_owned(),
            port.to_string(),
            "500".to_owned(),
        ]),
        env: None,
        working_dir: None,
        version: "3.0.0".to_owned(),
        health: None,
        timeout_ms: Some(600),
    };
    let (code, body) = send_control_request(
        &sock,
        "POST",
        "/v1/upgrade",
        Some(&serde_json::to_vec(&upgrade_bad).unwrap()),
    )
    .await;
    assert_eq!(
        code,
        502,
        "rollback response: {}",
        String::from_utf8_lossy(&body)
    );
    let resp: UpgradeResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(resp.status, "rolled_back");
    assert_eq!(resp.version, "2.0.0");
    assert!(resp.pid.is_some());
    assert!(resp.error.is_some());

    let (code, body) = send_control_request(&sock, "GET", "/v1/status", None).await;
    assert_eq!(code, 200);
    let status: DaemonStatus = serde_json::from_slice(&body).unwrap();
    assert_eq!(status.services[0].version, "2.0.0");
    assert_eq!(status.services[0].state, ServiceState::Running);
    assert_eq!(status.services[0].health, HealthStatus::Healthy);

    let saved = Manifest::load(&daemon_dir.join(MANIFEST_FILE)).unwrap();
    assert_eq!(saved.services[0].version, "2.0.0");

    let (code, _) = send_control_request(&sock, "POST", "/v1/stop", None).await;
    assert_eq!(code, 200);
    daemon_handle.await.unwrap().unwrap();
}

#[test]
fn generates_valid_launchd_plist_and_systemd_unit_in_tempdir() {
    let tmp = tempfile::tempdir().unwrap();
    let ap_bin = Path::new("/usr/local/bin/ap");
    let home = Path::new("/Users/operator/.agent-plane-appliance");

    let plist_path = write_launchd_plist(tmp.path(), ap_bin, home).unwrap();
    assert_eq!(plist_path.file_name().unwrap(), LAUNCHD_PLIST_NAME);
    let plist = fs::read_to_string(&plist_path).unwrap();
    assert!(plist.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    assert!(plist.contains("<string>dev.agent-plane.daemon</string>"));
    assert!(plist.contains("<string>/usr/local/bin/ap</string>"));
    assert!(plist.contains("<string>--home</string>"));
    assert!(plist.contains("<string>/Users/operator/.agent-plane-appliance</string>"));
    assert!(plist.contains("<string>daemon</string>"));
    assert!(plist.contains("<key>KeepAlive</key>"));
    assert_eq!(fs::metadata(&plist_path).unwrap().mode() & 0o777, 0o600);

    let unit_path = write_systemd_unit(tmp.path(), ap_bin, home).unwrap();
    assert_eq!(unit_path.file_name().unwrap(), SYSTEMD_UNIT_NAME);
    let unit = fs::read_to_string(&unit_path).unwrap();
    assert!(unit.contains("[Unit]"));
    assert!(unit.contains("[Service]"));
    assert!(unit.contains(
        "ExecStart=\"/usr/local/bin/ap\" --home \"/Users/operator/.agent-plane-appliance\" daemon"
    ));
    assert!(unit.contains("Restart=on-failure"));
    assert!(unit.contains("[Install]"));
    assert!(unit.contains("WantedBy=default.target"));
    assert_eq!(fs::metadata(&unit_path).unwrap().mode() & 0o777, 0o600);

    assert!(render_launchd_plist(Path::new("bin/ap"), home).is_err());
    assert!(render_systemd_unit(ap_bin, Path::new("relative/home")).is_err());
    assert!(render_systemd_unit(Path::new("/bin/ap\nevil"), home).is_err());
}

#[tokio::test]
async fn daemon_supports_unix_socket_healthcheck_and_rolls_back_crashing_upgrade() {
    let (_tmp, daemon_dir) = make_private_daemon_dir();
    let svc_sock = daemon_dir.join("s.sock");

    let unix_http_script = write_executable_script(
        &daemon_dir,
        "unix_svc.py",
        r#"#!/usr/bin/env python3
import os, socket, sys
sock_path = sys.argv[1]
if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(8)
while True:
    conn, _ = srv.accept()
    conn.recv(1024)
    conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
    conn.close()
"#,
    );

    let manifest = Manifest {
        services: vec![ServiceSpec {
            name: "model".to_owned(),
            command: "/usr/bin/python3".to_owned(),
            args: vec![
                unix_http_script.to_string_lossy().into_owned(),
                svc_sock.to_string_lossy().into_owned(),
            ],
            env: BTreeMap::new(),
            working_dir: None,
            version: "1.0.0".to_owned(),
            health: Some(HealthCheck::UnixHttp {
                socket: svc_sock.clone(),
                path: "/health".to_owned(),
                expected_status: Some(204),
            }),
        }],
    };
    manifest
        .save_atomic(&daemon_dir.join(MANIFEST_FILE))
        .unwrap();

    let ready = Arc::new(Notify::new());
    let daemon_handle = tokio::spawn(serve_daemon(
        daemon_dir.clone(),
        test_config(),
        Some(Arc::clone(&ready)),
    ));
    ready.notified().await;

    let sock = daemon_dir.join(SOCKET_FILE);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let (code, body) = send_control_request(&sock, "GET", "/v1/status", None).await;
        assert_eq!(code, 200);
        let status: DaemonStatus = serde_json::from_slice(&body).unwrap();
        if status.services[0].health == HealthStatus::Healthy {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "unix_http service never became healthy"
        );
        sleep(Duration::from_millis(30)).await;
    }

    let crash_upgrade = UpgradeRequest {
        name: "model".to_owned(),
        command: Some("/bin/sh".to_owned()),
        args: Some(vec!["-c".to_owned(), "exit 42".to_owned()]),
        env: None,
        working_dir: None,
        version: "2.0.0-broken".to_owned(),
        health: None,
        timeout_ms: Some(2000),
    };
    let (code, body) = send_control_request(
        &sock,
        "POST",
        "/v1/upgrade",
        Some(&serde_json::to_vec(&crash_upgrade).unwrap()),
    )
    .await;
    assert_eq!(code, 502);
    let resp: UpgradeResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(resp.status, "rolled_back");
    assert_eq!(resp.version, "1.0.0");

    let unknown_upgrade = UpgradeRequest {
        name: "nonexistent".to_owned(),
        command: None,
        args: None,
        env: None,
        working_dir: None,
        version: "2.0.0".to_owned(),
        health: None,
        timeout_ms: None,
    };
    let (code, _) = send_control_request(
        &sock,
        "POST",
        "/v1/upgrade",
        Some(&serde_json::to_vec(&unknown_upgrade).unwrap()),
    )
    .await;
    assert_eq!(code, 404);

    let (code, _) = send_control_request(&sock, "POST", "/v1/stop", None).await;
    assert_eq!(code, 200);
    daemon_handle.await.unwrap().unwrap();
}
