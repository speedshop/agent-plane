#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, ErrorKind, Write},
    net::TcpListener,
    os::unix::{
        fs::{FileTypeExt, PermissionsExt, symlink},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    process::{Command, Output, Stdio},
};

fn ap(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ap"))
        .arg("--home")
        .arg(home)
        .args(args)
        .env("NOMAD_ADDR", "http://127.0.0.1:1")
        .env("NOMAD_TOKEN", "not-the-appliance-token")
        .env("NOMAD_SKIP_VERIFY", "true")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env_remove("NO_PROXY")
        .output()
        .unwrap()
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn failure(output: Output, message: &str) {
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(message),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn refuses_unsafe_homes_and_port_collisions_without_installing() {
    let lab = tempfile::tempdir().unwrap();
    let home = lab.path().join("appliance");
    failure(ap(&home, &["status"]), "run ap install first");
    assert!(!home.exists());
    failure(ap(&home, &["install", "--port", "65534"]), "1024 and 65533");
    assert!(!home.exists());

    let public = lab.path().join("public");
    fs::create_dir(&public).unwrap();
    fs::set_permissions(&public, fs::Permissions::from_mode(0o755)).unwrap();
    failure(ap(&public, &["install"]), "mode 0700");
    symlink(&public, &home).unwrap();
    failure(ap(&home, &["install"]), "mode 0700");
    assert_eq!(fs::read_dir(&public).unwrap().count(), 0);
    fs::remove_file(&home).unwrap();

    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = occupied.local_addr().unwrap().port().to_string();
    failure(ap(&home, &["install", "--port", &port]), "unavailable");
    assert_eq!(fs::read_dir(&home).unwrap().count(), 0);
    fs::write(home.join("unrelated"), "keep").unwrap();
    failure(ap(&home, &["install"]), "requires an empty appliance home");
    assert_eq!(fs::read_to_string(home.join("unrelated")).unwrap(), "keep");
}

#[test]
fn worker_streamlocal_probe_keeps_a_stale_socket_until_cleanup_without_touching_the_gateway() {
    let home = tempfile::tempdir_in("/tmp").unwrap();
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o755)).unwrap();
    failure(ap(home.path(), &["worker-streamlocal-probe"]), "mode 0700");
    assert_eq!(fs::read_dir(home.path()).unwrap().count(), 0);
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let runtime = home.path().join("cluster/services/runtime");
    fs::create_dir_all(&runtime).unwrap();
    let gateway = runtime.join("gateway.sock");
    let _gateway_listener = UnixListener::bind(&gateway).unwrap();

    for (replace_stale, unexpected_input) in [(true, false), (false, false), (false, true)] {
        let mut probe = Command::new(env!("CARGO_BIN_EXE_ap"))
            .arg("--home")
            .arg(home.path())
            .arg("worker-streamlocal-probe")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut name = String::new();
        BufReader::new(probe.stdout.take().unwrap())
            .read_line(&mut name)
            .unwrap();
        assert!(name.starts_with(".ap-ssh-"));
        let dir = home.path().join(name.trim_end());
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let socket = dir.join("socket");
        assert!(
            fs::symlink_metadata(&socket)
                .unwrap()
                .file_type()
                .is_socket()
        );
        assert_eq!(
            UnixStream::connect(&socket).unwrap_err().kind(),
            ErrorKind::ConnectionRefused
        );
        assert_eq!(
            UnixListener::bind(&socket).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );

        let _replacement = replace_stale.then(|| {
            fs::remove_file(&socket).unwrap();
            UnixListener::bind(&socket).unwrap()
        });
        if unexpected_input {
            probe.stdin.as_mut().unwrap().write_all(b"x").unwrap();
        }
        let output = probe.wait_with_output().unwrap();
        if unexpected_input {
            failure(output, "unexpected probe input");
        } else {
            success(output);
        }
        assert!(!dir.exists());
        UnixStream::connect(&gateway).unwrap();
    }
}

#[test]
fn stale_pid_record_never_signals_an_unrelated_process() {
    let lab = tempfile::tempdir().unwrap();
    let home = lab.path().join("appliance");
    let cluster = home.join("cluster");
    fs::create_dir_all(&cluster).unwrap();
    for dir in [&home, &cluster] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(
        cluster.join("agent.json"),
        r#"{"ports":{"http":14646,"rpc":14647,"serf":14648}}"#,
    )
    .unwrap();
    fs::write(cluster.join("token"), uuid::Uuid::new_v4().to_string()).unwrap();
    let mut other = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let record = cluster.join("agent-process.json");
    fs::write(
        &record,
        json!({"pid": other.id(), "started": "stale"}).to_string(),
    )
    .unwrap();
    let output = ap(&home, &["stop"]);
    let untouched = other.try_wait().unwrap().is_none();
    if untouched {
        other.kill().unwrap();
        other.wait().unwrap();
    }
    assert!(untouched);
    assert_eq!(success(output).trim(), "stopped");
    assert!(!record.exists());
}

#[test]
#[ignore = "downloads pinned upstream releases and starts a loopback-only Nomad agent"]
fn private_nomad_lifecycle() {
    let lab = Lab(tempfile::Builder::new()
        .prefix("ap-lab ")
        .tempdir_in("/tmp")
        .unwrap());
    let home = lab.0.path();
    fs::set_permissions(home, fs::Permissions::from_mode(0o700)).unwrap();
    let cluster = home.join("cluster");
    let port = free_port_range();
    let running = success(ap(home, &["install", "--port", &port.to_string()]));
    assert_eq!(success(ap(home, &["status"])), running);
    assert_eq!(success(ap(home, &["start"])), running);
    failure(ap(home, &["install"]), "requires an empty appliance home");
    assert_eq!(success(ap(home, &["status"])), running);

    let config: Value =
        serde_json::from_slice(&fs::read(cluster.join("agent.json")).unwrap()).unwrap();
    assert_eq!(config["bind_addr"], "127.0.0.1");
    assert!(config["client"].get("cpu_total_compute").is_none());
    for (offset, service) in ["http", "rpc", "serf"].into_iter().enumerate() {
        assert_eq!(
            config["advertise"][service],
            format!("127.0.0.1:{}", port + offset as u16)
        );
    }

    let token = fs::read_to_string(cluster.join("token")).unwrap();
    let node_id = fs::read_to_string(cluster.join("node-id")).unwrap();
    let ca = fs::read(cluster.join("tls/nomad-agent-ca.pem")).unwrap();
    for secret in [
        "token",
        "tls/nomad-agent-ca-key.pem",
        "tls/global-cli-nomad-key.pem",
        "tls/global-server-nomad-key.pem",
    ] {
        assert_eq!(
            fs::metadata(cluster.join(secret))
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0
        );
    }
    assert!(
        !api(&cluster, port, "/v1/agent/self", false, &token)
            .status
            .success()
    );
    assert!(
        !api(&cluster, port, "/v1/agent/self", true, "wrong-token")
            .status
            .success()
    );
    let jobs = success(api(&cluster, port, "/v1/jobs", true, &token));
    assert_eq!(serde_json::from_str::<Value>(&jobs).unwrap(), json!([]));

    fs::write(cluster.join("token"), uuid::Uuid::new_v4().to_string()).unwrap();
    failure(ap(home, &["status"]), "Nomad ACL denied the request");
    fs::write(cluster.join("token"), &token).unwrap();
    fs::write(cluster.join("node-id"), uuid::Uuid::new_v4().to_string()).unwrap();
    failure(ap(home, &["status"]), "node identity does not match");
    fs::remove_file(cluster.join("node-id")).unwrap();
    failure(ap(home, &["status"]), "initialization is incomplete");
    assert_eq!(success(ap(home, &["start"])), running);
    assert_eq!(
        fs::read_to_string(cluster.join("node-id")).unwrap(),
        node_id
    );
    assert_eq!(success(ap(home, &["stop"])).trim(), "stopped");
    assert_eq!(success(ap(home, &["status"])).trim(), "stopped");
    assert_eq!(success(ap(home, &["stop"])).trim(), "stopped");
    let restarted = success(ap(home, &["start"]));
    assert!(restarted.contains(&node_id));
    assert_ne!(restarted, running);
    assert_eq!(success(ap(home, &["status"])), restarted);
    assert!(
        api(&cluster, port, "/v1/agent/self", true, &token)
            .status
            .success()
    );
    assert_eq!(fs::read_to_string(cluster.join("token")).unwrap(), token);
    assert_eq!(
        fs::read(cluster.join("tls/nomad-agent-ca.pem")).unwrap(),
        ca
    );
    println!("lab {}: {running}restarted: {restarted}", home.display());
    assert_eq!(success(ap(home, &["stop"])).trim(), "stopped");
}

#[test]
#[ignore = "needs AP_BUNDLE, nested virtualization or Apple Silicon, and access to GitHub"]
fn managed_command_survives_restart() {
    let bundle = std::env::var("AP_BUNDLE").expect("provide a trusted AP_BUNDLE directory");
    let lab = Lab(tempfile::Builder::new()
        .prefix("ap-svc")
        .tempdir_in("/tmp")
        .unwrap());
    let home = lab.0.path();
    fs::set_permissions(home, fs::Permissions::from_mode(0o700)).unwrap();
    let port = free_port_range();
    success(ap(home, &["install", "--port", &port.to_string()]));
    let deploy = [
        "deploy",
        "--bundle",
        &bundle,
        "--github",
        "octocat/Hello-World",
    ];
    success(ap(home, &deploy));
    failure(ap(home, &deploy), "already installed");
    let status = success(ap(home, &["status"]));
    assert_eq!(success(ap(home, &["start"])), status);
    for role in ["runtime", "provisioner", "broker", "dispatcher"] {
        assert!(status.contains(&format!("{role}: ready")));
    }
    let run = ap(
        home,
        &[
            "run",
            "--github",
            "octocat/Hello-World",
            "--",
            "cat README; echo isolated >&2; exit 29",
        ],
    );
    assert_eq!(run.status.code(), Some(29), "{run:?}");
    assert_eq!(run.stdout, b"Hello World!\n");
    let errors = String::from_utf8(run.stderr).unwrap();
    assert!(errors.contains("isolated"));
    let id = errors
        .lines()
        .find_map(|s| s.strip_prefix("Sandbox: "))
        .unwrap();
    let key = fs::read(home.join("operator-private.pem")).unwrap();
    let upgrade = |role| ap(home, &["upgrade", role, "--bundle", &bundle]);
    failure(upgrade("runtime"), "stop the appliance");
    failure(upgrade("../runtime"), "expected dispatcher");
    success(upgrade("dispatcher"));
    assert_eq!(success(ap(home, &["status"])), status);
    success(ap(home, &["stop"]));
    success(upgrade("runtime"));
    success(ap(home, &["start"]));
    assert_eq!(key, fs::read(home.join("operator-private.pem")).unwrap());
    let result = ap(home, &["sandbox", id]);
    assert_eq!(result.status.code(), Some(29), "{result:?}");
    assert_eq!(result.stdout, run.stdout);
    assert_eq!(result.stderr, b"isolated\n");
}

#[test]
fn externally_supervised_worker_enrolls_without_agent_or_management_credentials() {
    use ed25519_dalek::{SigningKey, pkcs8::EncodePublicKey};
    let lab = tempfile::tempdir_in("/tmp").unwrap();
    let home = lab.path().join("worker");
    let cluster = home.join("cluster");
    let bundle = lab.path().join("bundle");
    fs::create_dir_all(&cluster).unwrap();
    for dir in [&home, &cluster] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::create_dir(&bundle).unwrap();
    fs::write(cluster.join("runtime-only"), "1").unwrap();
    fs::write(
        bundle.join("ap-runtime"),
        r#"#!/bin/sh
set -eu
test -z "${NOMAD_TOKEN+x}${NOMAD_ADDR+x}${NOMAD_SKIP_VERIFY+x}${HTTPS_PROXY+x}"
test -f "$1/runtime.json"
test -f "$1/provisioner.token"
printf '%s' "$1"
"#,
    )
    .unwrap();
    failure(ap(&home, &["status"]), "worker not enrolled");
    failure(ap(&home, &["stop"]), "stop it through its supervisor");
    let public = SigningKey::from_bytes(&[7; 32])
        .verifying_key()
        .to_public_key_pem(Default::default())
        .unwrap();
    let mut enrollment =
        json!({"host_id":uuid::Uuid::new_v4(),"broker":public,"token":"a".repeat(64)});
    let enroll = |value: &Value| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ap"))
            .arg("--home")
            .arg(&home)
            .args(["worker", "--bundle"])
            .arg(&bundle)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(value.to_string().as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    success(enroll(&enrollment));
    success(enroll(&enrollment));
    enrollment["host_id"] = json!(uuid::Uuid::new_v4());
    failure(
        enroll(&enrollment),
        "refusing to change existing enrollment",
    );
    assert_eq!(
        success(ap(&home, &["start"])),
        cluster
            .canonicalize()
            .unwrap()
            .join("services/runtime")
            .to_str()
            .unwrap()
    );
    for path in [
        "bin/nomad",
        "existing-nomad.json",
        "agent.json",
        "token",
        "tls",
        "services/broker",
    ] {
        assert!(!cluster.join(path).exists());
    }
    fs::write(cluster.join("existing-nomad.json"), "{}").unwrap();
    failure(ap(&home, &["start"]), "invalid runtime-only installation");
}

#[test]
fn rejects_unsafe_worker_commands_before_contacting_a_host() {
    let lab = tempfile::tempdir().unwrap();
    fs::set_permissions(lab.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let config = lab.path().join("worker.json");
    let base = json!({"host":"worker.local","port":22,"user":"worker","identity":"/key",
        "known_hosts":"/hosts","ap":"/bin/ap","home":"/home/worker/plane","bundle":"/release"});
    for (field, input, message) in [
        ("host", "-oProxyCommand=id", "invalid worker host or user"),
        ("user", "not@worker", "invalid worker host or user"),
        ("home", "/tmp/a;id", "worker paths must be absolute"),
        ("ap", "/tmp/ap$(id)", "worker paths must be absolute"),
        ("bundle", "/release\nid", "worker paths must be absolute"),
        ("known_hosts", "/hosts%h", "worker paths must be absolute"),
    ] {
        let mut bad = base.clone();
        bad[field] = json!(input);
        fs::write(&config, serde_json::to_vec(&bad).unwrap()).unwrap();
        let output = ap(
            lab.path(),
            &[
                "deploy",
                "--bundle",
                "/release",
                "--github",
                "octocat/Hello-World",
                "--worker",
                config.to_str().unwrap(),
            ],
        );
        failure(output, message);
    }
}

struct Lab(tempfile::TempDir);

impl Drop for Lab {
    fn drop(&mut self) {
        if self.0.path().join("cluster").exists() && !ap(self.0.path(), &["stop"]).status.success()
        {
            self.0.disable_cleanup(true);
            eprintln!("could not stop test agent at {}", self.0.path().display());
        }
    }
}

fn free_port_range() -> u16 {
    (0..100)
        .find_map(|_| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let _rpc = TcpListener::bind(("127.0.0.1", port.checked_add(1)?)).ok()?;
            let _serf = TcpListener::bind(("127.0.0.1", port.checked_add(2)?)).ok()?;
            let _udp = std::net::UdpSocket::bind(("127.0.0.1", port + 2)).ok()?;
            Some(port)
        })
        .expect("three free loopback ports")
}

fn api(cluster: &Path, port: u16, path: &str, certificate: bool, token: &str) -> Output {
    let mut curl = Command::new("curl");
    curl.current_dir(cluster)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args([
            "-qfsS",
            "--max-time",
            "3",
            "--cacert",
            "tls/nomad-agent-ca.pem",
            "--config",
            "-",
        ]);
    if certificate {
        curl.args([
            "--cert",
            "tls/global-cli-nomad.pem",
            "--key",
            "tls/global-cli-nomad-key.pem",
        ]);
    }
    let mut child = curl
        .arg(format!("https://127.0.0.1:{port}{path}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        child.stdin.take().unwrap(),
        "header = \"X-Nomad-Token: {token}\""
    )
    .unwrap();
    child.wait_with_output().unwrap()
}
