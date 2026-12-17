#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, ErrorKind, Write},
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
fn refuses_unsafe_homes_and_bare_install_without_installing() {
    let lab = tempfile::tempdir().unwrap();
    let home = lab.path().join("appliance");
    failure(ap(&home, &["status"]), "run ap install first");
    assert!(!home.exists());
    failure(ap(&home, &["install"]), "--nomad");
    assert!(!home.exists());

    let public = lab.path().join("public");
    fs::create_dir(&public).unwrap();
    fs::set_permissions(&public, fs::Permissions::from_mode(0o755)).unwrap();
    failure(ap(&public, &["install", "--runtime-only"]), "mode 0700");
    symlink(&public, &home).unwrap();
    failure(ap(&home, &["install", "--runtime-only"]), "mode 0700");
    assert_eq!(fs::read_dir(&public).unwrap().count(), 0);
    fs::remove_file(&home).unwrap();

    fs::create_dir(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(home.join("unrelated"), "keep").unwrap();
    failure(
        ap(&home, &["install", "--runtime-only"]),
        "requires an empty appliance home",
    );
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
