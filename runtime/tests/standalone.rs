#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey, pkcs8::EncodePublicKey};
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixStream,
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Barrier,
    thread::{self, sleep},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tempfile::TempDir;

#[path = "standalone/demand.rs"]
mod demand;
#[path = "standalone/nomad.rs"]
mod nomad;
#[path = "standalone/preview.rs"]
mod preview;
#[path = "standalone/snapshot.rs"]
mod snapshot;

const TOKEN: &str = "test-only-runtime-provisioner-service";
const ID: &str = "11111111111111111111111111111111";

struct Server {
    dir: TempDir,
    process: Child,
    signer: SigningKey,
    events: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        self.process.wait().unwrap();
    }
}

fn start(dir: &TempDir) -> Child {
    start_with_umask(dir, None)
}

fn start_with_umask(dir: &TempDir, umask: Option<libc::mode_t>) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ap-runtime"));
    command.arg(dir.path());
    if let Some(umask) = umask {
        // SAFETY: The `pre_exec` closure only calls async-signal-safe `libc::umask`.
        #[allow(unsafe_code)]
        unsafe {
            command.pre_exec(move || {
                libc::umask(umask);
                Ok(())
            });
        }
    }
    let mut child = command.spawn().unwrap();
    for _ in 0..500 {
        assert!(child.try_wait().unwrap().is_none());
        if UnixStream::connect(dir.path().join("runtime.sock")).is_ok() {
            return child;
        }
        sleep(Duration::from_millis(10));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    panic!("runtime did not start");
}

impl Server {
    fn new(vm: PathBuf) -> Self {
        Self::with_config(json!({"host_id":"lab","smolvm":vm}))
    }

    fn with_config(config: Value) -> Self {
        let dir = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
        Self::with_dir(config, dir)
    }

    fn with_dir(config: Value, dir: TempDir) -> Self {
        Self::with_start(config, dir, start)
    }

    fn with_start(config: Value, dir: TempDir, start: impl FnOnce(&TempDir) -> Child) -> Self {
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let signer = SigningKey::from_bytes(&[12; 32]);
        let pem = signer
            .verifying_key()
            .to_public_key_pem(Default::default())
            .unwrap();
        fs::write(dir.path().join("broker.pem"), pem).unwrap();
        fs::write(dir.path().join("provisioner.token"), TOKEN).unwrap();
        fs::write(dir.path().join("runtime.json"), config.to_string()).unwrap();
        let process = start(&dir);
        let events = Path::new(config["smolvm"].as_str().unwrap())
            .parent()
            .unwrap()
            .to_owned();
        Self {
            dir,
            process,
            signer,
            events,
        }
    }

    fn restart(&mut self) {
        self.process.kill().unwrap();
        self.process.wait().unwrap();
        self.process = start(&self.dir);
    }

    fn sign(&self, data: &Value) -> String {
        self.sign_as("JWT", data)
    }

    fn sign_as(&self, typ: &str, data: &Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(json!({"alg":"EdDSA","typ":typ}).to_string());
        let body = URL_SAFE_NO_PAD.encode(data.to_string());
        let payload = format!("{header}.{body}");
        let signature = self.signer.sign(payload.as_bytes());
        format!("{payload}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }

    fn request(&self, token: &str, lease: Option<&str>, expected: u16) -> Value {
        self.request_for(token, ID, lease, expected)
    }

    fn request_for(&self, token: &str, id: &str, lease: Option<&str>, expected: u16) -> Value {
        let (verb, suffix, body) = match lease {
            Some(lease) => ("POST", String::new(), json!({"lease":lease}).to_string()),
            None => ("GET", format!("/{id}"), String::new()),
        };
        self.http(
            "runtime.sock",
            token,
            verb,
            &format!("/v1/sandboxes{suffix}"),
            &body,
            expected,
        )
    }

    fn http(
        &self,
        socket: &str,
        token: &str,
        verb: &str,
        path: &str,
        body: &str,
        expected: u16,
    ) -> Value {
        let (code, body) = self.http_response(socket, token, verb, path, body);
        assert_eq!(code, expected, "{verb} {path}: {body}");
        if expected == 200 {
            serde_json::from_str(&body).unwrap()
        } else {
            Value::Null
        }
    }

    fn http_response(
        &self,
        socket: &str,
        token: &str,
        verb: &str,
        path: &str,
        body: &str,
    ) -> (u16, String) {
        let mut sock = UnixStream::connect(self.dir.path().join(socket)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let request = format!(
            "{verb} {path} HTTP/1.1\r\nHost: runtime\r\nConnection: close\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        if let Err(err) = sock.write_all(request.as_bytes()) {
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::BrokenPipe,
                "writing {verb} {path}: {err}"
            );
        }
        let mut result = String::new();
        sock.read_to_string(&mut result).unwrap();
        let (head, body) = result.split_once("\r\n\r\n").unwrap();
        (
            head.split_whitespace().nth(1).unwrap().parse().unwrap(),
            body.to_owned(),
        )
    }

    fn wait(&self) -> Value {
        self.wait_for(ID)
    }

    fn wait_for(&self, id: &str) -> Value {
        let start = Instant::now();
        loop {
            let data = self.request_for(TOKEN, id, None, 200);
            if data["status"] == "exited" {
                return data;
            }
            assert!(start.elapsed() < Duration::from_secs(95));
            sleep(Duration::from_millis(100));
        }
    }
}

fn claims() -> Value {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    json!({"aud":"lab","sub":ID,"jti":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","iat":now,"exp":now+90,
        "cpus":1,"memory_mib":512,"repository":"octocat/Hello-World",
        "command":"head README; echo diagnostic >&2; exit 17"})
}

#[test]
fn bundled_sandbox_uses_the_local_archive_and_rejects_substitution() {
    use sha2::{Digest, Sha256};
    let (_dir, vm) = engine(
        r#"
if test "$1:$2" = machine:run; then
    printf '%s' "$4" >"$events/image"
    cat >/dev/null
    printf 'ap:guest-ready\n' >&2
    exit 0
fi
exit 1
"#,
    );
    let base = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    let archive = base.path().canonicalize().unwrap().join("sandbox.tar");
    fs::write(&archive, b"base").unwrap();
    let config = json!({"host_id":"lab","smolvm":vm,"sandbox_sha256":format!("{:x}",Sha256::digest(b"base"))});
    let server = Server::with_dir(config, base);
    server.request(TOKEN, Some(&server.sign(&claims())), 200);
    assert_eq!(server.wait()["exit_code"], 0);
    assert_eq!(
        fs::read_to_string(server.events.join("image")).unwrap(),
        archive.to_str().unwrap()
    );
    fs::remove_file(server.events.join("image")).unwrap();
    fs::write(&archive, b"fake").unwrap();
    server.request(TOKEN, Some(&server.sign(&workload(2, 1, 512))), 200);
    assert_eq!(server.wait_for(&format!("{:032x}", 2))["exit_code"], 125);
    assert!(!server.events.join("image").exists());
    fs::remove_file(&archive).unwrap();
    server.request(TOKEN, Some(&server.sign(&workload(3, 1, 512))), 200);
    assert_eq!(server.wait_for(&format!("{:032x}", 3))["exit_code"], 125);
    assert!(!server.events.join("image").exists());
}

#[test]
fn one_shot_command_clones_through_egress_proxy_and_redacts_stand_in_token() {
    let token = format!("ap_si_{}", "f".repeat(32));
    let (_dir, vm) = engine(
        r#"
if test "$1:$2" = machine:run; then
    while test "$#" -gt 0 && test "$1" != "--"; do shift; done
    shift # --
    # /bin/sh -ec START sh clone_url cmd_len setup_hook auth_base github_url
    printf '%s\n%s\n%s\n' "$5" "$8" "$9" >"$events/clone_args"
    cat >/dev/null
    printf 'ap:guest-ready\n' >&2
    printf 'fatal: could not read from %s\n' "$5" >&2
    exit 128
fi
exit 1
"#,
    );
    let config = json!({
        "host_id": "lab",
        "smolvm": vm,
        "egress_gateway_url": "http://127.0.0.1:4070"
    });
    let server = Server::with_config(config);
    let mut payload = claims();
    payload["git"] = json!({"stand_in_token": token});
    server.request(TOKEN, Some(&server.sign(&payload)), 200);
    let result = server.wait();
    assert_eq!(result["exit_code"], 128);

    let recorded = fs::read_to_string(server.events.join("clone_args")).unwrap();
    let lines: Vec<&str> = recorded.lines().collect();
    assert_eq!(
        lines,
        vec![
            format!("http://x-access-token:{token}@127.0.0.1:4070/octocat/Hello-World.git"),
            format!("http://x-access-token:{token}@127.0.0.1:4070"),
            "https://github.com/octocat/Hello-World.git".to_owned(),
        ]
    );

    let stderr = result["stderr"].as_str().unwrap();
    assert!(
        !stderr.contains(&token),
        "stand-in token leaked into stderr: {stderr}"
    );
    assert!(
        stderr.contains("[REDACTED]"),
        "expected redacted token in stderr: {stderr}"
    );
}

#[test]
fn only_authenticated_broker_authorizations_for_this_host_can_start_work() {
    let (_dir, vm) = engine("exit 1");
    let server = Server::new(vm);
    let data = claims();
    let signed = server.sign(&data);
    server.request("wrong", Some(&signed), 401);
    server.request("wrong", None, 401);
    for (key, val) in [
        ("aud", json!("other")),
        ("repository", json!("../outside")),
        ("command", json!("")),
        ("exp", json!(0)),
        ("iat", json!(data["iat"].as_u64().unwrap() + 30)),
        ("exp", json!(data["iat"].as_u64().unwrap() + 3601)),
        ("sub", json!("../x")),
        ("memory_mib", json!(131073)),
        ("cpus", json!(0)),
        ("mounts", json!(["/"])),
        ("image", json!("other")),
    ] {
        let mut bad = data.clone();
        bad[key] = val;
        server.request(TOKEN, Some(&server.sign(&bad)), 403);
    }
    let mut other = data.clone();
    other["command"] = json!("changed");
    let substitution = format!(
        "{}.{}",
        server.sign(&other).rsplit_once('.').unwrap().0,
        signed.rsplit_once('.').unwrap().1
    );
    server.request(TOKEN, Some(&substitution), 403);
    server.request(TOKEN, None, 404);
    assert_eq!(
        fs::read_dir(server.dir.path().join("jobs"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn waits_for_a_nearby_signed_issue_time_before_admission() {
    let (_dir, vm) = engine("exit 1");
    let server = Server::new(vm);
    let mut data = claims();
    let start = data["iat"].as_u64().unwrap() + 2;
    data["iat"] = json!(start);
    server.request(TOKEN, Some(&server.sign(&data)), 200);
    assert!(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            >= start
    );
    assert_eq!(server.wait()["exit_code"], 125);
}

#[test]
fn retries_cannot_reexecute_or_replace_a_failed_launch() {
    let (_dir, vm) = engine("exit 1");
    let mut server = Server::new(vm);
    let mut data = claims();
    let lease = server.sign(&data);
    server.request(TOKEN, Some(&lease), 200);
    let output = server.wait();
    assert_eq!(output["exit_code"], 125);
    server.restart();
    assert_eq!(
        server.request(TOKEN, Some(&lease), 200),
        json!({"sandbox_id":ID,"status":"exited"})
    );
    data["command"] = json!("changed");
    server.request(TOKEN, Some(&server.sign(&data)), 409);
    let mut different_sub = data.clone();
    different_sub["sub"] = json!("22222222222222222222222222222222");
    server.request(TOKEN, Some(&server.sign(&different_sub)), 409);
    data["jti"] = json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    server.request(TOKEN, Some(&server.sign(&data)), 409);
    assert_eq!(server.wait(), output);
}

fn engine(script: &str) -> (TempDir, PathBuf) {
    let dir = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    let vm = dir.path().join("machine");
    fs::write(
        &vm,
        format!("#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'smolvm 1.41.0'; exit 0; fi\nevents=${{0%/*}}\n{script}\n"),
    )
    .unwrap();
    fs::set_permissions(&vm, fs::Permissions::from_mode(0o700)).unwrap();
    (dir, vm)
}

fn fake_machine() -> (TempDir, PathBuf) {
    engine(
        r#"
if [ "$1" = machine ]; then
  printf '%s\n' "$PPID" >>"$events/invocations"
  printf 'workspace data\n' >storage.raw
  cat >/dev/null
  "$SMOLVM_BOOT_BINARY" _boot-vm-owned fake-config fake-token
  exit $?
fi
printf '%s\n' "$$" >>"$events/boots"
for i in $(seq 1 150); do
  test -f "$events/finish" && break
  sleep 0.1
done
printf 'ap:guest-ready\n' >&2
printf 'ran once\n'
"#,
    )
}

fn harness_server(vm: PathBuf, max_cpus: u32) -> Server {
    configured_harness(vm, max_cpus, false)
}

fn configured_harness(vm: PathBuf, max_cpus: u32, nomad: bool) -> Server {
    let dir = tempfile::tempdir_in(vm.parent().unwrap()).unwrap();
    fs::create_dir_all(dir.path().join("harnesses/boot")).unwrap();
    fs::write(dir.path().join("harnesses/host.key"), "23".repeat(32)).unwrap();
    fs::write(dir.path().join("harnesses/pi.tar"), "fixture").unwrap();
    fs::write(
        dir.path().join("harnesses/boot/ap-harness-guest"),
        "fixture",
    )
    .unwrap();
    Server::with_start(
        json!({"host_id":"lab","smolvm":vm,"max_cpus":max_cpus,"nomad":nomad}),
        dir,
        |dir| start_with_umask(dir, Some(0o002)),
    )
}

fn harness_launch(server: &Server, n: u32) -> Value {
    harness_launch_bound(server, n, None)
}

fn harness_launch_bound(server: &Server, n: u32, sandbox: Option<&str>) -> Value {
    server.http(
        "runtime.sock",
        TOKEN,
        "POST",
        "/v1/harnesses",
        &harness_body(server, n, sandbox),
        200,
    )
}

fn harness_body(server: &Server, n: u32, sandbox: Option<&str>) -> String {
    hosted_body(server, n, sandbox, false)
}

fn hosted_body(server: &Server, n: u32, sandbox: Option<&str>, lazy: bool) -> String {
    let id = if n == 1 {
        ID.to_owned()
    } else {
        format!("{n:032x}")
    };
    let mut identity = json!({"generation":1,"pane_token":URL_SAFE_NO_PAD.encode([1;64]),
        "model_token":URL_SAFE_NO_PAD.encode([2;64]),"tool_token":sandbox.map(|_| URL_SAFE_NO_PAD.encode([3;64])),
        "workspace_token":sandbox.map(|_| URL_SAFE_NO_PAD.encode([4;64])),
        "handoff_key":sandbox.map(|_| URL_SAFE_NO_PAD.encode([5;64]))});
    if lazy {
        identity["demand_key"] = json!(URL_SAFE_NO_PAD.encode([6; 64]));
        identity["tool_token"] = json!(URL_SAFE_NO_PAD.encode([3; 64]));
        identity["handoff_key"] = json!(URL_SAFE_NO_PAD.encode([5; 64]));
    }
    let nonce = [n as u8; 12];
    let encrypted = Aes256Gcm::new(&[0x23; 32].into())
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &serde_json::to_vec(&identity).unwrap(),
                aad: format!("ap-harness-v1:lab:{id}").as_bytes(),
            },
        )
        .unwrap();
    let now = claims()["iat"].as_u64().unwrap();
    let grant = server.sign_as("ap-harness+jwt", &json!({"aud":"lab","sub":id,
        "jti":format!("{:032x}", 200+n),"iat":now,"exp":now+60,
        "session_id":if lazy || sandbox.is_some() { "cccccccccccccccccccccccccccccccc".to_string() } else {format!("{:032x}", 100+n)},
        "project":if lazy || sandbox.is_some() { "octocat" } else { "example" },"compartment":"lab","harness":"pi","interface":"rpc","model_id":"fixture",
        "sandbox_id":sandbox,"cpus":1,"memory_mib":1536,"sealed":URL_SAFE_NO_PAD.encode([nonce.as_slice(), &encrypted].concat())}));
    json!({"lease":grant}).to_string()
}

fn harness_status(server: &Server, id: &str) -> Value {
    server.http(
        "runtime.sock",
        TOKEN,
        "GET",
        &format!("/v1/harnesses/{id}"),
        "",
        200,
    )
}

fn harness_suspend(server: &Server, id: &str, typ: &str, expected: &[u16]) {
    let now = claims()["iat"].as_u64().unwrap();
    let grant = server.sign_as(typ, &json!({"sub":id,"aud":"lab","iat":now,"exp":now+30}));
    let (code, body) = server.http_response(
        "runtime.sock",
        TOKEN,
        "POST",
        &format!("/v1/harnesses/{id}/suspend"),
        &json!({"lease":grant}).to_string(),
    );
    assert!(expected.contains(&code), "suspend: {code} {body}");
}

fn fake_harness() -> (TempDir, PathBuf) {
    engine(&format!("{HARNESS_ENGINE}\n{WORKSPACE_ENGINE}"))
}

const HARNESS_ENGINE: &str = r#"
case "$1:$2" in
  machine:run)
    id="${SMOLVM_BOOT_BINARY%/*}"
    id="${id##*/}"
    for arg do
      case "$arg" in
        *':/run/agent-plane/control.sock') printf '%s\n' "${arg%%:*}" >"$events/control-$id";;
      esac
    done
    printf '%s\n' "$$" >>"$events/clis"
    exec sleep 120;;
  _boot-vm-owned:harness-config)
    touch "$events/vmm-$3"
    exec sleep 120;;
esac
"#;

fn boot_fake_harness(job: &Path, vm: &Path) -> Child {
    let id = job.file_name().unwrap().to_str().unwrap();
    let vmm = Command::new(job.join("engine-entry"))
        .env_clear()
        .env("AP_RUNTIME_SMOLVM", vm)
        .args(["_boot-vm-owned", "harness-config", id])
        .process_group(0)
        .spawn()
        .unwrap();
    wait_for_file(&vm.with_file_name(format!("vmm-{id}")));
    vmm
}

#[test]
fn harness_suspend_during_control_handshake_waits_for_confirmed_boot_cleanup() {
    let (_dir, vm) = fake_harness();
    let mut server = harness_server(vm.clone(), 1);
    assert_eq!(harness_launch(&server, 1)["status"], "starting");
    let cli = wait_for_pids(&server.events.join("clis"), 1)[0];
    let control = fs::read_to_string(server.events.join(format!("control-{ID}"))).unwrap();
    let control = Path::new(control.trim_end());
    let sockets = control.parent().unwrap();
    assert_eq!(
        fs::metadata(sockets).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(
        fs::metadata(sockets.join("model"))
            .unwrap()
            .file_type()
            .is_socket()
    );
    let handshake = UnixStream::connect(control).unwrap();
    let job = job(&server);
    let mut vmm = boot_fake_harness(&job, &vm);
    lifecycle(&server, ID, "cancel", 404);
    harness_suspend(&server, ID, "ap-suspend+jwt", &[403]);
    assert!(!job.join("suspend").exists());
    harness_suspend(&server, ID, "ap-harness-suspend+jwt", &[200, 503]);
    let pending = job.join("pending-result");
    wait_for_file(&pending);
    let staged: Value = serde_json::from_slice(&fs::read(&pending).unwrap()).unwrap();
    assert_eq!(staged["suspended"], true);
    server.http(
        "runtime.sock",
        TOKEN,
        "GET",
        &format!("/v1/harnesses/{ID}"),
        "",
        503,
    );
    server.request(TOKEN, Some(&server.sign(&workload(2, 1, 512))), 503);
    assert!(!job.join("ready").exists());
    assert!(!job.join("result").exists());
    assert!(vmm.try_wait().unwrap().is_none());
    let supervisor = child_pid(server.process.id(), |cmd| {
        cmd.get(1..) == Some(&[".", "supervise", ID])
    });
    assert_eq!(send_signal(supervisor as i32, libc::SIGKILL), 0);
    server.restart();
    fs::File::open(&pending)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(30))
        .unwrap();
    wait_for_file(&job.join("result"));
    assert_eq!(harness_status(&server, ID)["status"], "suspended");
    assert!(!vmm.wait().unwrap().success());
    assert_process_stopped(cli);
    assert_clean(&job);
    assert!(!sockets.exists());
    drop(handshake);
    assert_eq!(harness_launch(&server, 2)["status"], "starting");
    harness_suspend(
        &server,
        &format!("{:032x}", 2),
        "ap-harness-suspend+jwt",
        &[200, 503],
    );
    wait_for_file(&job.with_file_name(format!("{:032x}", 2)).join("result"));
}

#[test]
fn harness_suspend_fences_ready_relays_and_cleans_up_stalled_guest() {
    let (_dir, vm) = fake_harness();
    let server = harness_server(vm.clone(), 2);
    server.request(
        TOKEN,
        Some(&server.sign(&workspace_lease(ID, None, 60))),
        200,
    );
    wait_status(&server, ID, "running");
    let harness = format!("{:032x}", 4);
    let job = job(&server).with_file_name(&harness);
    assert_eq!(
        harness_launch_bound(&server, 4, Some(ID))["status"],
        "starting"
    );
    let cli = wait_for_pids(&server.events.join("clis"), 1)[0];
    let mut vmm = boot_fake_harness(&job, &vm);
    let control = fs::read_to_string(server.events.join(format!("control-{harness}"))).unwrap();
    let control = Path::new(control.trim_end());
    let sockets = control.parent().unwrap();
    let mut guest = UnixStream::connect(control).unwrap();
    guest
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    guest.write_all(&[1]).unwrap();
    wait_for_file(&job.join("ready"));
    assert_eq!(harness_status(&server, &harness)["status"], "running");

    let open_upload = |socket, path| {
        let mut stream = UnixStream::connect(sockets.join(socket)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let token = URL_SAFE_NO_PAD.encode([3; 64]);
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: guest\r\nAuthorization: Bearer {token}\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut continued = [0; 25];
        stream.read_exact(&mut continued).unwrap();
        assert_eq!(&continued, b"HTTP/1.1 100 Continue\r\n\r\n");
        stream
    };
    let mut model = open_upload("model", "/v1/chat/completions");
    let mut tools = open_upload("sandbox", "/v1/tools");
    harness_suspend(&server, &harness, "ap-harness-suspend+jwt", &[200, 503]);
    let mut byte = [1];
    guest.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [0]);
    for stream in [&mut model, &mut tools] {
        assert_eq!(stream.read(&mut byte).unwrap(), 0);
    }
    for relay in ["model", "sandbox"] {
        assert!(UnixStream::connect(sockets.join(relay)).is_err());
    }
    assert!(!job.join("pending-result").exists());
    assert!(!process_state(cli).trim().is_empty());
    assert!(vmm.try_wait().unwrap().is_none());
    server.request(TOKEN, Some(&server.sign(&workload(3, 1, 512))), 503);

    let pending = job.join("pending-result");
    wait_for_file(&pending);
    assert!(!job.join("result").exists());
    assert!(vmm.try_wait().unwrap().is_none());
    server.request(TOKEN, Some(&server.sign(&workload(3, 1, 512))), 503);
    wait_for_file(&job.join("result"));
    assert_eq!(harness_status(&server, &harness)["status"], "suspended");
    assert!(!vmm.wait().unwrap().success());
    assert_process_stopped(cli);
    assert_clean(&job);
    assert_eq!(harness_launch(&server, 2)["status"], "starting");
    let second = format!("{:032x}", 2);
    harness_suspend(&server, &second, "ap-harness-suspend+jwt", &[200, 503]);
    wait_for_file(&job.with_file_name(second).join("result"));
    suspend(&server, ID);
}

#[test]
fn harness_suspend_before_spawn_does_not_wait_for_transcript_lock() {
    let (_dir, vm) = fake_harness();
    let server = harness_server(vm, 1);
    let lock = fs::File::open(server.dir.path().join("sessions")).unwrap();
    lock.try_lock().unwrap();
    assert_eq!(harness_launch(&server, 1)["status"], "starting");
    harness_suspend(&server, ID, "ap-harness-suspend+jwt", &[200, 503]);
    let job = job(&server);
    wait_for_file(&job.join("result"));
    assert_eq!(harness_status(&server, ID)["status"], "suspended");
    assert!(!job.join("cli").exists());
    assert!(!server.events.join("clis").exists());
    assert_clean(&job);
    assert!(
        fs::read_dir(server.dir.path().join("sessions"))
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
fn harness_transcript_acquisition_waits_for_unrelated_launches() {
    let (_dir, vm) = fake_harness();
    let server = harness_server(vm, 2);
    let lock = fs::File::open(server.dir.path().join("sessions")).unwrap();
    lock.try_lock().unwrap();
    let line = Barrier::new(2);
    thread::scope(|scope| {
        let launch = |n| {
            line.wait();
            harness_launch(&server, n)
        };
        let first = scope.spawn(move || launch(1));
        let second = scope.spawn(move || launch(2));
        assert_eq!(first.join().unwrap()["status"], "starting");
        assert_eq!(second.join().unwrap()["status"], "starting");
    });
    sleep(Duration::from_millis(250));
    let second = format!("{:032x}", 2);
    assert_eq!(harness_status(&server, ID)["status"], "starting");
    assert_eq!(harness_status(&server, &second)["status"], "starting");
    drop(lock);
    wait_for_pids(&server.events.join("clis"), 2);
    for (id, session) in [(ID, 101), (&second, 102)] {
        let dir = server
            .dir
            .path()
            .join("sessions")
            .join(format!("{session:032x}"));
        let placement: Value =
            serde_json::from_slice(&fs::read(dir.join("placement")).unwrap()).unwrap();
        assert_eq!(placement["placement"], id);
        harness_suspend(&server, id, "ap-harness-suspend+jwt", &[200, 503]);
        wait_for_file(&server.dir.path().join("jobs").join(id).join("result"));
        assert_eq!(harness_status(&server, id)["status"], "suspended");
    }
}

fn wait_for_invocations(server: &Server, count: usize) -> Vec<i32> {
    wait_for_pids(&server.events.join("invocations"), count)
}

fn wait_for_pids(path: &Path, count: usize) -> Vec<i32> {
    let start = Instant::now();
    loop {
        match fs::read_to_string(path) {
            Ok(contents) if contents.lines().count() >= count => {
                return contents.lines().map(|line| line.parse().unwrap()).collect();
            }
            Ok(_) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => panic!("{e}"),
        }
        assert!(start.elapsed() < Duration::from_secs(5));
        sleep(Duration::from_millis(10));
    }
}

#[test]
fn reserve_ignores_unpublished_claims_without_deleting_unfamiliar_files() {
    let (_dir, vm) = engine("exit 1");
    let mut server = Server::new(vm);
    let pending = server.dir.path().join("pending/unfamiliar");
    fs::create_dir(&pending).unwrap();
    fs::write(pending.join("claim"), b"{\"jti\":").unwrap();
    server.restart();
    assert_eq!(fs::read(pending.join("claim")).unwrap(), b"{\"jti\":");
    server.request(TOKEN, None, 404);
    server.request(TOKEN, Some(&server.sign(&claims())), 200);
    assert_eq!(server.wait()["stderr"], "sandbox failed to start");
}

#[test]
fn concurrent_identical_launches_share_one_supervisor_and_result() {
    let (_dir, vm) = fake_machine();
    let mut server = Server::new(vm);
    let signed = server.sign(&claims());
    let barrier = Barrier::new(8);
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                barrier.wait();
                assert_eq!(
                    server.request(TOKEN, Some(&signed), 200),
                    json!({"sandbox_id":ID,"status":"running"})
                );
            });
        }
    });
    assert_eq!(wait_for_invocations(&server, 1).len(), 1);
    server.restart();
    assert_eq!(
        server.request(TOKEN, Some(&signed), 200)["status"],
        "running"
    );
    assert!(job(&server).join("engine/storage.raw").is_file());
    fs::File::create(server.events.join("finish")).unwrap();
    let result = server.wait();
    assert_clean(&job(&server));
    assert_eq!(
        result,
        json!({"sandbox_id":ID,"status":"exited","exit_code":0,"stdout":"ran once\n","stderr":""})
    );
    assert_eq!(
        server.request(TOKEN, Some(&signed), 200)["status"],
        "exited"
    );
    assert_eq!(server.wait(), result);
    assert_eq!(wait_for_invocations(&server, 1).len(), 1);
}

fn workload(n: u32, cpus: u32, memory_mib: u32) -> Value {
    let mut data = claims();
    data["sub"] = json!(format!("{n:032x}"));
    data["jti"] = json!(format!("{:032x}", n + 100));
    data["cpus"] = json!(cpus);
    data["memory_mib"] = json!(memory_mib);
    data
}

#[test]
fn reserve_bounds_total_live_cpus_and_memory_across_restart() {
    for (count, cpus, memory_mib) in [(2, 4, 256), (4, 1, 4096)] {
        let (_dir, vm) = fake_machine();
        let mut server = Server::new(vm);
        for n in 1..=count {
            server.request(
                TOKEN,
                Some(&server.sign(&workload(n, cpus, memory_mib))),
                200,
            );
        }
        assert_eq!(
            wait_for_invocations(&server, count as usize).len(),
            count as usize
        );
        let extra = server.sign(&workload(count + 1, 1, 256));
        server.request(TOKEN, Some(&extra), 503);
        server.restart();
        server.request(TOKEN, Some(&extra), 503);
        fs::File::create(server.events.join("finish")).unwrap();
        for n in 1..=count {
            assert_eq!(server.wait_for(&format!("{n:032x}"))["exit_code"], 0);
        }
        server.request(TOKEN, Some(&extra), 200);
        assert_eq!(
            server.wait_for(&format!("{:032x}", count + 1))["exit_code"],
            0
        );
    }
}

fn one_slot(vm: PathBuf) -> Server {
    Server::with_config(json!({"host_id":"lab","smolvm":vm,"max_cpus":1,"max_memory_mib":512}))
}

fn job(server: &Server) -> PathBuf {
    server.dir.path().join("jobs").join(ID)
}

fn assert_clean(job: &Path) {
    let state = job.join("engine");
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o500
    );
    assert_eq!(fs::read_dir(state).unwrap().count(), 0);
    assert!(job.join("result").is_file());
}

#[test]
fn failed_engine_exec_releases_the_reservation() {
    let (_dir, vm) = engine("exit 1");
    let mut server = one_slot(vm.clone());
    fs::set_permissions(&vm, fs::Permissions::from_mode(0o600)).unwrap();
    let signed = server.sign(&claims());
    server.request(TOKEN, Some(&signed), 200);
    assert_eq!(server.wait()["stderr"], "sandbox failed to start");
    fs::set_permissions(&vm, fs::Permissions::from_mode(0o700)).unwrap();
    server.restart();
    assert_eq!(
        server.request(TOKEN, Some(&signed), 200)["status"],
        "exited"
    );
    server.request(TOKEN, Some(&server.sign(&workload(2, 1, 512))), 200);
    assert_eq!(server.wait_for(&format!("{:032x}", 2))["exit_code"], 125);
}

#[test]
fn subsecond_lease_releases_the_reservation_without_invoking_the_engine() {
    let (_dir, vm) = engine("touch \"$events/invoked\"; exit 1");
    let server = one_slot(vm);
    while UNIX_EPOCH.elapsed().unwrap().subsec_millis() > 100 {
        sleep(Duration::from_millis(10));
    }
    let mut data = claims();
    data["exp"] = json!(data["iat"].as_u64().unwrap() + 1);
    server.request(TOKEN, Some(&server.sign(&data)), 200);
    assert_eq!(server.wait()["exit_code"], 125);
    assert!(!server.events.join("invoked").exists());
    server.request(TOKEN, Some(&server.sign(&workload(2, 1, 512))), 200);
    assert_eq!(server.wait_for(&format!("{:032x}", 2))["exit_code"], 125);
    assert!(server.events.join("invoked").exists());
}

#[test]
fn unfinished_handoff_without_a_boot_releases_capacity_and_keeps_replay_record() {
    let (_dir, vm) = engine("touch \"$events/invoked\"; exit 1");
    let mut server = one_slot(vm);
    let signed = server.sign(&claims());
    server.request(TOKEN, Some(&signed), 200);
    server.wait();
    server.restart();
    fs::remove_file(job(&server).join("result")).unwrap();
    let invoked = server.events.join("invoked");
    fs::remove_file(&invoked).unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_ap-runtime"))
        .arg(server.dir.path())
        .args(["supervise", ID])
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    assert!(!invoked.exists());
    assert_eq!(server.wait()["stderr"], "sandbox failed to start");
    fs::remove_file(job(&server).join("result")).unwrap();
    server.restart();
    assert_eq!(server.wait()["stderr"], "sandbox supervisor lost");
    assert_eq!(
        server.request(TOKEN, Some(&signed), 200)["status"],
        "exited"
    );
    assert!(!invoked.exists());
    server.request(TOKEN, Some(&server.sign(&workload(2, 1, 512))), 200);
    assert_eq!(server.wait_for(&format!("{:032x}", 2))["exit_code"], 125);
}

#[test]
fn host_boot_change_finalizes_outstanding_claims_without_reopening_authorization() {
    let (_dir, vm) = engine("exit 1");
    let mut server = one_slot(vm);
    let data = claims();
    let signed = server.sign(&data);
    server.request(TOKEN, Some(&signed), 200);
    server.wait();
    let claim_path = job(&server).join("claim");
    let mut prior: Value = serde_json::from_slice(&fs::read(&claim_path).unwrap()).unwrap();
    assert_ne!(prior["boot"], "00000000-0000-0000-0000-000000000000");
    prior["boot"] = json!("00000000-0000-0000-0000-000000000000");
    fs::write(claim_path, prior.to_string()).unwrap();
    fs::remove_file(job(&server).join("result")).unwrap();
    server.restart();
    assert_eq!(
        server.wait()["stderr"],
        "sandbox interrupted by host restart"
    );
    assert_eq!(
        server.request(TOKEN, Some(&signed), 200)["status"],
        "exited"
    );
    let mut changed = data;
    changed["command"] = json!("different");
    server.request(TOKEN, Some(&server.sign(&changed)), 409);
    server.request(TOKEN, Some(&server.sign(&workload(2, 1, 512))), 200);
    assert_eq!(server.wait_for(&format!("{:032x}", 2))["exit_code"], 125);
}

#[test]
fn cancel_requires_command_specific_authority_and_preserves_completed_output() {
    let (_dir, vm) = fake_machine();
    let server = Server::new(vm);
    lifecycle(&server, ID, "cancel", 404);
    server.request(TOKEN, Some(&server.sign(&claims())), 200);
    wait_for_pids(&server.events.join("boots"), 1);
    let now = claims()["iat"].as_u64().unwrap();
    let valid = json!({"sub":ID,"aud":"lab","iat":now,"exp":now+30});
    let post = |token, typ, data: &Value, code| {
        let lease = server.sign_as(typ, data);
        server.http(
            "runtime.sock",
            token,
            "POST",
            &format!("/v1/sandboxes/{ID}/cancel"),
            &json!({"lease":lease}).to_string(),
            code,
        );
    };
    post("wrong", "ap-cancel+jwt", &valid, 401);
    post(TOKEN, "ap-suspend+jwt", &valid, 403);
    post(
        TOKEN,
        "ap-cancel+jwt",
        &json!(["lab", ID, now, now + 30]),
        403,
    );
    for (key, val) in [
        ("aud", json!("other")),
        ("sub", json!(format!("{:032x}", 2))),
        ("exp", json!(now)),
        ("exp", json!(now + 61)),
        ("session_id", json!(ID)),
    ] {
        let mut data = valid.clone();
        data[key] = val;
        post(TOKEN, "ap-cancel+jwt", &data, 403);
    }
    assert!(!job(&server).join("pending-result").exists());
    fs::File::create(server.events.join("finish")).unwrap();
    let output = server.wait();
    assert_eq!(output["stdout"], "ran once\n");
    assert_eq!(
        lifecycle(&server, ID, "cancel", 200),
        json!({"sandbox_id":ID,"status":"exited"})
    );
    assert_eq!(server.wait(), output);

    let (_dir, vm) = fake_workspace();
    let server = Server::new(vm);
    start_workspace(&server, ID, None);
    lifecycle(&server, ID, "cancel", 404);
    assert_eq!(server.request(TOKEN, None, 200)["status"], "running");
    lifecycle(&server, ID, "suspend", 200);
    wait_status(&server, ID, "suspended");
}

#[test]
fn cancel_before_boot_cleans_the_stopped_cli_and_its_helper() {
    let (_dir, vm) = engine(
        r#"
sleep 15 </dev/null >/dev/null 2>&1 &
printf '%s\n' "$$" "$!" >"$events/group"
kill -STOP "$$"
touch "$events/resumed"
"#,
    );
    let server = one_slot(vm);
    server.request(TOKEN, Some(&server.sign(&claims())), 200);
    let pids = wait_for_pids(&server.events.join("group"), 2);
    let started = Instant::now();
    while !process_state(pids[0]).trim_start().starts_with('T') {
        assert!(started.elapsed() < Duration::from_secs(5));
        sleep(Duration::from_millis(10));
    }
    lifecycle(&server, ID, "cancel", 200);
    wait_for_file(&job(&server).join("result"));
    for pid in pids {
        assert_process_stopped(pid);
    }
    assert!(!server.events.join("resumed").exists());
    assert_eq!(server.wait()["stderr"], "command canceled");
    assert_clean(&job(&server));
}

#[test]
fn cancel_retains_capacity_across_restart_until_an_unverifiable_vm_exits() {
    let (_dir, vm) = fake_machine();
    let mut server = one_slot(vm);
    let lease = server.sign(&claims());
    server.request(TOKEN, Some(&lease), 200);
    wait_for_pids(&server.events.join("boots"), 1);
    let path = job(&server).join("vmm");
    let mut identity: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    identity.as_object_mut().unwrap().remove("unique_id");
    fs::write(&path, identity.to_string()).unwrap();
    let running = json!({"sandbox_id":ID,"status":"running"});
    assert_eq!(lifecycle(&server, ID, "cancel", 200), running);
    assert!(job(&server).join("pending-result").exists());
    server.restart();
    assert_eq!(server.request(TOKEN, Some(&lease), 200), running);
    let next = server.sign(&workload(2, 1, 512));
    server.request(TOKEN, Some(&next), 503);
    assert!(job(&server).join("engine/storage.raw").exists());
    fs::File::create(server.events.join("finish")).unwrap();
    assert_eq!(
        server.wait(),
        json!({"sandbox_id":ID,"status":"exited","exit_code":125,"stderr":"command canceled","stdout":""})
    );
    assert_clean(&job(&server));
    assert_eq!(wait_for_invocations(&server, 1).len(), 1);
    server.request(TOKEN, Some(&next), 200);
    assert_eq!(server.wait_for(&format!("{:032x}", 2))["exit_code"], 0);
}

#[test]
fn lost_supervisor_does_not_release_a_live_vm_or_extend_its_deadline() {
    let (_dir, vm) = fake_machine();
    let mut server = one_slot(vm);
    let mut data = claims();
    let exp = data["iat"].as_u64().unwrap() + 6;
    data["exp"] = json!(exp);
    let signed = server.sign(&data);
    let next = server.sign(&workload(2, 1, 512));
    server.request(TOKEN, Some(&signed), 200);
    let pid = wait_for_invocations(&server, 1)[0];
    wait_for_pids(&server.events.join("boots"), 1);
    let supervisor = sandbox_supervisor(&server, ID);
    assert_eq!(send_signal(supervisor as i32, libc::SIGKILL), 0);
    server.restart();
    assert_eq!(
        server.request(TOKEN, Some(&signed), 200)["status"],
        "running"
    );
    server.request(TOKEN, Some(&next), 503);
    assert_eq!(server.wait()["stderr"], "compute lease expired");
    assert!(UNIX_EPOCH.elapsed().unwrap().as_millis() < (u128::from(exp) + 1) * 1000);
    assert_eq!(
        server.request(TOKEN, Some(&signed), 200)["status"],
        "exited"
    );
    let mut expired = workload(3, 1, 512);
    expired["iat"] = data["iat"].clone();
    expired["exp"] = json!(exp);
    server.request(TOKEN, Some(&server.sign(&expired)), 403);
    assert_eq!(wait_for_invocations(&server, 1), vec![pid]);
    assert_clean(&job(&server));
    fs::File::create(server.events.join("finish")).unwrap();
    server.request(TOKEN, Some(&next), 200);
    assert_eq!(server.wait_for(&format!("{:032x}", 2))["exit_code"], 0);
}

#[test]
fn lost_supervisor_cleans_a_stopped_cli_before_boot_without_touching_sibling_or_cache() {
    let (_dir, vm) = engine(
        r#"
if [ "$1" = machine ]; then
  printf 'workspace data\n' >storage.raw
  printf '%s\n' "$$" >>"$events/clis"
  case "$SMOLVM_BOOT_BINARY" in
    */11111111111111111111111111111111/engine-entry)
      kill -STOP "$$"
      touch "$events/resumed";;
  esac
  while [ ! -f "$events/finish" ]; do sleep 0.05; done
fi
"#,
    );
    let mut server = Server::new(vm);
    let signed = server.sign(&claims());
    server.request(TOKEN, Some(&signed), 200);
    let cli = wait_for_pids(&server.events.join("clis"), 1)[0];
    let started = Instant::now();
    while !process_state(cli).trim_start().starts_with('T') {
        assert!(started.elapsed() < Duration::from_secs(5));
        sleep(Duration::from_millis(10));
    }
    let supervisor = child_pid(server.process.id(), |cmd| {
        cmd.get(1..) == Some(&[".", "supervise", ID])
    });
    let cache = server.dir.path().join("public-images/archive");
    fs::write(&cache, "public input").unwrap();
    let id = format!("{:032x}", 2);
    server.request(TOKEN, Some(&server.sign(&workload(2, 1, 512))), 200);
    wait_for_pids(&server.events.join("clis"), 2);
    assert_eq!(send_signal(supervisor as i32, libc::SIGKILL), 0);
    server.restart();
    let start = Instant::now();
    while !job(&server).join("result").is_file() {
        assert!(start.elapsed() < Duration::from_secs(5));
        sleep(Duration::from_millis(10));
    }
    assert_clean(&job(&server));
    let status = process_state(cli);
    assert!(status.trim().is_empty() || status.trim_start().starts_with('Z'));
    assert!(!server.events.join("resumed").exists());
    let delayed_boot = Command::new(job(&server).join("engine-entry"))
        .env_clear()
        .env("AP_RUNTIME_SMOLVM", server.events.join("machine"))
        .args(["_boot-vm-owned", "fake-config", "fake-token"])
        .output()
        .unwrap();
    assert!(!delayed_boot.status.success());
    let stderr = String::from_utf8_lossy(&delayed_boot.stderr);
    assert!(
        stderr.contains("sandbox already terminated"),
        "expected sandbox already terminated, got: {stderr}"
    );
    assert_clean(&job(&server));
    assert_eq!(fs::read_to_string(cache).unwrap(), "public input");
    assert_eq!(
        fs::read_to_string(
            server
                .dir
                .path()
                .join("jobs")
                .join(&id)
                .join("engine/storage.raw")
        )
        .unwrap(),
        "workspace data\n"
    );
    assert_eq!(
        server.request(TOKEN, Some(&signed), 200)["status"],
        "exited"
    );
    assert_eq!(server.wait()["stderr"], "sandbox supervisor lost");
    fs::File::create(server.events.join("finish")).unwrap();
    server.wait_for(&id);
}

fn process_state(pid: i32) -> String {
    let output = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "state="])
        .output()
        .unwrap();
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn recovery_retries_pending_cleanup_without_deleting_replacement_state() {
    let (_dir, vm) = fake_machine();
    let mut server = Server::new(vm);
    let signed = server.sign(&claims());
    server.request(TOKEN, Some(&signed), 200);
    wait_for_pids(&server.events.join("boots"), 1);
    let job = job(&server);
    let state = job.join("engine");
    let owned = job.join("temporarily-moved");
    fs::rename(&state, &owned).unwrap();
    fs::create_dir(&state).unwrap();
    fs::write(state.join("foreign"), "preserve").unwrap();
    fs::File::create(server.events.join("finish")).unwrap();
    let start = Instant::now();
    while !job.join("pending-result").is_file() {
        assert!(start.elapsed() < Duration::from_secs(5));
        sleep(Duration::from_millis(10));
    }
    server.restart();
    assert_eq!(server.request(TOKEN, None, 500), Value::Null);
    assert_eq!(
        fs::read_to_string(state.join("foreign")).unwrap(),
        "preserve"
    );
    assert!(owned.join("storage.raw").is_file());
    assert!(!job.join("result").exists());
    fs::rename(&state, job.join("replacement")).unwrap();
    fs::rename(owned, &state).unwrap();
    server.restart();
    assert_eq!(server.wait()["stdout"], "ran once\n");
    assert_eq!(
        server.request(TOKEN, Some(&signed), 200)["status"],
        "exited"
    );
    assert_clean(&job);
    assert_eq!(
        fs::read_to_string(job.join("replacement/foreign")).unwrap(),
        "preserve"
    );
}

#[test]
fn engine_cleanup_removes_readonly_nested_directories_and_releases_reservation() {
    use std::os::unix::fs::PermissionsExt;

    let (_dir, vm) = fake_machine();
    let server = Server::new(vm);
    let signed = server.sign(&claims());
    server.request(TOKEN, Some(&signed), 200);
    wait_for_pids(&server.events.join("boots"), 1);
    let job = job(&server);
    let nested = job.join("engine/config/skills/deep-research");
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join("SKILL.md"), "readonly skill").unwrap();
    fs::set_permissions(nested.join("SKILL.md"), fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&nested, fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(
        job.join("engine/config/skills"),
        fs::Permissions::from_mode(0o555),
    )
    .unwrap();
    fs::File::create(server.events.join("finish")).unwrap();
    assert_eq!(server.wait()["stdout"], "ran once\n");
    assert_clean(&job);
}

fn real_engine() -> PathBuf {
    fs::canonicalize(env::var_os("AP_SMOLVM").unwrap()).unwrap()
}

fn wait_status(server: &Server, id: &str, status: &str) {
    let start = Instant::now();
    loop {
        let (code, body) = server.http_response(
            "runtime.sock",
            TOKEN,
            "GET",
            &format!("/v1/sandboxes/{id}"),
            "",
        );
        if code == 200 {
            let data: Value = serde_json::from_str(&body).unwrap();
            if data["status"] == status {
                return;
            }
            assert_ne!(data["status"], "exited", "{data}");
        } else {
            assert_eq!(code, 503, "{body}");
        }
        assert!(start.elapsed() < Duration::from_secs(100), "{code}: {body}");
        sleep(Duration::from_millis(150));
    }
}

fn lifecycle(server: &Server, id: &str, operation: &str, expected: u16) -> Value {
    let now = claims()["iat"].as_u64().unwrap();
    let grant = server.sign_as(
        &format!("ap-{operation}+jwt"),
        &json!({"sub":id,"aud":"lab","iat":now,"exp":now+30}),
    );
    server.http(
        "runtime.sock",
        TOKEN,
        "POST",
        &format!("/v1/sandboxes/{id}/{operation}"),
        &json!({"lease":grant}).to_string(),
        expected,
    )
}

#[test]
fn suspend_and_archive_wait_for_a_nearby_issue_time_and_reject_invalid_windows() {
    let (_dir, vm) = engine("exit 1");
    let server = Server::new(vm);
    for operation in ["suspend", "archive"] {
        let request = |iat, exp, status| {
            let grant = server.sign_as(
                &format!("ap-{operation}+jwt"),
                &json!({"sub":ID,"aud":"lab","iat":iat,"exp":exp}),
            );
            server.http(
                "runtime.sock",
                TOKEN,
                "POST",
                &format!("/v1/sandboxes/{ID}/{operation}"),
                &json!({"lease":grant}).to_string(),
                status,
            );
        };
        let now = claims()["iat"].as_u64().unwrap();
        request(now + 30, now + 60, 403);
        request(now - 30, now, 403);
        request(now, now + 61, 403);
        let iat = claims()["iat"].as_u64().unwrap() + 2;
        request(iat, iat + 30, 404);
        assert!(claims()["iat"].as_u64().unwrap() >= iat);
    }
}

fn suspend(server: &Server, id: &str) {
    lifecycle(server, id, "suspend", 200);
    wait_status(server, id, "suspended");
}

fn workspace(id: &str, previous: Option<&str>, token: &str) -> Value {
    use sha2::{Digest, Sha256};
    let mut data = claims();
    data.as_object_mut().unwrap().remove("command");
    data["sub"] = json!(id);
    data["jti"] = json!(id);
    data["exp"] = json!(data["iat"].as_u64().unwrap() + 160);
    data["workspace"] = json!({"id":ID,"session_id":"cccccccccccccccccccccccccccccccc","project":"octocat","compartment":"lab",
        "token_sha256":format!("{:x}",Sha256::digest(token.as_bytes())),"resume_from":previous});
    data
}

const WAKE: &str = "22222222222222222222222222222222";
const NEXT: &str = "33333333333333333333333333333333";
const LATER: &str = "44444444444444444444444444444444";
const TOOL_TOKEN: &str = "workspace-tool-token";

fn fake_workspace() -> (TempDir, PathBuf) {
    engine(WORKSPACE_ENGINE)
}

const WORKSPACE_ENGINE: &str = r#"
case "$1:$2" in
  machine:create)
    printf 'unpushed edits\n' >storage.raw
    if test -f "$events/block-create"; then
      sleep 120 &
      printf '%s\n' "$$" "$!" >"$events/create-group"
      wait
    fi
    if test -f "$events/leave-create-helper"; then
      sleep 120 &
      printf '%s\n' "$!" >"$events/create-helper"
    fi;;
  machine:start)
    rm -f vm.pid
    "$SMOLVM_BOOT_BINARY" _boot-vm-owned fake-config fake-token </dev/null >/dev/null 2>&1 &
    for i in $(seq 1 100); do
      test ! -s vm.pid || exit 0
      sleep 0.02
    done
    exit 1;;
  machine:exec)
    for last do
      if test "$last" = preview-relay; then preview=1; fi
    done
    if test "$preview" = 1; then
      printf '%s\n' "$$" >"$events/preview-$last-$$"
      exec cat
    fi
    cat >/dev/null
    if test -f "$events/fail-checkout"; then exit 1; fi
    if test -f "$events/fail-checkout-once-502"; then
      rm -f "$events/fail-checkout-once-502"
      printf "fatal: unable to access 'http://10.200.140.90:33037/speedshop/infra.git/': The requested URL returned error: 502\n" >&2
      exit 128
    fi
    if test -f "$events/barrier-exec"; then
      printf '%s\n' "$$" >"$events/exec-$$"
      for i in $(seq 1 250); do
        test "$(ls "$events"/exec-* 2>/dev/null | wc -l)" -ge 2 && exit 0
        sleep 0.02
      done
      exit 1
    fi
    if test "$last" = .agents/resume; then
      if test -f "$events/fail-resume"; then exit 1; fi
      if test -f "$events/block-resume"; then
        printf '%s\n' "$$" >"$events/resume-cli"
        exec sleep 120
      fi
    fi;;
  machine:stop)
    if test -f "$events/fail-stop"; then
      while ! test -f "$events/release-stop"; do sleep 0.02; done
      exit 1
    fi
    kill "$(cat vm.pid)";;
  _boot-vm-owned:*)
    printf '%s\n' "$$" >vm.pid
    exec sleep 120;;
  *) exit 1;;
esac
"#;

fn workspace_disk(server: &Server) -> PathBuf {
    server.dir.path().join("spaces").join(ID).join("vm")
}

fn sandbox_supervisor(server: &Server, id: &str) -> u32 {
    child_pid(server.process.id(), |cmd| {
        cmd.get(1..) == Some(&[".", "supervise", id])
    })
}

fn assert_process_stopped(pid: i32) {
    let status = process_state(pid);
    assert!(
        status.trim().is_empty() || status.trim_start().starts_with('Z'),
        "process {pid}: {status}"
    );
}

fn workspace_lease(id: &str, previous: Option<&str>, seconds: u64) -> Value {
    let mut data = workspace(id, previous, TOOL_TOKEN);
    data["exp"] = json!(data["iat"].as_u64().unwrap() + seconds);
    data
}

fn start_workspace(server: &Server, id: &str, previous: Option<&str>) {
    server.request(
        TOKEN,
        Some(&server.sign(&workspace_lease(id, previous, 30))),
        200,
    );
    wait_status(server, id, "running");
}

fn workspace_vmm(server: &Server) -> i32 {
    fs::read_to_string(workspace_disk(server).join("vm.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

fn wait_for_file(path: &Path) {
    let start = Instant::now();
    while !path.is_file() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "missing {path:?}"
        );
        sleep(Duration::from_millis(25));
    }
}

fn workspace_result(server: &Server, id: &str) -> Value {
    wait_for_file(&server.dir.path().join("jobs").join(id).join("result"));
    server.request_for(TOKEN, id, None, 200)
}

#[test]
fn workspace_tool_socket_binds_and_cleans_up_in_a_long_runtime_directory() {
    let (_dir, vm) = fake_workspace();
    let dir = tempfile::Builder::new()
        .prefix("runtime-directory-long-enough-to-exceed-unix-socket-path-limit-")
        .tempdir_in("/tmp")
        .unwrap();
    let endpoint = dir.path().join("tools").join(ID);
    assert!(endpoint.as_os_str().len() >= 108);
    let server = Server::with_dir(json!({"host_id":"lab","smolvm":vm}), dir);
    start_workspace(&server, ID, None);
    assert!(
        fs::symlink_metadata(&endpoint)
            .unwrap()
            .file_type()
            .is_socket()
    );
    suspend(&server, ID);
    assert!(!endpoint.try_exists().unwrap());
}

#[test]
fn pending_wake_blocks_stale_archive_and_another_wake_until_its_vm_stops() {
    let (_dir, vm) = fake_workspace();
    let server = Server::new(vm);
    start_workspace(&server, ID, None);
    suspend(&server, ID);
    fs::File::create(server.events.join("block-resume")).unwrap();
    let wake = server.sign(&workspace_lease(WAKE, Some(ID), 6));
    server.request(TOKEN, Some(&wake), 200);
    let cli = wait_for_pids(&server.events.join("resume-cli"), 1)[0];
    let vmm = workspace_vmm(&server);
    lifecycle(&server, ID, "archive", 409);
    let supervisor = sandbox_supervisor(&server, WAKE) as i32;
    assert_eq!(send_signal(supervisor, libc::SIGKILL), 0);
    let start = Instant::now();
    while !process_state(supervisor).trim().is_empty() {
        assert!(start.elapsed() < Duration::from_secs(5));
        sleep(Duration::from_millis(10));
    }
    server.request_for(TOKEN, WAKE, None, 503);
    lifecycle(&server, ID, "archive", 409);
    assert!(!process_state(vmm).trim().is_empty());
    server.request(
        TOKEN,
        Some(&server.sign(&workspace_lease(NEXT, Some(ID), 30))),
        200,
    );
    assert_eq!(workspace_result(&server, NEXT)["exit_code"], 125);
    assert_eq!(
        fs::read_to_string(workspace_disk(&server).join("storage.raw")).unwrap(),
        "unpushed edits\n"
    );
    assert_eq!(
        workspace_result(&server, WAKE)["stderr"],
        "sandbox supervisor lost"
    );
    assert_process_stopped(vmm);
    assert_process_stopped(cli);
    fs::remove_file(server.events.join("block-resume")).unwrap();
    start_workspace(&server, LATER, Some(ID));
    suspend(&server, LATER);
    lifecycle(&server, ID, "archive", 409);
    assert_eq!(
        lifecycle(&server, LATER, "archive", 200)["status"],
        "archived"
    );
}

#[test]
fn expired_ready_workspace_has_one_terminal_result_and_can_be_recovered() {
    let (_dir, vm) = fake_workspace();
    let server = one_slot(vm);
    let initial = workspace_lease(ID, None, 4);
    let signed = server.sign(&initial);
    server.request(TOKEN, Some(&signed), 200);
    wait_status(&server, ID, "running");
    let renew = |jti: &Value, expected| {
        let now = claims()["iat"].as_u64().unwrap();
        let grant = server.sign_as("ap-renew+jwt", &json!({"sub":ID,"aud":"lab","jti":jti,"iat":now,"exp":initial["exp"].as_u64().unwrap()+4}));
        server.http(
            "runtime.sock",
            TOKEN,
            "POST",
            &format!("/v1/sandboxes/{ID}/renew"),
            &json!({"lease":grant}).to_string(),
            expected,
        );
    };
    renew(&json!("f".repeat(32)), 403);
    renew(&initial["jti"], 200);
    while claims()["iat"].as_u64().unwrap() <= initial["exp"].as_u64().unwrap() {
        sleep(Duration::from_millis(100));
    }
    assert_eq!(server.request(TOKEN, None, 200)["status"], "running");
    let result = workspace_tool(
        &server,
        ID,
        TOOL_TOKEN,
        "bash",
        json!({"command":"pwd"}),
        200,
    );
    assert_eq!(result["exit_code"], 0);
    let gate_path = job(&server).join("gate");
    let gate_start = Instant::now();
    loop {
        if fs::File::open(&gate_path)
            .and_then(|file| file.try_lock().map_err(std::io::Error::other))
            .is_ok()
        {
            break;
        }
        assert!(
            gate_start.elapsed() < Duration::from_secs(5),
            "workspace readiness gate did not release"
        );
        sleep(Duration::from_millis(10));
    }
    let supervisor = sandbox_supervisor(&server, ID);
    let stopped = Stopped::new(supervisor);
    let terminal = workspace_result(&server, ID);
    assert_eq!(
        terminal,
        json!({"sandbox_id":ID,"status":"exited","workspace_ready":true,"exit_code":125,"stdout":"","stderr":"compute lease expired"})
    );
    assert_eq!(
        server.request(TOKEN, Some(&signed), 200)["status"],
        "exited"
    );
    drop(stopped);
    let start = Instant::now();
    while !process_state(supervisor as i32).trim().is_empty() {
        assert!(start.elapsed() < Duration::from_secs(5));
        sleep(Duration::from_millis(10));
    }
    assert_eq!(workspace_result(&server, ID), terminal);
    start_workspace(&server, WAKE, Some(ID));
    lifecycle(&server, ID, "archive", 409);
    assert_eq!(
        fs::read_to_string(workspace_disk(&server).join("storage.raw")).unwrap(),
        "unpushed edits\n"
    );
    suspend(&server, WAKE);
    assert_eq!(workspace_result(&server, ID), terminal);
}

#[test]
fn failed_fresh_checkout_reclaims_workspace_disk_but_failed_resume_keeps_it() {
    let (_dir, vm) = fake_workspace();
    let server = one_slot(vm.clone());
    fs::File::create(server.events.join("fail-checkout")).unwrap();
    server.request(
        TOKEN,
        Some(&server.sign(&workspace_lease(ID, None, 30))),
        200,
    );
    let failed = workspace_result(&server, ID);
    assert_eq!(failed["exit_code"], 125);
    assert_eq!(failed["workspace_ready"], false);
    lifecycle(&server, ID, "archive", 409);
    assert!(!workspace_disk(&server).exists());
    fs::remove_file(server.events.join("fail-checkout")).unwrap();

    let server = one_slot(vm);
    start_workspace(&server, ID, None);
    suspend(&server, ID);
    fs::File::create(server.events.join("fail-resume")).unwrap();
    server.request(
        TOKEN,
        Some(&server.sign(&workspace_lease(WAKE, Some(ID), 30))),
        200,
    );
    let failed = workspace_result(&server, WAKE);
    assert_eq!(failed["exit_code"], 125);
    assert_eq!(failed["workspace_ready"], false);
    assert_eq!(
        fs::read_to_string(workspace_disk(&server).join("storage.raw")).unwrap(),
        "unpushed edits\n"
    );
    assert_eq!(lifecycle(&server, ID, "archive", 200)["status"], "archived");
}

#[test]
fn transient_502_checkout_retries_and_succeeds() {
    let (_dir, vm) = fake_workspace();
    let server = one_slot(vm);
    fs::File::create(server.events.join("fail-checkout-once-502")).unwrap();
    start_workspace(&server, ID, None);
    assert!(!server.events.join("fail-checkout-once-502").exists());
    suspend(&server, ID);
}

#[test]
fn archives_latest_ready_exited_workspace_after_a_failed_resume_without_another_wake() {
    let (_dir, vm) = fake_workspace();
    let mut server = one_slot(vm);
    let signed = server.sign(&workspace_lease(ID, None, 30));
    server.request(TOKEN, Some(&signed), 200);
    wait_status(&server, ID, "running");
    assert_eq!(send_signal(workspace_vmm(&server), libc::SIGKILL), 0);
    let mut terminal = workspace_result(&server, ID);
    assert_eq!(terminal["status"], "exited");
    assert_eq!(terminal["workspace_ready"], true);
    let stored = job(&server).join("result");
    let original = fs::read(&stored).unwrap();

    fs::File::create(server.events.join("fail-resume")).unwrap();
    server.request(
        TOKEN,
        Some(&server.sign(&workspace_lease(WAKE, Some(ID), 30))),
        200,
    );
    assert_eq!(workspace_result(&server, WAKE)["workspace_ready"], false);
    lifecycle(&server, WAKE, "archive", 409);
    assert!(workspace_disk(&server).is_dir());

    terminal["status"] = json!("archived");
    terminal.as_object_mut().unwrap().remove("workspace_ready");
    assert_eq!(lifecycle(&server, ID, "archive", 200), terminal);
    assert!(!workspace_disk(&server).exists());
    server.restart();
    assert_eq!(lifecycle(&server, ID, "archive", 200), terminal);
    assert_eq!(server.request(TOKEN, None, 200), terminal);
    assert_eq!(
        server.request(TOKEN, Some(&signed), 200),
        json!({"sandbox_id":ID,"status":"archived"})
    );
    server.request(
        TOKEN,
        Some(&server.sign(&workspace_lease(NEXT, Some(ID), 30))),
        200,
    );
    assert_eq!(workspace_result(&server, NEXT)["workspace_ready"], false);
    assert_eq!(fs::read(stored).unwrap(), original);
    assert!(!workspace_disk(&server).exists());
}

#[test]
fn failed_workspace_stop_does_not_report_a_dead_tool_endpoint_as_running() {
    let (_dir, vm) = fake_workspace();
    let server = one_slot(vm);
    start_workspace(&server, ID, None);
    let vmm = workspace_vmm(&server);
    let socket = server.dir.path().join("tools").join(ID);
    assert!(UnixStream::connect(&socket).is_ok());
    fs::File::create(server.events.join("fail-stop")).unwrap();
    lifecycle(&server, ID, "suspend", 200);
    fs::File::create(server.events.join("release-stop")).unwrap();
    wait_for_file(&job(&server).join("pending-result"));
    assert!(UnixStream::connect(socket).is_err());
    assert!(!process_state(vmm).trim().is_empty());
    assert!(!job(&server).join("result").exists());
    server.request(TOKEN, None, 503);
    lifecycle(&server, ID, "archive", 409);
    let another = server.sign(&workload(2, 1, 512));
    server.request(TOKEN, Some(&another), 503);
    assert_eq!(send_signal(vmm, libc::SIGKILL), 0);
    let exited = workspace_result(&server, ID);
    assert_eq!(exited["status"], "exited");
    assert_eq!(exited["workspace_ready"], true);
}

#[test]
fn wake_and_archive_refuse_replacement_vm_directories_and_symlinks() {
    let (_dir, vm) = fake_workspace();
    let server = Server::new(vm);
    start_workspace(&server, ID, None);
    suspend(&server, ID);
    let disk = workspace_disk(&server);
    let owned = disk.with_file_name("owned");
    fs::rename(&disk, &owned).unwrap();
    fs::create_dir(&disk).unwrap();
    fs::write(disk.join("foreign"), "keep").unwrap();
    let wake = server.sign(&workspace_lease(WAKE, Some(ID), 30));
    server.request(TOKEN, Some(&wake), 200);
    assert_eq!(workspace_result(&server, WAKE)["exit_code"], 125);
    lifecycle(&server, ID, "archive", 500);
    assert_eq!(fs::read_to_string(disk.join("foreign")).unwrap(), "keep");
    fs::rename(&disk, owned.with_file_name("replacement")).unwrap();
    std::os::unix::fs::symlink(&owned, &disk).unwrap();
    server.request(
        TOKEN,
        Some(&server.sign(&workspace_lease(NEXT, Some(ID), 30))),
        200,
    );
    assert_eq!(workspace_result(&server, NEXT)["exit_code"], 125);
    lifecycle(&server, ID, "archive", 500);
    assert!(fs::symlink_metadata(&disk).unwrap().is_symlink());
    assert_eq!(
        fs::read_to_string(owned.join("storage.raw")).unwrap(),
        "unpushed edits\n"
    );
    fs::remove_file(&disk).unwrap();
    fs::rename(owned, &disk).unwrap();
    assert_eq!(lifecycle(&server, ID, "archive", 200)["status"], "archived");
    assert!(!disk.exists());
}

#[test]
fn lost_workspace_supervisor_reaps_create_group_and_failed_disk_on_restart() {
    let (_dir, vm) = fake_workspace();
    let mut server = one_slot(vm);
    fs::File::create(server.events.join("block-create")).unwrap();
    server.request(
        TOKEN,
        Some(&server.sign(&workspace_lease(ID, None, 30))),
        200,
    );
    let pids = wait_for_pids(&server.events.join("create-group"), 2);
    let stopped = Stopped::new(pids[0] as u32);
    assert!(job(&server).join("cli").is_file());
    assert_eq!(
        send_signal(sandbox_supervisor(&server, ID) as i32, libc::SIGKILL),
        0
    );
    server.restart();
    assert_eq!(
        workspace_result(&server, ID)["stderr"],
        "sandbox supervisor lost"
    );
    for pid in pids {
        assert_process_stopped(pid);
    }
    drop(stopped);
    assert!(!workspace_disk(&server).exists());
    fs::remove_file(server.events.join("block-create")).unwrap();
    let lease = server.sign(&workload(2, 1, 512));
    server.request(TOKEN, Some(&lease), 200);
    assert_eq!(server.wait_for(&format!("{:032x}", 2))["exit_code"], 125);
}

#[test]
fn lost_workspace_cli_guard_leaves_capacity_and_disk_reserved_when_cleanup_is_uncertain() {
    let (_dir, vm) = fake_workspace();
    let mut server = one_slot(vm);
    fs::File::create(server.events.join("block-create")).unwrap();
    server.request(
        TOKEN,
        Some(&server.sign(&workspace_lease(ID, None, 30))),
        200,
    );
    let pids = wait_for_pids(&server.events.join("create-group"), 2);
    let guard: Value =
        serde_json::from_slice(&fs::read(job(&server).join("cli-guard")).unwrap()).unwrap();
    let guard = guard["pid"].as_i64().unwrap() as i32;
    assert_eq!(send_signal(guard, libc::SIGKILL), 0);
    wait_for_process_stop(guard);
    assert_eq!(send_signal(pids[0], libc::SIGKILL), 0);
    wait_for_process_stop(pids[0]);
    assert_eq!(
        send_signal(sandbox_supervisor(&server, ID) as i32, libc::SIGKILL),
        0
    );
    server.restart();
    wait_for_file(&job(&server).join("pending-result"));
    assert_eq!(process_group_id(pids[1]), pids[0]);
    server.request(TOKEN, None, 503);
    let another = server.sign(&workload(2, 1, 512));
    server.request(TOKEN, Some(&another), 503);
    assert_eq!(send_signal(pids[1], libc::SIGKILL), 0);
    wait_for_process_stop(pids[1]);
    server.request(TOKEN, Some(&another), 503);
    assert!(!job(&server).join("result").exists());
    assert!(workspace_disk(&server).is_dir());

    let claim = job(&server).join("claim");
    let mut prior: Value = serde_json::from_slice(&fs::read(&claim).unwrap()).unwrap();
    prior["boot"] = json!("00000000-0000-0000-0000-000000000000");
    fs::write(claim, prior.to_string()).unwrap();
    server.restart();
    assert_eq!(workspace_result(&server, ID)["workspace_ready"], false);
    assert!(!workspace_disk(&server).exists());
    server.request(TOKEN, Some(&another), 200);
    assert_eq!(server.wait_for(&format!("{:032x}", 2))["exit_code"], 125);
}

fn wait_for_process_stop(pid: i32) {
    let start = Instant::now();
    loop {
        let state = process_state(pid);
        if state.trim().is_empty() || state.trim_start().starts_with('Z') {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "process {pid}: {state}"
        );
        sleep(Duration::from_millis(10));
    }
}

#[test]
fn workspace_cli_cleans_up_its_group_even_if_the_command_exits_first() {
    let (_dir, vm) = fake_workspace();
    let server = one_slot(vm);
    fs::File::create(server.events.join("leave-create-helper")).unwrap();
    server.request(
        TOKEN,
        Some(&server.sign(&workspace_lease(ID, None, 8))),
        200,
    );
    let helper = wait_for_pids(&server.events.join("create-helper"), 1)[0];
    wait_status(&server, ID, "running");
    assert_process_stopped(helper);
    suspend(&server, ID);
}

#[test]
fn workspace_cli_deadline_kills_its_group_without_runtime_or_supervisor() {
    let (_dir, vm) = fake_workspace();
    let server = one_slot(vm);
    fs::File::create(server.events.join("block-create")).unwrap();
    let data = workspace_lease(ID, None, 5);
    server.request(TOKEN, Some(&server.sign(&data)), 200);
    let pids = wait_for_pids(&server.events.join("create-group"), 2);
    let stopped = (
        Stopped::new(pids[0] as u32),
        Stopped::new(sandbox_supervisor(&server, ID)),
        Stopped::new(server.process.id()),
    );
    let expires = UNIX_EPOCH + Duration::from_secs(data["exp"].as_u64().unwrap());
    sleep(
        (expires + Duration::from_millis(300))
            .duration_since(SystemTime::now())
            .unwrap(),
    );
    for pid in pids {
        assert_process_stopped(pid);
    }
    drop(stopped);
    assert_eq!(
        workspace_result(&server, ID)["stderr"],
        "compute lease expired"
    );
    assert!(!workspace_disk(&server).exists());
}

#[test]
#[ignore = "requires AP_SMOLVM and outbound HTTPS"]
fn workspace_tools_follow_the_signed_placement_across_suspend_and_wake() {
    let mut server = Server::new(real_engine());
    let key = "first-session-identity";
    let wake_key = "replacement-session-identity";
    let first = server.sign(&workspace(ID, None, key));
    server.request(TOKEN, Some(&first), 200);
    wait_status(&server, ID, "running");
    server.restart();
    let call = |id: &str, token: &str, tool: &str, args: Value, code: u16| {
        server.http(
            &format!("tools/{id}"),
            token,
            "POST",
            "/v1/tools",
            &json!({"tool":tool,"arguments":args}).to_string(),
            code,
        )
    };
    call(ID, TOKEN, "read", json!({"path":"README"}), 401);
    let read = call(ID, key, "read", json!({"path":"README"}), 200);
    assert_eq!(read["stdout"], "Hello World!\n", "{read}");
    let edit = call(
        ID,
        key,
        "edit",
        json!({"path":"README","oldText":"World","newText":"workspace"}),
        200,
    );
    assert_eq!(edit["exit_code"], 0, "{edit}");
    let hook = call(
        ID,
        key,
        "write",
        json!({"path":".agents/resume","content":"#!/bin/sh\necho resumed >ran\n"}),
        200,
    );
    assert_eq!(hook["exit_code"], 0, "{hook}");
    let run = call(
        ID,
        key,
        "bash",
        json!({"command":"chmod +x .agents/resume; git diff --name-only; echo command >&2; exit 19"}),
        200,
    );
    assert_eq!(
        run,
        json!({"stdout":"README\n","stderr":"command\n","exit_code":19})
    );
    suspend(&server, ID);
    assert!(UnixStream::connect(server.dir.path().join("tools").join(ID)).is_err());
    let next = "22222222222222222222222222222222";
    let wake = server.sign(&workspace(next, Some(ID), wake_key));
    server.request(TOKEN, Some(&wake), 200);
    wait_status(&server, next, "running");
    call(next, key, "read", json!({"path":"README"}), 401);
    let result = call(
        next,
        wake_key,
        "bash",
        json!({"command":"cat README ran"}),
        200,
    );
    assert_eq!(result["stdout"], "Hello workspace!\nresumed\n", "{result}");
    let archive = |id: &str, typ: &str, code| {
        let now = claims()["iat"].as_u64().unwrap();
        let grant = server.sign_as(typ, &json!({"sub":id,"aud":"lab","iat":now,"exp":now+30}));
        server.http(
            "runtime.sock",
            TOKEN,
            "POST",
            &format!("/v1/sandboxes/{id}/archive"),
            &json!({"lease":grant}).to_string(),
            code,
        )
    };
    archive(next, "ap-archive+jwt", 409);
    archive(next, "ap-suspend+jwt", 403);
    suspend(&server, next);
    archive(ID, "ap-archive+jwt", 409);
    let disk = server.dir.path().join("spaces").join(ID).join("vm");
    assert!(disk.is_dir());
    assert_eq!(archive(next, "ap-archive+jwt", 200)["status"], "archived");
    assert!(!disk.exists());
    assert_eq!(archive(next, "ap-archive+jwt", 200)["status"], "archived");
    assert_eq!(
        server.request(TOKEN, Some(&wake), 200)["status"],
        "archived"
    );
    let third = "33333333333333333333333333333333";
    let stale = server.sign(&workspace(third, Some(next), wake_key));
    server.request(TOKEN, Some(&stale), 200);
    assert_eq!(server.wait_for(third)["exit_code"], 125);
    assert!(!disk.exists());
}

fn workspace_tool(
    server: &Server,
    id: &str,
    token: &str,
    tool: &str,
    args: Value,
    expected: u16,
) -> Value {
    server.http(
        &format!("tools/{id}"),
        token,
        "POST",
        "/v1/tools",
        &json!({"tool":tool,"arguments":args}).to_string(),
        expected,
    )
}

#[test]
#[ignore = "requires AP_SMOLVM and outbound HTTPS"]
fn real_workspace_recovers_unpushed_edits_after_expiry_and_supervisor_loss() {
    let server = one_slot(real_engine());
    let first = server.sign(&workspace_lease(ID, None, 18));
    server.request(TOKEN, Some(&first), 200);
    wait_status(&server, ID, "running");
    let edit = workspace_tool(
        &server,
        ID,
        TOOL_TOKEN,
        "edit",
        json!({"path":"README","oldText":"World","newText":"expiry"}),
        200,
    );
    assert_eq!(edit["exit_code"], 0, "{edit}");
    let stopped = Stopped::new(sandbox_supervisor(&server, ID));
    let expired = workspace_result(&server, ID);
    assert_eq!(expired["status"], "exited");
    assert_eq!(expired["stderr"], "compute lease expired");
    drop(stopped);

    let wake_token = "workspace-tool-token-after-expiry";
    let mut wake = workspace(WAKE, Some(ID), wake_token);
    wake["exp"] = json!(wake["iat"].as_u64().unwrap() + 13);
    server.request(TOKEN, Some(&server.sign(&wake)), 200);
    wait_status(&server, WAKE, "running");
    workspace_tool(
        &server,
        WAKE,
        TOOL_TOKEN,
        "read",
        json!({"path":"README"}),
        401,
    );
    let recovered = workspace_tool(
        &server,
        WAKE,
        wake_token,
        "read",
        json!({"path":"README"}),
        200,
    );
    assert_eq!(recovered["stdout"], "Hello expiry!\n");
    let write = workspace_tool(
        &server,
        WAKE,
        wake_token,
        "write",
        json!({"path":"new/unsent","content":"kept\n"}),
        200,
    );
    assert_eq!(write["exit_code"], 0, "{write}");
    assert_eq!(
        send_signal(sandbox_supervisor(&server, WAKE) as i32, libc::SIGKILL),
        0
    );
    let start = Instant::now();
    while UnixStream::connect(server.dir.path().join("tools").join(WAKE)).is_ok() {
        assert!(start.elapsed() < Duration::from_secs(5));
        sleep(Duration::from_millis(10));
    }
    server.request_for(TOKEN, WAKE, None, 503);
    lifecycle(&server, WAKE, "suspend", 409);
    let latest_token = "workspace-tool-token-after-loss";
    let next = server.sign(&workspace(NEXT, Some(WAKE), latest_token));
    server.request(TOKEN, Some(&next), 503);
    let lost = workspace_result(&server, WAKE);
    assert_eq!(lost["status"], "exited");
    assert_eq!(lost["stderr"], "sandbox supervisor lost");
    server.request(TOKEN, Some(&next), 200);
    wait_status(&server, NEXT, "running");
    workspace_tool(
        &server,
        NEXT,
        wake_token,
        "read",
        json!({"path":"README"}),
        401,
    );
    let recovered = workspace_tool(
        &server,
        NEXT,
        latest_token,
        "bash",
        json!({"command":"cat README new/unsent"}),
        200,
    );
    assert_eq!(recovered["stdout"], "Hello expiry!\nkept\n");
    suspend(&server, NEXT);
    assert_eq!(
        lifecycle(&server, NEXT, "archive", 200)["status"],
        "archived"
    );
    assert_eq!(workspace_result(&server, ID), expired);
    assert_eq!(workspace_result(&server, WAKE), lost);
}

fn child_pid(parent: u32, matches: impl Fn(&[&str]) -> bool) -> u32 {
    let output = Command::new("ps")
        .args(["-ax", "-o", "pid=,ppid=,command="])
        .output()
        .unwrap();
    assert!(output.status.success());
    let output = String::from_utf8_lossy(&output.stdout);
    let children: Vec<u32> = output
        .lines()
        .filter_map(|line| {
            let words: Vec<_> = line.split_whitespace().collect();
            (words.get(1)?.parse::<u32>().ok()? == parent && matches(&words[2..]))
                .then(|| words[0].parse().unwrap())
        })
        .collect();
    let [pid] = children[..] else {
        panic!("expected one matching child of {parent}: {children:?}")
    };
    pid
}

#[allow(unsafe_code)]
fn send_signal(pid: i32, sig: i32) -> i32 {
    // SAFETY: Sending a signal to a test child PID has no memory-safety preconditions.
    unsafe { libc::kill(pid, sig) }
}

#[allow(unsafe_code)]
fn process_group_id(pid: i32) -> i32 {
    // SAFETY: `getpgid` has no memory-safety preconditions and returns -1 on error.
    unsafe { libc::getpgid(pid) }
}

struct Stopped(u32);

impl Stopped {
    fn new(pid: u32) -> Self {
        assert_eq!(send_signal(pid.try_into().unwrap(), libc::SIGSTOP), 0);
        Self(pid)
    }
}

impl Drop for Stopped {
    fn drop(&mut self) {
        send_signal(self.0.try_into().unwrap(), libc::SIGCONT);
    }
}

fn vmm_running(server: &Server) -> bool {
    let path = job(server).join("vmm");
    if !path.exists() {
        return false;
    }
    let identity: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let output = Command::new("ps")
        .args(["-p", &identity["pid"].to_string(), "-o", "state=,command="])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    let home = server.dir.path().canonicalize().unwrap();
    text.contains("_boot-vm-owned")
        && text.contains(home.to_str().unwrap())
        && !text.trim_start().starts_with('Z')
}

fn public_archive(server: &Server) -> PathBuf {
    let mut archives: Vec<_> = fs::read_dir(server.dir.path().join("public-images"))
        .unwrap()
        .map(|entry| entry.unwrap().path().join("archive.tar"))
        .filter(|path| path.is_file())
        .collect();
    assert_eq!(archives.len(), 1);
    archives.pop().unwrap()
}

fn storage_disk(server: &Server) -> PathBuf {
    let home = job(server).join("engine");
    let cache = if cfg!(target_os = "macos") {
        "Library/Caches"
    } else {
        ".cache"
    };
    let mut disks: Vec<_> = fs::read_dir(home.join(cache).join("smolvm/vms"))
        .unwrap()
        .map(|entry| entry.unwrap().path().join("storage.raw"))
        .filter(|path| path.is_file())
        .collect();
    assert_eq!(disks.len(), 1);
    disks.pop().unwrap()
}

fn wait_for_vmm(server: &Server) {
    let start = Instant::now();
    while !vmm_running(server) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "VMM did not start"
        );
        sleep(Duration::from_millis(20));
    }
}

#[test]
#[ignore = "requires AP_SMOLVM and outbound HTTPS"]
fn real_vmm_obeys_lease_deadline_with_both_supervisor_and_cli_stopped() {
    let server = one_slot(real_engine());
    let mut data = claims();
    let exp = data["iat"].as_u64().unwrap() + 13;
    data["exp"] = json!(exp);
    data["command"] = json!("sleep 60");
    let signed = server.sign(&data);
    let next = server.sign(&workload(2, 1, 512));
    server.request(TOKEN, Some(&signed), 200);
    wait_for_vmm(&server);
    let disk = storage_disk(&server);
    assert!(fs::metadata(&disk).unwrap().len() > 0);
    let archive = public_archive(&server);
    let archive_identity = fs::metadata(&archive).unwrap();
    let supervisor = child_pid(server.process.id(), |cmd| {
        cmd.get(1..) == Some(&[".", "supervise", ID])
    });
    let guard = child_pid(supervisor, |cmd| cmd.get(1..3) == Some(&["machine", "run"]));
    let cli = child_pid(guard, |cmd| cmd.get(1..3) == Some(&["machine", "run"]));
    let stopped_supervisor = Stopped::new(supervisor);
    let stopped_cli = Stopped::new(cli);
    server.request(TOKEN, Some(&next), 503);
    sleep(
        (UNIX_EPOCH + Duration::from_secs(exp - 1))
            .duration_since(SystemTime::now())
            .unwrap(),
    );
    assert!(vmm_running(&server));
    assert_eq!(server.wait()["stderr"], "compute lease expired");
    assert!(UNIX_EPOCH.elapsed().unwrap().as_millis() < (u128::from(exp) + 1) * 1000);
    assert!(!vmm_running(&server));
    assert_clean(&job(&server));
    assert!(!disk.exists());
    server.request(TOKEN, Some(&next), 200);
    drop((stopped_cli, stopped_supervisor));
    let second = format!("{:032x}", 2);
    assert_eq!(server.wait_for(&second)["exit_code"], 17);
    assert_clean(&job(&server).with_file_name(second));
    assert_eq!(public_archive(&server), archive);
    let reused = fs::metadata(archive).unwrap();
    assert_eq!(reused.ino(), archive_identity.ino());
    assert_eq!(
        reused.modified().unwrap(),
        archive_identity.modified().unwrap()
    );
}

#[test]
#[ignore = "requires AP_SMOLVM and outbound HTTPS"]
fn real_command_cancel_stops_the_vm_with_a_stalled_supervisor() {
    let mut server = one_slot(real_engine());
    let mut data = claims();
    data["command"] = json!("sleep 60");
    let signed = server.sign(&data);
    server.request(TOKEN, Some(&signed), 200);
    wait_for_vmm(&server);
    let disk = storage_disk(&server);
    let stopped = Stopped::new(sandbox_supervisor(&server, ID));
    let start = Instant::now();
    let receipt = lifecycle(&server, ID, "cancel", 200);
    assert_eq!(receipt, json!({"sandbox_id":ID,"status":"running"}));
    assert_eq!(server.wait()["stderr"], "command canceled");
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(!vmm_running(&server));
    assert!(!disk.exists());
    assert_clean(&job(&server));
    drop(stopped);
    server.restart();
    let exited = json!({"sandbox_id":ID,"status":"exited"});
    assert_eq!(lifecycle(&server, ID, "cancel", 200), exited);
    assert_eq!(server.request(TOKEN, Some(&signed), 200), exited);
    assert_eq!(server.wait()["exit_code"], 125);
}

#[test]
#[ignore = "requires AP_SMOLVM"]
fn standalone_runs_repository_hooks_before_the_command() {
    let (dir, vm) = engine(
        r#"
if [ "$1" = machine ]; then
  for arg do
    shift
    if [ "$prev" = -ec ]; then
      arg="$(cat "$events/checkout")
$arg"
    fi
    set -- "$@" "$arg"
    prev=$arg
  done
fi
exec "$events/smolvm" "$@"
"#,
    );
    std::os::unix::fs::symlink(real_engine(), dir.path().join("smolvm")).unwrap();
    let server = one_slot(vm);
    for (n, setup, resume, code, logs, output) in [
        (
            1,
            0,
            0,
            17,
            "setup\nresume\ndiagnostic\n",
            "setup\nresume\n",
        ),
        (2, 31, 0, 31, "setup\n.agents/setup failed\n", ""),
        (3, 0, 32, 32, "setup\nresume\n.agents/resume failed\n", ""),
    ] {
        fs::write(
            dir.path().join("checkout"),
            format!(
                r#"git() {{
  test "$1" = clone
  mkdir -p /workspace/repo/.agents
  printf '#!/bin/sh\necho setup\necho setup >>trace\nexit {setup}\n' >/workspace/repo/.agents/setup
  printf '#!/bin/sh\necho resume\necho resume >>trace\nexit {resume}\n' >/workspace/repo/.agents/resume
  chmod +x /workspace/repo/.agents/*
}}"#
            ),
        )
        .unwrap();
        let mut data = workload(n, 1, 512);
        data["command"] = json!("cat trace; echo diagnostic >&2; exit 17");
        let signed = server.sign(&data);
        server.request(TOKEN, Some(&signed), 200);
        let id = data["sub"].as_str().unwrap();
        let result = server.wait_for(id);
        assert_eq!(result["stderr"], logs, "{result}");
        assert_eq!(result["stdout"], output, "{result}");
        assert_eq!(result["exit_code"], code, "{result}");
        assert_clean(&job(&server).with_file_name(id));
    }
}

#[test]
fn harness_wake_succeeds_after_mid_session_model_switch() {
    let (_dir, engine) = fake_harness();
    let server = harness_server(engine.clone(), 4);
    let session_id = "dddddddddddddddddddddddddddddddd";

    let build_body = |id: &str, generation: u64, model_id: &str, jti: u32| -> String {
        let identity = json!({
            "generation": generation,
            "pane_token": URL_SAFE_NO_PAD.encode([1; 64]),
            "model_token": URL_SAFE_NO_PAD.encode([2; 64]),
            "tool_token": Value::Null,
            "workspace_token": Value::Null,
            "handoff_key": Value::Null
        });
        let nonce = [generation as u8; 12];
        let encrypted = Aes256Gcm::new(&[0x23; 32].into())
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &serde_json::to_vec(&identity).unwrap(),
                    aad: format!("ap-harness-v1:lab:{id}").as_bytes(),
                },
            )
            .unwrap();
        let now = claims()["iat"].as_u64().unwrap();
        let grant = server.sign_as(
            "ap-harness+jwt",
            &json!({
                "aud": "lab",
                "sub": id,
                "jti": format!("{jti:032x}"),
                "iat": now,
                "exp": now + 60,
                "session_id": session_id,
                "project": "example",
                "compartment": "lab",
                "harness": "pi",
                "interface": "rpc",
                "model_id": model_id,
                "sandbox_id": Value::Null,
                "cpus": 1,
                "memory_mib": 1536,
                "sealed": URL_SAFE_NO_PAD.encode([nonce.as_slice(), &encrypted].concat())
            }),
        );
        json!({"lease": grant}).to_string()
    };

    let first_id = "11111111111111111111111111111111";
    let second_id = "22222222222222222222222222222222";

    let first_job = job(&server).with_file_name(first_id);
    server.http(
        "runtime.sock",
        TOKEN,
        "POST",
        "/v1/harnesses",
        &build_body(first_id, 1, "claude-haiku-5-5", 301),
        200,
    );
    wait_for_file(&server.events.join(format!("control-{first_id}")));
    let mut vmm1 = boot_fake_harness(&first_job, &engine);
    let control1 = fs::read_to_string(server.events.join(format!("control-{first_id}"))).unwrap();
    let mut guest1 = UnixStream::connect(control1.trim_end()).unwrap();
    guest1.write_all(&[1]).unwrap();
    wait_for_file(&first_job.join("ready"));
    assert_eq!(harness_status(&server, first_id)["status"], "running");

    harness_suspend(&server, first_id, "ap-harness-suspend+jwt", &[200]);
    drop(guest1);
    let _ = vmm1.kill();
    let _ = vmm1.wait();
    let mut suspended = false;
    for _ in 0..100 {
        if harness_status(&server, first_id)["status"] == "suspended" {
            suspended = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(suspended, "first harness never reached suspended");

    let second_job = job(&server).with_file_name(second_id);
    server.http(
        "runtime.sock",
        TOKEN,
        "POST",
        "/v1/harnesses",
        &build_body(second_id, 2, "claude-sonnet-5-5", 302),
        200,
    );
    wait_for_file(&server.events.join(format!("control-{second_id}")));
    let mut vmm2 = boot_fake_harness(&second_job, &engine);
    let control2 = fs::read_to_string(server.events.join(format!("control-{second_id}"))).unwrap();
    let mut guest2 = UnixStream::connect(control2.trim_end()).unwrap();
    guest2.write_all(&[1]).unwrap();
    wait_for_file(&second_job.join("ready"));
    assert_eq!(harness_status(&server, second_id)["status"], "running");
    harness_suspend(&server, second_id, "ap-harness-suspend+jwt", &[200]);
    drop(guest2);
    let _ = vmm2.kill();
    let _ = vmm2.wait();
}

#[test]
fn workspace_wake_refreshes_git_instead_of_after_suspend() {
    let (_dir, vm) = engine(&format!(
        r#"
if test "$1:$2" = "machine:exec"; then
  printf '%s\n' "$*" >>"$events/exec-args.log"
fi
{WORKSPACE_ENGINE}"#
    ));
    let server = Server::with_config(json!({
        "host_id": "lab",
        "smolvm": vm,
        "egress_gateway_url": "http://127.0.0.1:4070"
    }));

    let mut initial = workspace_lease(ID, None, 30);
    initial["workspace"]["git"] = json!({
        "stand_in_token": "ap_si_initial_token_0123456789abcdef"
    });
    initial["egress_attestation"] = json!("attestation-initial");
    server.request(TOKEN, Some(&server.sign(&initial)), 200);
    wait_status(&server, ID, "running");

    let initial_log = fs::read_to_string(server.events.join("exec-args.log")).unwrap();
    assert!(
        initial_log.contains("ap_si_initial_token_0123456789abcdef"),
        "expected initial workspace boot to configure git stand-in token, got:\n{initial_log}"
    );

    suspend(&server, ID);
    fs::write(server.events.join("exec-args.log"), "").unwrap();

    let mut wake = workspace_lease(WAKE, Some(ID), 30);
    wake["workspace"]["git"] = json!({
        "stand_in_token": "ap_si_woken_token_fedcba9876543210"
    });
    wake["egress_attestation"] = json!("attestation-wake");
    server.request(TOKEN, Some(&server.sign(&wake)), 200);
    wait_status(&server, WAKE, "running");

    let wake_log = fs::read_to_string(server.events.join("exec-args.log")).unwrap();
    assert!(
        wake_log.contains("http://x-access-token:ap_si_woken_token_fedcba9876543210@127.0.0.1:"),
        "expected woken workspace to refresh git insteadOf with new ephemeral egress port and stand-in token, got:\n{wake_log}"
    );
    suspend(&server, WAKE);
}

#[test]
fn standalone_oom_kill_surfaces_cgroup_oom_instead_of_failed_to_start() {
    let (_dir, vm) = engine(&format!(
        r#"
if test "$1:$2" = machine:exec; then
  for last do :; done
  if test "$last" = .agents/setup; then
    printf 'low 0\nhigh 0\nmax 1\noom 1\noom_kill 1\noom_group_kill 0\n' >"$events/memory.events"
    kill -9 "$(cat vm.pid)" 2>/dev/null || true
    printf 'connection reset by peer\n' >&2
    exit 1
  fi
fi
{WORKSPACE_ENGINE}"#
    ));
    let dir = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    let events_file = vm.parent().unwrap().join("memory.events");
    fs::write(
        &events_file,
        "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n",
    )
    .unwrap();
    let events_for_child = events_file.clone();
    let server = Server::with_start(
        json!({"host_id":"lab","smolvm":vm}),
        dir,
        move |dir| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_ap-runtime"));
            command
                .arg(dir.path())
                .env("AP_RUNTIME_CGROUP_MEMORY_EVENTS", &events_for_child);
            let mut child = command.spawn().unwrap();
            for _ in 0..500 {
                assert!(child.try_wait().unwrap().is_none());
                if UnixStream::connect(dir.path().join("runtime.sock")).is_ok() {
                    return child;
                }
                sleep(Duration::from_millis(10));
            }
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("runtime did not start");
        },
    );
    let mut data = workload(1, 1, 2048);
    data["snapshot"] = json!({"project":"demo","compartment":"personal","build":false});
    data["setup_script"] = json!("echo setup");
    server.request(TOKEN, Some(&server.sign(&data)), 200);
    let result = server.wait_for(&format!("{:032x}", 1));
    assert_eq!(result["exit_code"], 125);
    let stderr = result["stderr"].as_str().unwrap();
    assert!(
        stderr.contains("out-of-memory") && stderr.contains("oom_kill") && stderr.contains("2048 MiB"),
        "expected cgroup OOM message with guest memory limit, got: {stderr:?}"
    );
}

#[test]
fn standalone_unexpected_vm_stop_surfaces_vm_stopped_instead_of_failed_to_start() {
    let (_dir, vm) = engine(&format!(
        r#"
if test "$1:$2" = machine:exec; then
  for last do :; done
  if test "$last" = .agents/setup; then
    kill -9 "$(cat vm.pid)" 2>/dev/null || true
    exit 1
  fi
fi
{WORKSPACE_ENGINE}"#
    ));
    let server = Server::new(vm);
    let mut data = workload(1, 1, 2048);
    data["snapshot"] = json!({"project":"demo","compartment":"personal","build":false});
    data["setup_script"] = json!("echo setup");
    server.request(TOKEN, Some(&server.sign(&data)), 200);
    let result = server.wait_for(&format!("{:032x}", 1));
    assert_eq!(result["exit_code"], 125);
    let stderr = result["stderr"].as_str().unwrap();
    assert!(
        stderr != "sandbox failed to start" && stderr.contains("stopped unexpectedly"),
        "expected VM stopped message instead of generic startup error, got: {stderr:?}"
    );
}

#[test]
fn machine_run_oom_kill_surfaces_cgroup_oom() {
    let (_dir, vm) = engine(
        r#"
printf 'low 0\nhigh 0\nmax 1\noom 1\noom_kill 1\noom_group_kill 0\n' >"$events/memory.events"
exit 137
"#,
    );
    let dir = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    let events_file = vm.parent().unwrap().join("memory.events");
    fs::write(
        &events_file,
        "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n",
    )
    .unwrap();
    let events_for_child = events_file.clone();
    let server = Server::with_start(
        json!({"host_id":"lab","smolvm":vm}),
        dir,
        move |dir| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_ap-runtime"));
            command
                .arg(dir.path())
                .env("AP_RUNTIME_CGROUP_MEMORY_EVENTS", &events_for_child);
            let mut child = command.spawn().unwrap();
            for _ in 0..500 {
                assert!(child.try_wait().unwrap().is_none());
                if UnixStream::connect(dir.path().join("runtime.sock")).is_ok() {
                    return child;
                }
                sleep(Duration::from_millis(10));
            }
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("runtime did not start");
        },
    );
    let data = workload(1, 1, 2048);
    server.request(TOKEN, Some(&server.sign(&data)), 200);
    let result = server.wait_for(&format!("{:032x}", 1));
    assert_eq!(result["exit_code"], 125);
    let stderr = result["stderr"].as_str().unwrap();
    assert!(
        stderr.contains("out-of-memory") && stderr.contains("oom_kill") && stderr.contains("2048 MiB"),
        "expected cgroup OOM message from machine::run, got: {stderr:?}"
    );
}

#[test]
#[ignore = "requires AP_SMOLVM and outbound HTTPS"]
fn standalone_public_repository_survives_runtime_restart() {
    let mut server = Server::new(real_engine());
    let lease = server.sign(&claims());
    server.request(TOKEN, Some(&lease), 200);
    wait_for_vmm(&server);
    server.restart();
    server.request(TOKEN, Some(&lease), 200);
    assert_eq!(
        server.wait(),
        json!({"sandbox_id":ID,"status":"exited","exit_code":17,"stdout":"Hello World!\n","stderr":"diagnostic\n"})
    );
}
