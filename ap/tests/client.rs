#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::dbg_macro
)]

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, pkcs8::EncodePrivateKey};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    mem::MaybeUninit,
    net::{TcpListener, TcpStream},
    os::fd::{AsRawFd, FromRawFd},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt, symlink},
        net::UnixListener,
        process::ExitStatusExt,
    },
    path::Path,
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const ID: &str = "4547abb6cb6945be9ab06ddab9cb5775";
const SESSION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PRIOR: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const PENDING: &str = "workspace-pending.json";
const REPO: &str = "octocat/Hello-World";
const DEVICE_TOKEN: &str = "lab-operator-token-for-loopback-tests";

struct Lab {
    home: tempfile::TempDir,
    dispatcher: TcpListener,
}

impl Lab {
    fn new() -> Self {
        let home = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let dispatcher = TcpListener::bind("127.0.0.1:0").unwrap();
        dispatcher.set_nonblocking(true).unwrap();
        write_private(
            &home.path().join("operator.token"),
            &format!("{DEVICE_TOKEN}\n"),
        );
        let lab = Self { home, dispatcher };
        lab.configure(&format!("http://{}", lab.dispatcher.local_addr().unwrap()));
        lab
    }

    fn configure(&self, origin: &str) {
        fs::write(
            self.home.path().join("client.json"),
            json!({
                "dispatcher_url": origin,
                "broker_id": "lab-broker",
                "project": "example",
                "compartment": "lab",
                "policy_revision": "revision-1",
                "repository": REPO,
                "models": {"pi":"test/pi", "claude":"test/claude"},
            })
            .to_string(),
        )
        .unwrap();
    }

    fn ap(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ap"));
        command
            .arg("--home")
            .arg(self.home.path())
            .args(args)
            .env("http_proxy", "http://127.0.0.1:1")
            .env("HTTP_PROXY", "http://127.0.0.1:1")
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("ALL_PROXY", "http://127.0.0.1:1")
            .env_remove("NO_PROXY")
            .env_remove("no_proxy");
        command
    }

    fn start_run(&self) -> Child {
        let key = SigningKey::from_bytes(&[42; 32]);
        write_private(
            &self.home.path().join("operator-private.pem"),
            &key.to_pkcs8_pem(Default::default()).unwrap(),
        );
        self.ap(&["run", "--github", REPO, "--", "exit 4"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn start_snapshot(&self, project: &str) -> Child {
        self.ap(&["snapshot", project])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn start_cancel(&self, id: &str) -> Child {
        self.ap(&["cancel", id])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn workspace(&self, args: &[&str]) -> Child {
        self.ap(&[])
            .arg("workspace")
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn resume(&self, session: &str, abandon: bool) -> Child {
        let mut ap = self.ap(&["resume", session]);
        if abandon {
            ap.arg("--abandon");
        }
        ap.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn signing_key(&self) -> SigningKey {
        let key = SigningKey::from_bytes(&[42; 32]);
        write_private(
            &self.home.path().join("operator-private.pem"),
            &key.to_pkcs8_pem(Default::default()).unwrap(),
        );
        key
    }

    fn finish_without_another_request(&self, mut child: Child) -> Output {
        let deadline = Instant::now() + Duration::from_secs(5);
        while child.try_wait().unwrap().is_none() {
            if self.dispatcher.accept().is_ok() || Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("client did not finish without another Dispatcher request");
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            self.dispatcher.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        child.wait_with_output().unwrap()
    }

    fn request(&self, expected_path: &str) -> (TcpStream, String) {
        let stream = accept(|| self.dispatcher.accept());
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        read_request(stream, expected_path)
    }
}

fn accept<S, A>(mut accept: impl FnMut() -> std::io::Result<(S, A)>) -> S {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match accept() {
            Ok((stream, _)) => return stream,
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("accepting Dispatcher request: {err}"),
        }
    }
}

fn read_request<S: Read>(stream: S, expected_path: &str) -> (S, String) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line.trim_end(), format!("{expected_path} HTTP/1.1"));
    let mut length = 0;
    let mut auth = false;
    let mut json_type = false;
    loop {
        line.clear();
        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        let (header, value) = line.trim_end().split_once(':').unwrap();
        match header.to_ascii_lowercase().as_str() {
            "authorization" => {
                assert_eq!(value.trim(), format!("Bearer {DEVICE_TOKEN}"));
                auth = true;
            }
            "content-length" => length = value.trim().parse().unwrap(),
            "content-type" => json_type = value.trim() == "application/json",
            _ => (),
        }
    }
    assert!(auth);
    assert_eq!(json_type, expected_path.starts_with("POST "));
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    (reader.into_inner(), String::from_utf8(body).unwrap())
}

fn write_private(path: &Path, value: &str) {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(value.as_bytes())
        .unwrap();
}

fn respond(stream: impl Write, status: &str, headers: &str, body: Value) {
    respond_raw(stream, status, headers, &body.to_string());
}

fn respond_raw(mut stream: impl Write, status: &str, headers: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).unwrap();
}

fn failure(output: Output, message: &str) {
    failure_with_stdout(output, message, b"");
}

fn failure_with_stdout(output: Output, message: &str, stdout: &[u8]) {
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, stdout);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains(message), "{stderr}");
    assert!(!stderr.contains(DEVICE_TOKEN));
    assert!(!stderr.contains('\x1b'));
}

#[test]
fn run_signs_broker_claims_polls_without_home_lock_and_relays_the_command_result() {
    let lab = Lab::new();
    let key = SigningKey::from_bytes(&[42; 32]);
    let key_path = lab.home.path().join("operator-private.pem");
    write_private(&key_path, &key.to_pkcs8_pem(Default::default()).unwrap());
    let lock = File::open(lab.home.path()).unwrap();
    lock.try_lock().unwrap();
    let command = "printf '%s\\n' 'not a local command'; exit 73";
    let before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut child = lab
        .ap(&["run", "--github", REPO, "--", command])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (request, body) = lab.request("POST /v1/sandboxes");
    let request_json: Value = serde_json::from_str(&body).unwrap();
    let token = request_json["launch"].as_str().unwrap();
    assert_eq!(request_json, json!({"launch": token}));
    let parts: Vec<_> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).unwrap();
    key.verifying_key()
        .verify_strict(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
        .unwrap();
    let decode =
        |part| serde_json::from_slice::<Value>(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap();
    assert_eq!(decode(parts[0]), json!({"alg": "EdDSA", "typ": "JWT"}));
    let claims = decode(parts[1]);
    let jti = claims["jti"].as_str().unwrap();
    assert_eq!(
        uuid::Uuid::try_parse(jti).unwrap().simple().to_string(),
        jti
    );
    let issued = claims["iat"].as_u64().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!((before - 2..=now - 2).contains(&issued));
    assert_eq!(
        claims,
        json!({
            "aud": "lab-broker", "jti": jti, "project": "example", "compartment": "lab",
            "policy_revision": "revision-1", "iat": issued, "exp": issued + 120,
            "repository": REPO, "command": command, "cpus": 1, "memory_mib": 512, "lease_seconds": 300,
        })
    );
    respond(
        request,
        "200 OK",
        "",
        json!({"sandbox_id": ID, "status": "running"}),
    );

    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let status_path = format!("GET /v1/sandboxes/{ID}");
    let (request, body) = lab.request(&status_path);
    let mut early = String::new();
    stderr.read_line(&mut early).unwrap();
    assert_eq!(early, format!("Sandbox: {ID}\n"));
    assert!(body.is_empty());
    respond(
        request,
        "200 OK",
        "",
        json!({"sandbox_id": ID, "status": "running"}),
    );
    let (request, _) = lab.request(&status_path);
    let result = json!({
        "sandbox_id": ID, "status": "exited", "exit_code": 73,
        "stdout": "hello\n\x1b[31m\r\t\x00\u{009b}\u{202e}pi: \u{3c0}\n",
        "stderr": "remote\x07 error\n",
    });
    respond(request, "200 OK", "", result.clone());
    let output = child.wait_with_output().unwrap();
    let mut remaining = String::new();
    stderr.read_to_string(&mut remaining).unwrap();
    assert_eq!(output.status.code(), Some(73));
    assert_eq!(
        String::from_utf8(output.stdout.clone()).unwrap(),
        "hello\n\\u{1b}[31m\\u{d}\\u{9}\\u{0}\\u{9b}\\u{202e}pi: \u{3c0}\n"
    );
    assert_eq!(remaining, "remote\\u{7} error\n");

    fs::remove_file(key_path).unwrap();
    let child = lab
        .ap(&["sandbox", ID])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (request, _) = lab.request(&status_path);
    respond(request, "200 OK", "", result);
    let recovered = child.wait_with_output().unwrap();
    assert_eq!(recovered.status, output.status);
    assert_eq!(recovered.stdout, output.stdout);
    assert_eq!(recovered.stderr, remaining.as_bytes());
    assert!(!lab.home.path().join("cluster").exists());
}

#[test]
fn run_resolves_non_default_github_repository_via_catalog() {
    let lab = Lab::new();
    let key = SigningKey::from_bytes(&[42; 32]);
    let key_path = lab.home.path().join("operator-private.pem");
    write_private(&key_path, &key.to_pkcs8_pem(Default::default()).unwrap());
    let child = lab
        .ap(&[
            "run",
            "--github",
            "other/repository",
            "--",
            "echo AP_RUN_OK",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let (resolve_req, resolve_body) = lab.request("POST /v1/projects/resolve");
    assert_eq!(
        serde_json::from_str::<Value>(&resolve_body).unwrap(),
        json!({"repository": "other/repository"})
    );
    respond(
        resolve_req,
        "200 OK",
        "",
        json!({
            "project": {"name": "other-project", "compartment": "personal"},
            "template": "default",
            "policy_revision": "rev-catalog-2"
        }),
    );

    let (launch_req, launch_body) = lab.request("POST /v1/sandboxes");
    let token = serde_json::from_str::<Value>(&launch_body).unwrap()["launch"]
        .as_str()
        .unwrap()
        .to_string();
    let payload = token.split('.').nth(1).unwrap();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    assert_eq!(claims["project"], "other-project");
    assert_eq!(claims["compartment"], "personal");
    assert_eq!(claims["policy_revision"], "rev-catalog-2");
    assert_eq!(claims["repository"], "other/repository");
    assert_eq!(claims["command"], "echo AP_RUN_OK");
    respond(
        launch_req,
        "200 OK",
        "",
        json!({"sandbox_id": ID, "status": "running"}),
    );

    let (status_req, _) = lab.request(&format!("GET /v1/sandboxes/{ID}"));
    respond(
        status_req,
        "200 OK",
        "",
        json!({"sandbox_id": ID, "status": "exited", "exit_code": 0, "stdout": "AP_RUN_OK\n", "stderr": ""}),
    );

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "AP_RUN_OK\n");

    let child = lab
        .ap(&["run", "--github", "other/repository", "--", "echo hi"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (resolve_req, _) = lab.request("POST /v1/projects/resolve");
    respond(
        resolve_req,
        "503 Service Unavailable",
        "",
        json!({"error": "catalog_not_configured"}),
    );
    failure(
        child.wait_with_output().unwrap(),
        "must match the repository",
    );
}

#[test]
fn run_recovers_from_interrupted_and_overloaded_status_lookups_without_relaunching() {
    let lab = Lab::new();
    let mut child = lab.start_run();
    let (request, _) = lab.request("POST /v1/sandboxes");
    respond(request, "200 OK", "", json!({"sandbox_id": ID}));

    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let status_path = format!("GET /v1/sandboxes/{ID}");
    let (request, _) = lab.request(&status_path);
    let mut early = String::new();
    stderr.read_line(&mut early).unwrap();
    assert_eq!(early, format!("Sandbox: {ID}\n"));
    drop(request);
    let (mut request, _) = lab.request(&status_path);
    request
        .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 100\r\n\r\n{")
        .unwrap();
    drop(request);
    for status in [
        "502 Bad Gateway",
        "503 Service Unavailable",
        "429 Too Many Requests",
    ] {
        let (request, _) = lab.request(&status_path);
        respond(request, status, "", json!({}));
    }
    let (request, _) = lab.request(&status_path);
    respond(
        request,
        "200 OK",
        "",
        json!({"sandbox_id": ID, "status": "exited", "exit_code": 4, "stdout": "done\n", "stderr": ""}),
    );
    let output = lab.finish_without_another_request(child);
    assert_eq!(output.status.code(), Some(4));
    assert_eq!(output.stdout, b"done\n");
    assert_eq!(stderr.read_line(&mut early).unwrap(), 0);
}

#[test]
fn run_stops_after_five_retries_and_preserves_the_sandbox_id() {
    let lab = Lab::new();
    let child = lab.start_run();
    let (request, _) = lab.request("POST /v1/sandboxes");
    respond(request, "200 OK", "", json!({"sandbox_id": ID}));
    for _ in 0..6 {
        let (request, _) = lab.request(&format!("GET /v1/sandboxes/{ID}"));
        respond(request, "504 Gateway Timeout", "", json!({}));
    }
    let output = lab.finish_without_another_request(child);
    assert!(
        output
            .stderr
            .starts_with(format!("Sandbox: {ID}\n").as_bytes())
    );
    failure(output, "Dispatcher status lookup returned HTTP 504");
}

#[test]
fn run_does_not_retry_permanent_status_lookup_failures() {
    for status in [
        "401 Unauthorized",
        "403 Forbidden",
        "404 Not Found",
        "500 Internal Server Error",
    ] {
        let lab = Lab::new();
        let child = lab.start_run();
        let (request, _) = lab.request("POST /v1/sandboxes");
        respond(request, "200 OK", "", json!({"sandbox_id": ID}));
        let (request, _) = lab.request(&format!("GET /v1/sandboxes/{ID}"));
        respond(request, status, "", json!({}));
        let output = lab.finish_without_another_request(child);
        assert!(
            output
                .stderr
                .starts_with(format!("Sandbox: {ID}\n").as_bytes())
        );
        failure(
            output,
            &format!("Dispatcher status lookup returned HTTP {}", &status[..3]),
        );
    }
}

#[test]
fn run_does_not_retry_a_failed_launch() {
    for disconnected in [false, true] {
        let lab = Lab::new();
        let child = lab.start_run();
        let (request, _) = lab.request("POST /v1/sandboxes");
        let message = if disconnected {
            drop(request);
            "Dispatcher launch request failed"
        } else {
            respond(request, "503 Service Unavailable", "", json!({}));
            "Dispatcher launch returned HTTP 503"
        };
        failure(lab.finish_without_another_request(child), message);
    }
}

#[test]
fn run_sigint_does_not_request_cancellation() {
    let lab = Lab::new();
    let child = lab.start_run();
    let (request, _) = lab.request("POST /v1/sandboxes");
    respond(request, "200 OK", "", json!({"sandbox_id": ID}));
    let (_request, _) = lab.request(&format!("GET /v1/sandboxes/{ID}"));
    #[allow(unsafe_code)]
    // SAFETY: `child.id()` is the PID of the running test child process.
    let kill_rc = unsafe { libc::kill(child.id().try_into().unwrap(), libc::SIGINT) };
    assert_eq!(kill_rc, 0);
    let output = lab.finish_without_another_request(child);
    assert_eq!(output.status.signal(), Some(libc::SIGINT));
    assert_eq!(output.stderr, format!("Sandbox: {ID}\n").as_bytes());
}

#[test]
fn snapshot_rejects_blank_or_padded_project_and_resolves_other_projects_via_catalog() {
    let lab = Lab::new();
    let key = lab.signing_key();
    let help = Command::new(env!("CARGO_BIN_EXE_ap"))
        .args(["snapshot", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.contains("<PROJECT>"));
    assert!(help.contains("from its default branch with setup only"));
    assert!(help.contains("repository code that runs in the guest, not on the host"));
    for project in ["", " ", "example ", " example"] {
        failure(
            lab.finish_without_another_request(lab.start_snapshot(project)),
            "PROJECT must be nonblank without leading or trailing whitespace",
        );
    }

    let child = lab.start_snapshot("puma/puma");
    let (request, body) = lab.request("POST /v1/projects/resolve");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({"project": "puma/puma"})
    );
    respond(
        request,
        "200 OK",
        "",
        json!({
            "project": {
                "name": "puma/puma",
                "compartment": "personal",
                "repositories": ["puma/puma"],
                "setup_script": "echo setup\n".repeat(512)
            },
            "template": "puma",
            "policy_revision": "rev-42"
        }),
    );

    let (request, body) = lab.request("POST /v1/sandboxes");
    let claims = signed_claims(&body, &key, "JWT");
    assert_eq!(claims["project"], json!("puma/puma"));
    assert_eq!(claims["compartment"], json!("personal"));
    assert_eq!(claims["repository"], json!("puma/puma"));
    assert_eq!(claims["policy_revision"], json!("rev-42"));
    assert_eq!(claims["snapshot"], json!("build"));
    respond(
        request,
        "200 OK",
        "",
        json!({"sandbox_id": ID, "status": "running"}),
    );
    let (request, _) = lab.request(&format!("GET /v1/sandboxes/{ID}"));
    respond(
        request,
        "200 OK",
        "",
        json!({"sandbox_id": ID, "status": "exited", "exit_code": 0, "stdout": "", "stderr": ""}),
    );
    let output = lab.finish_without_another_request(child);
    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("Snapshot build succeeded.")
    );
}

#[test]
fn snapshot_signs_build_claims_and_reports_the_result_after_waiting() {
    let lab = Lab::new();
    let key = lab.signing_key();
    let before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut child = lab.start_snapshot("example");
    let (request, body) = lab.request("POST /v1/sandboxes");
    let envelope: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        envelope,
        json!({"launch": envelope["launch"].as_str().unwrap()})
    );
    let claims = signed_claims(&body, &key, "JWT");
    let jti = claims["jti"].as_str().unwrap();
    assert_eq!(
        uuid::Uuid::try_parse(jti).unwrap().simple().to_string(),
        jti
    );
    let issued = claims["iat"].as_u64().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!((before - 2..=now - 2).contains(&issued));
    assert_eq!(
        claims,
        json!({
            "aud": "lab-broker", "jti": jti, "project": "example", "compartment": "lab",
            "policy_revision": "revision-1", "iat": issued, "exp": issued + 120,
            "repository": REPO, "snapshot": "build", "cpus": 1, "memory_mib": 512, "lease_seconds": 300,
        })
    );
    respond(
        request,
        "200 OK",
        "",
        json!({"sandbox_id": ID, "status": "running"}),
    );
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let status_path = format!("GET /v1/sandboxes/{ID}");
    let (request, _) = lab.request(&status_path);
    let mut early = String::new();
    stderr.read_line(&mut early).unwrap();
    assert_eq!(
        early,
        format!("Sandbox: {ID}; use ap sandbox {ID} to check status and output\n")
    );
    respond(
        request,
        "200 OK",
        "",
        json!({"sandbox_id": ID, "status": "running"}),
    );
    let (request, _) = lab.request(&status_path);
    respond(
        request,
        "200 OK",
        "",
        json!({
            "sandbox_id": ID, "status": "exited", "exit_code": 0, "stdout": "setup output\n", "stderr": "",
        }),
    );
    let output = lab.finish_without_another_request(child);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"setup output\n");
    let mut remaining = String::new();
    stderr.read_to_string(&mut remaining).unwrap();
    assert_eq!(remaining, "Snapshot build succeeded.\n");
}

#[test]
fn snapshot_surfaces_failed_setup_and_expiration() {
    let lab = Lab::new();
    lab.signing_key();
    for (result, exit_code, stdout, message) in [
        (
            json!({"sandbox_id": ID, "status": "exited", "exit_code": 17, "stdout": "setup log\n", "stderr": "setup error\n"}),
            17,
            &b"setup log\n"[..],
            "Snapshot build failed (exit code 17).\nsetup error\n",
        ),
        (
            json!({"sandbox_id": ID, "status": "expired"}),
            1,
            &b""[..],
            "expired without a result",
        ),
    ] {
        let child = lab.start_snapshot("example");
        let (request, _) = lab.request("POST /v1/sandboxes");
        respond(request, "200 OK", "", json!({"sandbox_id": ID}));
        let (request, _) = lab.request(&format!("GET /v1/sandboxes/{ID}"));
        respond(request, "200 OK", "", result);
        let output = lab.finish_without_another_request(child);
        assert_eq!(output.status.code(), Some(exit_code));
        assert_eq!(output.stdout, stdout);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(&format!("ap sandbox {ID}")), "{stderr}");
        assert!(stderr.contains(message), "{stderr}");
    }
}

#[test]
fn snapshot_does_not_retry_an_ambiguous_launch() {
    let lab = Lab::new();
    lab.signing_key();
    for disconnected in [false, true] {
        let child = lab.start_snapshot("example");
        let (request, _) = lab.request("POST /v1/sandboxes");
        let message = if disconnected {
            drop(request);
            "Dispatcher launch request failed"
        } else {
            respond(request, "503 Service Unavailable", "", json!({}));
            "Dispatcher launch returned HTTP 503"
        };
        failure(lab.finish_without_another_request(child), message);
    }
}

#[test]
fn snapshot_sigint_does_not_request_cancellation() {
    let lab = Lab::new();
    lab.signing_key();
    let child = lab.start_snapshot("example");
    let (request, _) = lab.request("POST /v1/sandboxes");
    respond(request, "200 OK", "", json!({"sandbox_id": ID}));
    let (_request, _) = lab.request(&format!("GET /v1/sandboxes/{ID}"));
    #[allow(unsafe_code)]
    // SAFETY: `child.id()` is the PID of the running test child process.
    let kill_rc = unsafe { libc::kill(child.id().try_into().unwrap(), libc::SIGINT) };
    assert_eq!(kill_rc, 0);
    let output = lab.finish_without_another_request(child);
    assert_eq!(output.status.signal(), Some(libc::SIGINT));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains(&format!("ap sandbox {ID}"))
    );
}

#[test]
fn cancel_usage_limits_cancellation_to_standalone_runs() {
    let lab = Lab::new();
    let help = Command::new(env!("CARGO_BIN_EXE_ap"))
        .args(["cancel", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.contains("<SANDBOX_ID>"));
    assert!(help.contains("only for a standalone `ap run` command"));
    assert!(help.contains("ap sandbox SANDBOX_ID` to check final status and output"));
    for args in [vec!["cancel"], vec!["cancel", SESSION, ID]] {
        let child = lab
            .ap(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        failure(
            lab.finish_without_another_request(child),
            "Usage: ap cancel",
        );
    }
}

#[test]
fn cancel_signs_exact_standalone_claims_and_reports_only_the_received_status() {
    let lab = Lab::new();
    let key = lab.signing_key();
    let lock = File::open(lab.home.path()).unwrap();
    lock.try_lock().unwrap();
    for status in ["running", "exited"] {
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let child = lab.start_cancel(ID);
        let (request, body) = lab.request(&format!("POST /v1/sandboxes/{ID}/cancel"));
        let envelope: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            envelope,
            json!({"launch": envelope["launch"].as_str().unwrap()})
        );
        let claims = signed_claims(&body, &key, "ap-cancel+jwt");
        let issued = claims["iat"].as_u64().unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!((before - 2..=now - 2).contains(&issued));
        assert_eq!(
            claims,
            json!({
                "aud": "lab-broker", "project": "example", "compartment": "lab", "repository": REPO,
                "policy_revision": "revision-1", "sub": ID, "iat": issued, "exp": issued + 60,
            })
        );
        let mut receipt = json!({"sandbox_id": ID, "status": status}).to_string();
        if status == "running" {
            receipt.push_str(&" ".repeat(4096 - receipt.len()));
        }
        respond_raw(request, "200 OK", "", &receipt);
        let output = lab.finish_without_another_request(child);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty());
        assert_eq!(output.stdout, format!(
            "Cancellation request for sandbox {ID}; reported status: {status}.\nUse ap sandbox {ID} to check final status and output.\n"
        ).as_bytes());
    }
    assert!(!lab.home.path().join("cluster").exists());
}

#[test]
fn cancel_rejects_invalid_id_scope_and_signing_credentials_before_sending() {
    let lab = Lab::new();
    for id in ["..", "4547ABB6CB6945BE9AB06DDAB9CB5775"] {
        failure(
            lab.finish_without_another_request(lab.start_cancel(id)),
            "sandbox ID must be 32 lowercase hexadecimal characters",
        );
    }
    failure(
        lab.finish_without_another_request(lab.start_cancel(ID)),
        "opening operator-private.pem",
    );
    lab.signing_key();
    let key_path = lab.home.path().join("operator-private.pem");
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    failure(
        lab.finish_without_another_request(lab.start_cancel(ID)),
        "operator-private.pem must not be accessible to group or others",
    );
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    let config_path = lab.home.path().join("client.json");
    let config: Value = serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    for (field, value, message) in [
        (
            "repository",
            " ",
            "client.json launch bindings cannot be blank",
        ),
        (
            "broker_id",
            " ",
            "client.json launch bindings cannot be blank",
        ),
        (
            "project",
            " ",
            "client.json launch bindings cannot be blank",
        ),
        (
            "compartment",
            " ",
            "client.json launch bindings cannot be blank",
        ),
        (
            "policy_revision",
            " ",
            "client.json launch bindings cannot be blank",
        ),
    ] {
        let mut invalid = config.clone();
        invalid[field] = json!(value);
        fs::write(&config_path, invalid.to_string()).unwrap();
        failure(
            lab.finish_without_another_request(lab.start_cancel(ID)),
            message,
        );
    }
    fs::write(&config_path, config.to_string()).unwrap();
    fs::set_permissions(lab.home.path(), fs::Permissions::from_mode(0o755)).unwrap();
    failure(
        lab.finish_without_another_request(lab.start_cancel(ID)),
        "client home must be a directory owned by the current user with mode 0700",
    );
}

#[test]
fn cancel_rejects_nonexact_receipts_without_polling_or_retrying() {
    let lab = Lab::new();
    lab.signing_key();
    let valid = json!({"sandbox_id": ID, "status": "running"}).to_string();
    let oversized = format!("{valid}{}", " ".repeat(4097 - valid.len()));
    let invalid_json = "response could not be read as valid JSON";
    for (body, message) in [
        (json!([ID, "running"]).to_string(), invalid_json),
        (json!({"sandbox_id": ID}).to_string(), invalid_json),
        (
            json!({"sandbox_id": ID, "status": "starting"}).to_string(),
            invalid_json,
        ),
        (
            json!({"sandbox_id": ID, "status": {"running": null}}).to_string(),
            invalid_json,
        ),
        (
            json!({"sandbox_id": ID, "status": "exited", "stdout": "do not print"}).to_string(),
            invalid_json,
        ),
        (
            json!({"sandbox_id": SESSION, "status": "running"}).to_string(),
            "mismatched sandbox ID",
        ),
        (
            format!(r#"{{"sandbox_id":"{ID}","status":"running","status":"exited"}}"#),
            invalid_json,
        ),
        (format!("{valid} {{}}"), invalid_json),
        (oversized, "response is too large"),
    ] {
        let child = lab.start_cancel(ID);
        let (request, _) = lab.request(&format!("POST /v1/sandboxes/{ID}/cancel"));
        respond_raw(request, "200 OK", "", &body);
        let output = lab.finish_without_another_request(child);
        assert!(String::from_utf8_lossy(&output.stderr).contains(&format!("ap sandbox {ID}")));
        failure(output, message);
    }
}

#[test]
fn cancel_does_not_follow_redirects_or_retry_failed_submissions() {
    let lab = Lab::new();
    lab.signing_key();
    for (status, message) in [
        (Some("202 Accepted"), "returned HTTP 202"),
        (Some("307 Temporary Redirect"), "returned HTTP 307"),
        (Some("403 Forbidden"), "returned HTTP 403"),
        (Some("503 Service Unavailable"), "returned HTTP 503"),
        (None, "request failed"),
    ] {
        let child = lab.start_cancel(ID);
        let (request, _) = lab.request(&format!("POST /v1/sandboxes/{ID}/cancel"));
        if let Some(status) = status {
            respond(
                request,
                status,
                "Location: /unexpected\r\n",
                json!({"sandbox_id": ID, "status": "running"}),
            );
        } else {
            drop(request);
        }
        let output = lab.finish_without_another_request(child);
        assert!(String::from_utf8_lossy(&output.stderr).contains(&format!("ap sandbox {ID}")));
        failure(output, message);
    }
}

fn signed_claims(body: &str, key: &SigningKey, kind: &str) -> Value {
    let json: Value = serde_json::from_str(body).unwrap();
    let segments: Vec<_> = json["launch"].as_str().unwrap().split('.').collect();
    assert_eq!(segments.len(), 3);
    let header: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segments[0]).unwrap()).unwrap();
    assert_eq!(header, json!({"alg":"EdDSA","typ":kind}));
    let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(segments[2]).unwrap()).unwrap();
    key.verifying_key()
        .verify_strict(
            format!("{}.{}", segments[0], segments[1]).as_bytes(),
            &signature,
        )
        .unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segments[1]).unwrap()).unwrap()
}

fn configure_preview(lab: &Lab, origin: &str) {
    let path = lab.home.path().join("client.json");
    let mut config: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    config["preview_origin"] = json!(origin);
    fs::write(path, config.to_string()).unwrap();
}

#[test]
fn preview_signs_only_operator_access_and_uses_the_configured_browser_origin() {
    let lab = Lab::new();
    let key = lab.signing_key();
    configure_preview(&lab, "http://localhost:18100");
    let child = lab
        .ap(&["preview", "start", SESSION, ID, "3000"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (request, body) = lab.request("POST /v1/previews");
    let claims = signed_claims(&body, &key, "ap-preview-request+jwt");
    assert_eq!(claims["session_id"], SESSION);
    assert_eq!(claims["sub"], ID);
    assert_eq!(claims["port"], 3000);
    assert_eq!(claims["audience"], "operator");
    assert_eq!(claims["lease_seconds"], 300);
    assert_eq!(claims["repository"], REPO);
    assert_eq!(
        claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
        60
    );
    let id = claims["jti"].as_str().unwrap();
    let expiry = claims["exp"].as_u64().unwrap() + 100;
    respond(
        request,
        "200 OK",
        "",
        json!({"preview_id":id, "sandbox_id":ID, "status":"connected",
        "audience":"operator", "expires_at":expiry, "port":3000}),
    );
    let output = lab.finish_without_another_request(child);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        output.stdout,
        format!("http://{id}.localhost:18100/\n").as_bytes()
    );
    let child = lab
        .ap(&["preview", "revoke", SESSION, id])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (request, body) = lab.request(&format!("POST /v1/previews/{id}/revoke"));
    let revoke = signed_claims(&body, &key, "ap-preview-revoke+jwt");
    assert_eq!(revoke["sub"], id);
    assert_eq!(revoke["session_id"], SESSION);
    respond(
        request,
        "200 OK",
        "",
        json!({"preview_id":id,"status":"revoked"}),
    );
    assert!(lab.finish_without_another_request(child).status.success());
}

#[test]
fn preview_list_needs_no_signing_key_and_binds_all_links_to_the_scoped_placement() {
    let lab = Lab::new();
    configure_preview(&lab, "https://preview.example.com");
    let expiry = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 150;
    let first = json!({"preview_id":PRIOR, "port":3000, "expires_at":expiry});
    let next = json!({"preview_id":SESSION, "port":4000, "expires_at":expiry});
    let list = |session: &str, sandbox: &str, previews: Value| {
        let child = lab
            .ap(&["preview", "list", SESSION, ID])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (request, body) = lab.request(&format!("GET /v1/workspaces/{SESSION}/{ID}/previews"));
        assert!(body.is_empty());
        respond(
            request,
            "200 OK",
            "",
            json!({"session_id":session,"sandbox_id":sandbox,"previews":previews}),
        );
        lab.finish_without_another_request(child)
    };
    let found = list(SESSION, ID, json!([first, next]));
    assert!(found.status.success(), "{found:?}");
    assert_eq!(found.stdout, format!("3000 {expiry} https://{PRIOR}.preview.example.com/\n4000 {expiry} https://{SESSION}.preview.example.com/\n").as_bytes());
    let empty = list(SESSION, ID, json!([]));
    assert!(empty.status.success() && empty.stdout.is_empty());
    for output in [
        list(PRIOR, ID, json!([first])),
        list(SESSION, PRIOR, json!([first])),
        list(SESSION, ID, json!([first, first])),
        list(SESSION, ID, json!([first, [SESSION, 4000, expiry]])),
        list(SESSION, ID, json!([first, {"preview_id":SESSION,"port":4000,"expires_at":1}])),
        list(SESSION, ID, json!([first, {"preview_id":SESSION,"port":4000,"expires_at":expiry,"url":"https://elsewhere.test/"}])),
        list(SESSION, ID, json!([first, {"preview_id":"evil.test","port":4000,"expires_at":expiry}])),
        list(SESSION, ID, json!([first, {"preview_id":SESSION,"port":80,"expires_at":expiry}])),
        list(SESSION, ID, json!((0..9).map(|i| json!({"preview_id":format!("{i:032x}"),"port":3000,"expires_at":expiry})).collect::<Vec<_>>())),
    ] {
        assert!(!output.status.success() && output.stdout.is_empty(), "{output:?}");
    }
}

#[test]
fn preview_login_is_local_and_bound_to_the_exact_preview_origin_and_challenge() {
    let lab = Lab::new();
    let key = lab.signing_key();
    let nonce = "a".repeat(64);
    let login = || lab.ap(&["preview", "login", ID, &nonce]).output().unwrap();
    for site in [
        "http://example.com",
        "http://localhost:8000/path",
        "http://localhost:0",
        "https://preview.example.com:0",
        "https://user@example.com",
        "https://example.com#other",
        "http://127.0.0.1:80",
        "https://*.example.com",
    ] {
        configure_preview(&lab, site);
        let output = login();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
    configure_preview(&lab, "https://preview.example.com");
    let output = login();
    assert!(output.status.success(), "{output:?}");
    let bytes = URL_SAFE_NO_PAD
        .decode(String::from_utf8(output.stdout).unwrap().trim())
        .unwrap();
    let signature = Signature::from_slice(&bytes).unwrap();
    let message = format!("ap-preview-view-v1\nhttps://{ID}.preview.example.com\n{nonce}");
    key.verifying_key()
        .verify_strict(message.as_bytes(), &signature)
        .unwrap();
    assert_eq!(
        lab.dispatcher.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn preview_never_prints_an_unconfirmed_link_or_submits_again() {
    let lab = Lab::new();
    lab.signing_key();
    configure_preview(&lab, "http://localhost:18100");
    for lost in [true, false] {
        let child = lab
            .ap(&["preview", "start", SESSION, ID, "3000"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (request, body) = lab.request("POST /v1/previews");
        let claims = signed_claims(
            &body,
            &SigningKey::from_bytes(&[42; 32]),
            "ap-preview-request+jwt",
        );
        let id = claims["jti"].as_str().unwrap();
        if lost {
            drop(request);
        } else {
            respond(
                request,
                "200 OK",
                "",
                json!({"preview_id":id,"sandbox_id":ID, "status":"connected",
                "audience":"operator","expires_at":claims["exp"],"port":3000,"url":"https://elsewhere.test"}),
            );
        }
        let output = lab.finish_without_another_request(child);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains(&format!("ap preview revoke {SESSION} {id}"))
        );
    }
}

#[test]
fn preview_revoke_requires_a_final_object_receipt() {
    let lab = Lab::new();
    lab.signing_key();
    for (status, body) in [
        ("202 Accepted", json!({"preview_id":ID,"status":"revoked"})),
        ("200 OK", json!([ID, "revoked"])),
    ] {
        let child = lab
            .ap(&["preview", "revoke", SESSION, ID])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (request, _) = lab.request(&format!("POST /v1/previews/{ID}/revoke"));
        respond(request, status, "", body);
        let output = lab.finish_without_another_request(child);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}

fn workspace_claims(body: &str, key: &SigningKey) -> Value {
    signed_claims(body, key, "JWT")
}

#[test]
fn workspace_recovery_replays_the_exact_start_or_wake_after_restart() {
    for (args, prior) in [
        (["start", "--github", REPO], None),
        (["wake", SESSION, PRIOR], Some(PRIOR)),
    ] {
        let lab = Lab::new();
        let key = lab.signing_key();
        let mut child = lab.workspace(&args);
        let (request, body) = lab.request("POST /v1/sandboxes");
        let claims = workspace_claims(&body, &key);
        let session = claims["workspace"]["session_id"].as_str().unwrap();
        let placement = json!({"session_id":session,"resume_from":prior});
        assert_eq!(claims["workspace"], placement);
        if prior.is_some() {
            assert_eq!(session, SESSION);
        }
        let path = lab.home.path().join(PENDING);
        let record: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(record["body"], body);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!fs::read_to_string(&path).unwrap().contains(DEVICE_TOKEN));
        failure(
            lab.finish_without_another_request(lab.workspace(&["recover"])),
            "another ap process is handling a workspace POST",
        );
        if prior.is_some() {
            child.kill().unwrap();
            assert!(!child.wait().unwrap().success());
            drop(request);
        } else {
            drop(request);
            let output = lab.finish_without_another_request(child);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(claims["jti"].as_str().unwrap()));
            assert!(stderr.contains(session));
            assert!(!stderr.contains(record["body"].as_str().unwrap()));
            failure(output, "pending workspace POST in workspace-pending.json");
        }
        failure(
            lab.finish_without_another_request(lab.workspace(&args)),
            "ap workspace recover",
        );
        failure(
            lab.finish_without_another_request(lab.workspace(&["abandon"])),
            "cannot abandon before",
        );

        lab.configure("http://127.0.0.1:1");
        failure(
            lab.finish_without_another_request(lab.workspace(&["recover"])),
            "Dispatcher URL has changed",
        );
        lab.configure(&format!("http://{}", lab.dispatcher.local_addr().unwrap()));
        fs::remove_file(lab.home.path().join("operator-private.pem")).unwrap();
        let rejected = lab.workspace(&["recover"]);
        let (request, replay) = lab.request("POST /v1/sandboxes");
        assert_eq!(replay, body);
        respond(
            request,
            "403 Forbidden",
            "",
            json!({"error":"launch_not_authorized"}),
        );
        failure(
            lab.finish_without_another_request(rejected),
            "ap workspace recover",
        );
        assert!(path.exists());

        let recovered = lab.workspace(&["recover"]);
        let (request, replay) = lab.request("POST /v1/sandboxes");
        assert_eq!(replay, body);
        respond(
            request,
            "200 OK",
            "",
            json!({"sandbox_id":ID,"status":"starting"}),
        );
        let (request, _) = lab.request(&format!("GET /v1/sandboxes/{ID}"));
        respond(
            request,
            "200 OK",
            "",
            json!({"sandbox_id":ID,"status":"running","session_id":session,"resume_from":prior}),
        );
        let output = lab.finish_without_another_request(recovered);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, format!("{ID} running\n").as_bytes());
        assert!(!path.exists());
    }
}

#[test]
fn workspace_clears_definitive_rejection_but_keeps_ambiguous_response() {
    let lab = Lab::new();
    lab.signing_key();
    let pending = lab.home.path().join(PENDING);
    for (response, cleared) in [
        (json!({"error":"operation_conflict"}), true),
        (json!({"error":"unrecognized"}), false),
    ] {
        let child = lab.workspace(&["start", "--github", REPO]);
        let (request, _) = lab.request("POST /v1/sandboxes");
        respond(request, "409 Conflict", "", response);
        failure(
            lab.finish_without_another_request(child),
            "Dispatcher workspace start returned HTTP 409",
        );
        assert_eq!(pending.exists(), !cleared);
    }
    let before = fs::read(&pending).unwrap();
    let recover = lab.workspace(&["recover"]);
    let (request, _) = lab.request("POST /v1/sandboxes");
    respond(
        request,
        "409 Conflict",
        "",
        json!({"error":"capacity_exhausted"}),
    );
    failure(
        lab.finish_without_another_request(recover),
        "Dispatcher workspace start returned HTTP 409",
    );
    assert_eq!(fs::read(&pending).unwrap(), before);
}

#[test]
fn workspace_start_resolves_catalog_repository_via_dispatcher() {
    let lab = Lab::new();
    let key = lab.signing_key();
    let child = lab.workspace(&["start", "--github", "other/repository"]);

    let (resolve_req, resolve_body) = lab.request("POST /v1/projects/resolve");
    assert_eq!(
        serde_json::from_str::<Value>(&resolve_body).unwrap(),
        json!({"repository": "other/repository"})
    );
    respond(
        resolve_req,
        "200 OK",
        "",
        json!({
            "project": {"name": "other-project", "compartment": "personal"},
            "template": "default",
            "policy_revision": "rev-catalog-ws-1"
        }),
    );

    let (start_req, start_body) = lab.request("POST /v1/sandboxes");
    let claims = workspace_claims(&start_body, &key);
    assert_eq!(claims["project"], json!("other-project"));
    assert_eq!(claims["compartment"], json!("personal"));
    assert_eq!(claims["policy_revision"], json!("rev-catalog-ws-1"));
    assert_eq!(claims["repository"], json!("other/repository"));
    let session_id = claims["workspace"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    respond(
        start_req,
        "200 OK",
        "",
        json!({"sandbox_id": ID, "status": "starting"}),
    );

    let (poll_req, _) = lab.request(&format!("GET /v1/sandboxes/{ID}"));
    respond(
        poll_req,
        "200 OK",
        "",
        json!({"sandbox_id": ID, "status": "running", "session_id": session_id, "resume_from": Value::Null}),
    );

    let output = lab.finish_without_another_request(child);
    assert!(
        output.status.success(),
        "{:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains(ID),
        "stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );

    let child = lab.workspace(&["start", "--github", "other/repository"]);
    let (resolve_req, _) = lab.request("POST /v1/projects/resolve");
    respond(
        resolve_req,
        "503 Service Unavailable",
        "",
        json!({"error": "catalog_not_configured"}),
    );
    failure(
        lab.finish_without_another_request(child),
        "must match the repository",
    );
}

#[test]
fn workspace_abandon_removes_only_an_expired_private_record_and_never_calls_dispatcher() {
    let lab = Lab::new();
    let key = lab.signing_key();
    let child = lab.workspace(&["wake", SESSION, PRIOR]);
    let (request, body) = lab.request("POST /v1/sandboxes");
    drop(request);
    failure(
        lab.finish_without_another_request(child),
        "ap workspace recover",
    );
    let path = lab.home.path().join(PENDING);
    let mut record: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut claims = workspace_claims(&body, &key);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for (exp, allowed) in [(now - 60, false), (now - 360, true)] {
        claims["iat"] = json!(exp - 120);
        claims["exp"] = json!(exp);
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let signed = format!("{header}.{payload}");
        let signature = URL_SAFE_NO_PAD.encode(key.sign(signed.as_bytes()).to_bytes());
        record["body"] = json!(json!({"launch":format!("{signed}.{signature}")}).to_string());
        fs::write(&path, record.to_string()).unwrap();
        if !allowed {
            failure(
                lab.finish_without_another_request(lab.workspace(&["abandon"])),
                "cannot abandon before",
            );
            assert!(path.exists());
        }
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    failure(
        lab.finish_without_another_request(lab.workspace(&["recover"])),
        "must not be accessible to group or others",
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let moved = path.with_extension("private");
    fs::rename(&path, &moved).unwrap();
    symlink(&moved, &path).unwrap();
    failure(
        lab.finish_without_another_request(lab.workspace(&["recover"])),
        "opening workspace-pending.json",
    );
    fs::remove_file(&path).unwrap();
    fs::rename(&moved, &path).unwrap();
    fs::remove_file(lab.home.path().join("client.json")).unwrap();
    let output = lab.finish_without_another_request(lab.workspace(&["abandon"]));
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("does not cancel a remote workspace"));
    assert!(!path.exists());
}

#[test]
fn workspace_start_and_wake_reject_unrelated_inspections() {
    for (args, extra, error) in [
        (
            ["start", "--github", REPO],
            json!({}),
            "mismatched workspace session ID",
        ),
        (
            ["start", "--github", REPO],
            json!({"resume_from": PRIOR}),
            "mismatched workspace resume_from",
        ),
        (
            ["start", "--github", REPO],
            json!({"status":"running"}),
            "mismatched workspace resume_from",
        ),
        (
            ["start", "--github", REPO],
            json!({"status": "archived", "resume_from": null}),
            "workspace is archived",
        ),
        (
            ["wake", SESSION, PRIOR],
            json!({"session_id":PRIOR,"resume_from":PRIOR}),
            "mismatched workspace session ID",
        ),
        (
            ["wake", SESSION, PRIOR],
            json!({"status":"running"}),
            "mismatched workspace resume_from",
        ),
        (
            ["wake", SESSION, PRIOR],
            json!({"resume_from":null}),
            "mismatched workspace resume_from",
        ),
    ] {
        let lab = Lab::new();
        let key = lab.signing_key();
        let child = lab.workspace(&args);
        let (request, body) = lab.request("POST /v1/sandboxes");
        let claims = workspace_claims(&body, &key);
        respond(
            request,
            "200 OK",
            "",
            json!({"sandbox_id":ID,"status":"running"}),
        );
        let (request, _) = lab.request(&format!("GET /v1/sandboxes/{ID}"));
        let mut result = json!({"sandbox_id":ID,"status":"running"});
        if !extra.as_object().unwrap().is_empty() {
            result["session_id"] = claims["workspace"]["session_id"].clone();
        }
        result
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        respond(request, "200 OK", "", result);
        failure(lab.finish_without_another_request(child), error);
        assert_eq!(
            lab.home.path().join(PENDING).exists(),
            error != "workspace is archived"
        );
    }
}

#[test]
fn workspace_lifecycle_checks_the_session_and_names_the_failed_operation() {
    for (verb, status) in [("suspend", "suspended"), ("archive", "archived")] {
        let lab = Lab::new();
        let key = lab.signing_key();
        for session in [None, Some(PRIOR), Some(SESSION)] {
            let child = lab.workspace(&[verb, SESSION, ID]);
            let (request, body) = lab.request(&format!("POST /v1/sandboxes/{ID}/{verb}"));
            let claims = signed_claims(&body, &key, &format!("ap-{verb}+jwt"));
            assert_eq!(claims["session_id"], SESSION);
            assert_eq!(claims["sub"], ID);
            if let Some(session) = session {
                respond(request, "200 OK", "", json!({"sandbox_id":ID}));
                let (request, _) = lab.request(&format!("GET /v1/sandboxes/{ID}"));
                respond(
                    request,
                    "200 OK",
                    "",
                    json!({"sandbox_id":ID,"session_id":session,"status":status}),
                );
                let output = lab.finish_without_another_request(child);
                if session == SESSION {
                    assert!(output.status.success());
                    assert_eq!(output.stdout, format!("{ID} {status}\n").as_bytes());
                } else {
                    failure(output, "mismatched workspace session ID");
                }
            } else {
                respond(
                    request,
                    "409 Conflict",
                    "",
                    json!({"error":"invalid_state"}),
                );
                failure(
                    lab.finish_without_another_request(child),
                    &format!("Dispatcher {verb} returned HTTP 409"),
                );
            }
        }
    }
}

#[test]
fn workspace_list_uses_only_paginated_metadata() {
    let lab = Lab::new();
    let child = lab.workspace(&["list"]);
    let (request, _) = lab.request("GET /v1/workspaces?after=0");
    respond(
        request,
        "200 OK",
        "",
        json!({"workspaces":[{"session_id":SESSION,"sandbox_id":PRIOR,"resume_from":null,"status":"suspended"}], "next_after":7}),
    );
    let (request, _) = lab.request("GET /v1/workspaces?after=7");
    respond(
        request,
        "200 OK",
        "",
        json!({"workspaces":[{"session_id":SESSION,"sandbox_id":ID,"resume_from":PRIOR,"status":"running"}], "next_after":null}),
    );
    let output = lab.finish_without_another_request(child);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stdout,
        format!("{SESSION} {PRIOR} suspended\n{SESSION} {ID} running\n").as_bytes()
    );
}

#[test]
fn workspace_list_rejects_invalid_cursors_and_does_not_print_unsafe_pages() {
    let lab = Lab::new();
    for cursor in [
        json!(-1),
        json!(0),
        json!(1.5),
        json!("1"),
        json!(false),
        serde_json::from_str("18446744073709551616").unwrap(),
    ] {
        let child = lab.workspace(&["list"]);
        let (request, _) = lab.request("GET /v1/workspaces?after=0");
        respond(
            request,
            "200 OK",
            "",
            json!({"workspaces":[], "next_after":cursor}),
        );
        let error = if cursor == json!(0) {
            "invalid workspace list cursor"
        } else {
            "valid JSON"
        };
        failure(lab.finish_without_another_request(child), error);
    }
    let child = lab.workspace(&["list"]);
    let (request, _) = lab.request("GET /v1/workspaces?after=0");
    respond(request, "200 OK", "", json!({"workspaces":[]}));
    failure(lab.finish_without_another_request(child), "valid JSON");

    let child = lab.workspace(&["list"]);
    let (request, _) = lab.request("GET /v1/workspaces?after=0");
    respond(
        request,
        "200 OK",
        "",
        json!({"workspaces":[], "next_after":5}),
    );
    let (request, _) = lab.request("GET /v1/workspaces?after=5");
    respond(
        request,
        "200 OK",
        "",
        json!({"workspaces":[], "next_after":5}),
    );
    failure(
        lab.finish_without_another_request(child),
        "invalid workspace list cursor",
    );
    for (key, value) in [
        ("session_id", "\x1b[2J"),
        ("sandbox_id", "\x1b[2J"),
        ("resume_from", "\x1b[2J"),
        ("status", "\x1b[2J"),
    ] {
        let child = lab.workspace(&["list"]);
        let (request, _) = lab.request("GET /v1/workspaces?after=0");
        let entry =
            json!({"session_id":SESSION,"sandbox_id":ID,"resume_from":PRIOR,"status":"running"});
        let mut invalid = entry.clone();
        invalid[key] = json!(value);
        respond(
            request,
            "200 OK",
            "",
            json!({"workspaces":[entry, invalid], "next_after":null}),
        );
        failure(
            lab.finish_without_another_request(child),
            "invalid workspace",
        );
    }
}

#[test]
fn sandbox_reports_running_and_expired_and_rejects_malformed_results() {
    let lab = Lab::new();
    let inspect = |result| {
        let child = lab
            .ap(&["sandbox", ID])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (request, _) = lab.request(&format!("GET /v1/sandboxes/{ID}"));
        respond(request, "200 OK", "", result);
        child.wait_with_output().unwrap()
    };
    let running = inspect(json!({"sandbox_id": ID, "status": "running"}));
    assert!(running.status.success());
    assert_eq!(running.stdout, format!("{ID} running\n").as_bytes());
    assert!(running.stderr.is_empty());
    failure(
        inspect(json!({"sandbox_id": ID, "status": "expired"})),
        "expired without a command result",
    );
    failure(
        inspect(json!({"sandbox_id": "\x1b[2J", "status": "running"})),
        "mismatched sandbox ID",
    );
    for result in [
        json!({"sandbox_id": ID, "status": "not-a-status"}),
        json!({"sandbox_id": ID, "status": "exited", "exit_code": 256, "stdout": "", "stderr": ""}),
        json!({"sandbox_id": ID, "status": "exited", "exit_code": 0, "stdout": ""}),
    ] {
        failure(inspect(result), "could not be read as valid JSON");
    }
}

#[test]
fn sandbox_refuses_redirects_without_exposing_credentials_or_response_text() {
    let lab = Lab::new();
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    target.set_nonblocking(true).unwrap();
    let child = lab
        .ap(&["sandbox", ID])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (request, _) = lab.request(&format!("GET /v1/sandboxes/{ID}"));
    respond(
        request,
        "307 Temporary Redirect",
        &format!(
            "Location: http://{}/redirect\r\n",
            target.local_addr().unwrap()
        ),
        json!({"error": format!("\x1b[2J{DEVICE_TOKEN}")}),
    );
    failure(child.wait_with_output().unwrap(), "returned HTTP 307");
    assert_eq!(
        target.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn run_and_sandbox_use_the_unix_socket_without_following_redirects() {
    let lab = Lab::new();
    let socket_dir = tempfile::tempdir_in("/tmp").unwrap();
    let socket_path = socket_dir.path().join("dispatcher.sock");
    let socket = UnixListener::bind(&socket_path).unwrap();
    socket.set_nonblocking(true).unwrap();
    lab.configure(&format!("unix://{}", socket_path.display()));
    let key = SigningKey::from_bytes(&[42; 32]);
    write_private(
        &lab.home.path().join("operator-private.pem"),
        &key.to_pkcs8_pem(Default::default()).unwrap(),
    );
    let request = |path| {
        let stream = accept(|| socket.accept());
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        read_request(stream, path)
    };
    let child = lab
        .ap(&["run", "--github", REPO, "--", "exit 4"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (stream, body) = request("POST /v1/sandboxes");
    assert!(serde_json::from_str::<Value>(&body).unwrap()["launch"].is_string());
    respond(
        stream,
        "200 OK",
        "",
        json!({"sandbox_id": ID, "status": "running"}),
    );
    let status_path = format!("GET /v1/sandboxes/{ID}");
    let (stream, _) = request(&status_path);
    respond(
        stream,
        "200 OK",
        "",
        json!({"sandbox_id": ID, "status": "exited", "exit_code": 4, "stdout": "", "stderr": ""}),
    );
    let result = child.wait_with_output().unwrap();
    assert_eq!(result.status.code(), Some(4));
    assert_eq!(result.stderr, format!("Sandbox: {ID}\n").as_bytes());

    let child = lab
        .ap(&["sandbox", ID])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (stream, _) = request(&status_path);
    respond(
        stream,
        "307 Temporary Redirect",
        &format!(
            "Location: http://{}/redirect\r\n",
            lab.dispatcher.local_addr().unwrap()
        ),
        json!({}),
    );
    failure(child.wait_with_output().unwrap(), "returned HTTP 307");
    assert_eq!(
        socket.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(
        lab.dispatcher.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn client_refuses_untrusted_origins_invalid_arguments_and_unsafe_files() {
    let lab = Lab::new();
    for url in [
        "http://example.com",
        "http://localhost",
        "http://127.1",
        "http://2130706433",
        "http://127.0.0.1:bad",
        "http://127.0.0.1:/",
        "http://127.0.0.1:0",
        "https://host.example/../",
        "https://user@host.example",
        "https://host.example?",
        "https://host.example/#",
        "https://host.example\\@127.0.0.1",
        "file:///tmp",
    ] {
        lab.configure(url);
        failure(
            lab.ap(&["sandbox", ID]).output().unwrap(),
            "literal loopback HTTP origin",
        );
    }
    for url in [
        "unix://relative.sock",
        "unix://host/tmp/dispatcher.sock",
        "unix:///tmp/dispatcher.sock?query",
    ] {
        lab.configure(url);
        failure(
            lab.ap(&["sandbox", ID]).output().unwrap(),
            "unix:///absolute/path",
        );
    }
    lab.configure(&format!("http://{}", lab.dispatcher.local_addr().unwrap()));
    failure(
        lab.ap(&["sandbox", "../anything"]).output().unwrap(),
        "32 lowercase hexadecimal characters",
    );
    failure(
        lab.ap(&["run", "--github", REPO, "--", "   "])
            .output()
            .unwrap(),
        "command must be nonblank",
    );
    failure(
        lab.ap(&["run", "--github", "not-a-repo", "--", "echo hi"])
            .output()
            .unwrap(),
        "--github requires a GitHub owner/repo",
    );

    let config = lab.home.path().join("client.json");
    fs::set_permissions(&config, fs::Permissions::from_mode(0o666)).unwrap();
    failure(
        lab.ap(&["sandbox", ID]).output().unwrap(),
        "client.json must not be writable by group or others",
    );
    fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).unwrap();
    let token = lab.home.path().join("operator.token");
    fs::set_permissions(&token, fs::Permissions::from_mode(0o644)).unwrap();
    failure(
        lab.ap(&["sandbox", ID]).output().unwrap(),
        "must not be accessible to group or others",
    );
    fs::rename(&token, token.with_extension("real")).unwrap();
    symlink(token.with_extension("real"), &token).unwrap();
    failure(
        lab.ap(&["sandbox", ID]).output().unwrap(),
        "opening operator.token",
    );
    fs::set_permissions(lab.home.path(), fs::Permissions::from_mode(0o755)).unwrap();
    failure(lab.ap(&["sandbox", ID]).output().unwrap(), "mode 0700");
    assert_eq!(
        lab.dispatcher.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

const HARNESS: &str = "cccccccccccccccccccccccccccccccc";
const NEXT_HARNESS: &str = "dddddddddddddddddddddddddddddddd";

fn hosted(session: &str, status: &str, harness: &str, interface: &str) -> Value {
    json!({"session_id":session, "harness_id":HARNESS, "status":status,
        "harness":harness, "interface":interface, "model_id":format!("test/{harness}"),
        "sandbox_id":ID, "resume_from":null})
}

fn lazy_hosted(session: &str, status: &str, harness: &str, interface: &str) -> Value {
    let mut record = hosted(session, status, harness, interface);
    record["sandbox_id"] = Value::Null;
    record["workspace_seconds"] = json!(300);
    record
}

fn workspace_entry(session: &str, id: &str, prior: Option<&str>, status: &str) -> Value {
    json!({"session_id":session, "sandbox_id":id, "resume_from":prior, "status":status})
}

fn workspace_list(lab: &Lab, entries: &[Value]) {
    let (request, _) = lab.request("GET /v1/workspaces?after=0");
    respond(
        request,
        "200 OK",
        "",
        json!({"workspaces":entries,"next_after":null}),
    );
}

fn workspace_status(lab: &Lab, id: &str, entry: Value) {
    let (request, _) = lab.request(&format!("GET /v1/sandboxes/{id}"));
    respond(request, "200 OK", "", entry);
}

fn ready_workspace(lab: &Lab, session: &str) {
    let entry = workspace_entry(session, ID, None, "running");
    workspace_list(lab, std::slice::from_ref(&entry));
    workspace_status(lab, ID, entry);
}

fn session_status(lab: &Lab, session: &str, status: &str, entry: Value) {
    let (request, _) = lab.request(&format!("GET /v1/sessions/{session}"));
    respond(request, status, "", entry);
}

fn standalone_pi(status: &str) -> Value {
    let mut current = hosted(SESSION, status, "pi", "rpc");
    current["sandbox_id"] = Value::Null;
    current
}

fn pane_frame(start: u64, data: &[u8], closed: bool) -> Value {
    json!({"offset": start + data.len() as u64, "data": URL_SAFE_NO_PAD.encode(data), "closed":closed})
}

fn pane_input(harness: &str, offset: Option<u64>, input: &[u8], eof: bool) -> Value {
    json!({"harness_id":harness, "offset":offset, "input":URL_SAFE_NO_PAD.encode(input), "eof":eof})
}

fn defer_session(lab: &Lab, harness: &str, interface: &str) -> String {
    let output = lab.finish_without_another_request(
        lab.ap(&[
            "new",
            "--github",
            REPO,
            "--harness",
            harness,
            "--interface",
            interface,
            "--defer",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap(),
    );
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout.iter().filter(|&&byte| byte == b'\n').count(),
        1
    );
    assert_eq!(output.stdout.last(), Some(&b'\n'));
    let receipt: Value = serde_json::from_slice(&output.stdout).unwrap();
    let id = receipt["session_id"].as_str().unwrap();
    assert_eq!(id.len(), 32);
    assert!(
        id.bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert_eq!(
        receipt,
        json!({"session_id":id,"model_id":format!("test/{harness}"),"harness":harness,"interface":interface})
    );
    id.to_owned()
}

#[test]
fn defer_rejects_unusable_bindings_before_writing_an_intent() {
    let lab = Lab::new();
    let path = lab.home.path().join("client.json");
    let config: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for (field, value, error) in [
        (
            "dispatcher_url",
            "http://invalid.example",
            "dispatcher_url must",
        ),
        ("dispatcher_url", "unix://relative", "dispatcher_url must"),
        ("policy_revision", "  ", "launch bindings cannot be blank"),
    ] {
        let mut changed = config.clone();
        changed[field] = json!(value);
        fs::write(&path, changed.to_string()).unwrap();
        let output = lab
            .ap(&[
                "new",
                "--github",
                REPO,
                "--harness",
                "pi",
                "--interface",
                "rpc",
                "--defer",
            ])
            .output()
            .unwrap();
        assert!(output.stdout.is_empty());
        failure(output, error);
        assert_eq!(fs::read_dir(lab.home.path()).unwrap().count(), 2);
    }
}

#[test]
fn new_defer_and_discard_are_local_and_leave_no_per_session_lock() {
    let lab = Lab::new();
    fs::remove_file(lab.home.path().join("operator.token")).unwrap();
    for (harness, interface) in [("pi", "rpc"), ("claude", "stream-json"), ("pi", "rpc")] {
        let id = defer_session(&lab, harness, interface);
        let pending = lab.home.path().join(format!("session-{id}-pending.json"));
        assert_eq!(
            pending.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        for (field, replacement, message) in [
            (
                "dispatcher_url",
                json!("http://127.0.0.1:1"),
                "Dispatcher URL has changed",
            ),
            (
                "policy_revision",
                json!("changed"),
                "launch bindings have changed",
            ),
            (
                "models",
                json!({"pi":"test/other", "claude":"test/other"}),
                "does not match the session model",
            ),
        ] {
            let config_path = lab.home.path().join("client.json");
            let original = fs::read(&config_path).unwrap();
            let mut changed: Value = serde_json::from_slice(&original).unwrap();
            changed[field] = replacement;
            fs::write(&config_path, changed.to_string()).unwrap();
            let intent = fs::read(&pending).unwrap();
            failure(lab.ap(&["discard", &id]).output().unwrap(), message);
            assert_eq!(fs::read(&pending).unwrap(), intent);
            fs::write(config_path, original).unwrap();
        }
        let output = lab.ap(&["discard", &id]).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
        assert!(!pending.exists());
        failure(
            lab.ap(&["discard", &id]).output().unwrap(),
            "no deferred session intent",
        );
    }
    let mut files: Vec<_> = fs::read_dir(lab.home.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    files.sort();
    assert_eq!(files, ["client.json", "session-deferred.lock"]);
    failure(
        lab.ap(&["new", "--github", REPO, "--harness", "pi", "--defer"])
            .output()
            .unwrap(),
        "--interface must be rpc or stream-json",
    );
    failure(
        lab.ap(&[
            "new",
            "--github",
            REPO,
            "--harness",
            "pi",
            "--interface",
            "stream-json",
            "--defer",
        ])
        .output()
        .unwrap(),
        "--interface must be tui or rpc for pi",
    );
    assert_eq!(
        lab.dispatcher.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn resume_deferred_session_fences_wrong_interface_and_replays_interrupted_posts() {
    let lab = Lab::new();
    let key = lab.signing_key();
    let id = defer_session(&lab, "pi", "rpc");
    let pending = lab.home.path().join(format!("session-{id}-pending.json"));
    let spawn = |args: &[&str]| {
        lab.ap(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let deny_mismatch = || {
        let original = fs::read(&pending).unwrap();
        failure(
            lab.finish_without_another_request(spawn(&[
                "resume",
                &id,
                "--interface",
                "stream-json",
            ])),
            "session interface is rpc; expected stream-json",
        );
        assert_eq!(fs::read(&pending).unwrap(), original);
    };
    let deny_discard = |message| {
        failure(
            lab.finish_without_another_request(spawn(&["discard", &id])),
            message,
        );
    };
    deny_mismatch();
    let mut child = spawn(&["resume", &id, "--interface", "rpc"]);
    let (request, launch_body) = lab.request("POST /v1/sessions");
    let claims = signed_claims(&launch_body, &key, "ap-host+jwt");
    assert_eq!(claims["workspace_seconds"], 300);
    assert!(claims["sandbox_id"].is_null());
    assert_eq!(claims["session_id"], id);
    assert_eq!(claims["interface"], "rpc");
    assert_eq!(claims["model_id"], "test/pi");
    child.kill().unwrap();
    child.wait().unwrap();
    drop(request);
    deny_mismatch();
    deny_discard("not a never-started deferred intent");

    let child = spawn(&["resume", &id, "--interface", "rpc"]);
    let (request, replay) = lab.request("POST /v1/sessions");
    assert_eq!(replay, launch_body);
    respond(
        request,
        "200 OK",
        "",
        lazy_hosted(&id, "running", "pi", "rpc"),
    );
    session_status(
        &lab,
        &id,
        "200 OK",
        lazy_hosted(&id, "running", "pi", "rpc"),
    );
    assert!(!lab.home.path().join("workspace-pending.json").exists());
    let (request, body) = lab.request(&format!("POST /v1/sessions/{id}/pane"));
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        pane_input(HARNESS, None, b"", false)
    );
    respond(request, "200 OK", "", pane_frame(0, b"{}\n", true));
    let output = lab.finish_without_another_request(child);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"{}\n");
    deny_discard("no deferred session intent");
}

#[test]
fn resume_expected_interface_fences_remote_wake_and_attach() {
    let lab = Lab::new();
    lab.signing_key();
    for (status, interface, harness) in [
        ("running", "stream-json", "claude"),
        ("suspended", "tui", "pi"),
    ] {
        let child = lab
            .ap(&["resume", SESSION, "--interface", "rpc"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        session_status(
            &lab,
            SESSION,
            "200 OK",
            hosted(SESSION, status, harness, interface),
        );
        failure(
            lab.finish_without_another_request(child),
            &format!("session interface is {interface}; expected rpc"),
        );
    }
}

#[test]
fn new_starts_only_the_harness_and_resume_replays_exact_launch_then_streams_claude_prompt() {
    let lab = Lab::new();
    let key = lab.signing_key();
    let child = lab
        .ap(&[
            "new",
            "--github",
            REPO,
            "--harness",
            "claude",
            "--interface",
            "stream-json",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (request, exact) = lab.request("POST /v1/sessions");
    let claims = signed_claims(&exact, &key, "ap-host+jwt");
    let session = claims["session_id"].as_str().unwrap();
    assert_eq!(session.len(), 32);
    assert_eq!(claims.as_object().unwrap().len(), 16);
    assert!(claims["sandbox_id"].is_null());
    assert_eq!(claims["workspace_seconds"], 300);
    assert!(claims["resume_from"].is_null());
    assert_eq!(claims["repository"], REPO);
    assert_eq!(claims["harness"], "claude");
    assert_eq!(claims["interface"], "stream-json");
    assert_eq!(claims["model_id"], "test/claude");
    assert_eq!(claims["lease_seconds"], 300);
    assert!(!lab.home.path().join("workspace-pending.json").exists());
    let pending = lab
        .home
        .path()
        .join(format!("session-{session}-pending.json"));
    assert_eq!(
        pending.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    respond(
        request,
        "502 Bad Gateway",
        "",
        json!({"error":"broker_unconfirmed"}),
    );
    failure(
        lab.finish_without_another_request(child),
        &format!("ap resume {session} to retry the exact request"),
    );

    let mut child = lab
        .ap(&["resume", session])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (request, retried) = lab.request("POST /v1/sessions");
    assert_eq!(retried, exact);
    respond(
        request,
        "200 OK",
        "",
        lazy_hosted(session, "starting", "claude", "stream-json"),
    );
    let (request, _) = lab.request(&format!("GET /v1/sessions/{session}"));
    respond(
        request,
        "200 OK",
        "",
        lazy_hosted(session, "running", "claude", "stream-json"),
    );
    assert!(!pending.exists());

    let path = format!("POST /v1/sessions/{session}/pane");
    let (poll, body) = lab.request(&path);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        pane_input(HARNESS, None, b"", false)
    );
    let mut stdin = child.stdin.take().unwrap();
    let prompt = "plain prompt: what is in this repo?\n".as_bytes();
    stdin.write_all(prompt).unwrap();
    let (request, body) = lab.request(&path);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        pane_input(HARNESS, Some(0), prompt, false)
    );
    respond(request, "200 OK", "", pane_frame(0, b"{", false));
    drop(stdin);
    let (request, body) = lab.request(&path);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        pane_input(HARNESS, Some(1), b"", true)
    );
    respond(
        request,
        "200 OK",
        "",
        pane_frame(1, b"\"type\":\"result\"}\n", true),
    );
    let output = lab.finish_without_another_request(child);
    drop(poll);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"{\"type\":\"result\"}\n");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains(session) && stderr.contains(HARNESS) && !stderr.contains(DEVICE_TOKEN));
}

#[test]
fn resume_refuses_changed_bindings_before_retrying_a_rejected_initial_harness() {
    let lab = Lab::new();
    let key = lab.signing_key();
    let child = lab
        .ap(&[
            "new",
            "--github",
            REPO,
            "--harness",
            "pi",
            "--interface",
            "rpc",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (request, body) = lab.request("POST /v1/sessions");
    let claims = signed_claims(&body, &key, "ap-host+jwt");
    let session = claims["session_id"].as_str().unwrap();
    respond(
        request,
        "409 Conflict",
        "",
        json!({"error":"capacity_exhausted"}),
    );
    failure(
        lab.finish_without_another_request(child),
        "Broker has no capacity for this harness",
    );
    let config_path = lab.home.path().join("client.json");
    let config: Value = serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    let pending = lab
        .home
        .path()
        .join(format!("session-{session}-pending.json"));
    let original = fs::read(&pending).unwrap();
    for (field, replacement, message) in [
        (
            "dispatcher_url",
            json!("http://127.0.0.1:1"),
            "Dispatcher URL has changed",
        ),
        (
            "broker_id",
            json!("other-broker"),
            "launch bindings have changed",
        ),
        (
            "project",
            json!("other-project"),
            "launch bindings have changed",
        ),
        (
            "compartment",
            json!("other-compartment"),
            "launch bindings have changed",
        ),
        (
            "policy_revision",
            json!("other-policy"),
            "launch bindings have changed",
        ),
        (
            "repository",
            json!("another/repo"),
            "launch bindings have changed",
        ),
        (
            "models",
            json!({"pi":"test/other"}),
            "does not match the session model",
        ),
    ] {
        let mut changed = config.clone();
        changed[field] = replacement;
        fs::write(&config_path, changed.to_string()).unwrap();
        failure(
            lab.finish_without_another_request(lab.resume(session, false)),
            message,
        );
        assert_eq!(fs::read(&pending).unwrap(), original);
    }
    fs::write(&config_path, config.to_string()).unwrap();
    let child = lab.resume(session, false);
    let (request, new_body) = lab.request("POST /v1/sessions");
    let new_claims = signed_claims(&new_body, &key, "ap-host+jwt");
    assert_eq!(new_claims["session_id"], session);
    assert_eq!(new_claims["workspace_seconds"], 300);
    assert_eq!(new_claims["repository"], REPO);
    respond(
        request,
        "409 Conflict",
        "",
        json!({"error":"capacity_exhausted"}),
    );
    failure(
        lab.finish_without_another_request(child),
        "Broker has no capacity for this harness",
    );
}

fn ambiguous_replacement(lab: &Lab) -> String {
    let child = lab.resume(SESSION, false);
    session_status(lab, SESSION, "200 OK", standalone_pi("suspended"));
    let (request, exact) = lab.request("POST /v1/sessions");
    drop(request);
    failure(
        lab.finish_without_another_request(child),
        "to retry the exact request",
    );
    exact
}

#[test]
fn resume_replays_or_reconciles_a_live_launch_without_eof_on_empty_stdin() {
    for reconcile in [false, true] {
        let lab = Lab::new();
        lab.signing_key();
        let exact = ambiguous_replacement(&lab);
        let pending = lab
            .home
            .path()
            .join(format!("session-{SESSION}-pending.json"));
        let original = fs::read(&pending).unwrap();
        if reconcile {
            for (status, code, lookup) in [
                ("502 Bad Gateway", "broker_unconfirmed", None),
                (
                    "409 Conflict",
                    "operation_conflict",
                    Some(("200 OK", standalone_pi("suspended"))),
                ),
                (
                    "403 Forbidden",
                    "launch_not_authorized",
                    Some(("404 Not Found", json!({"error":"unknown_session"}))),
                ),
            ] {
                let child = lab.resume(SESSION, false);
                let (request, body) = lab.request("POST /v1/sessions");
                assert_eq!(body, exact);
                respond(request, status, "", json!({"error":code}));
                let expected = if let Some((status, entry)) = lookup {
                    session_status(&lab, SESSION, status, entry);
                    "--abandon"
                } else {
                    "to retry the exact request"
                };
                failure(lab.finish_without_another_request(child), expected);
                assert_eq!(fs::read(&pending).unwrap(), original);
            }
        }

        let child = lab.resume(SESSION, false);
        let (request, body) = lab.request("POST /v1/sessions");
        assert_eq!(body, exact);
        let mut new = standalone_pi("running");
        new["harness_id"] = json!(NEXT_HARNESS);
        new["resume_from"] = json!(HARNESS);
        if reconcile {
            respond(
                request,
                "403 Forbidden",
                "",
                json!({"error":"launch_not_authorized"}),
            );
            session_status(&lab, SESSION, "200 OK", new.clone());
        } else {
            respond(request, "200 OK", "", new.clone());
        }
        session_status(&lab, SESSION, "200 OK", new);
        assert!(!pending.exists());
        let (request, body) = lab.request(&format!("POST /v1/sessions/{SESSION}/pane"));
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            pane_input(NEXT_HARNESS, None, b"", false)
        );
        thread::sleep(Duration::from_millis(100));
        assert_eq!(
            lab.dispatcher.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        respond(request, "200 OK", "", pane_frame(0, b"{}\n", true));
        let output = lab.finish_without_another_request(child);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"{}\n");
    }
}

#[test]
fn resume_abandon_checks_the_signed_lease_and_scoped_current_session_without_posting() {
    let lab = Lab::new();
    let key = lab.signing_key();
    let body = ambiguous_replacement(&lab);
    let pending = lab
        .home
        .path()
        .join(format!("session-{SESSION}-pending.json"));
    let mut record: Value = serde_json::from_slice(&fs::read(&pending).unwrap()).unwrap();
    let mut claims = signed_claims(&body, &key, "ap-host+jwt");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for (exp, expired) in [(now - 60, false), (now - 360, true)] {
        claims["iat"] = json!(exp - 120);
        claims["exp"] = json!(exp);
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"ap-host+jwt"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let signed = format!("{header}.{payload}");
        let signature = URL_SAFE_NO_PAD.encode(key.sign(signed.as_bytes()).to_bytes());
        record["stage"]["Launch"]["body"] =
            json!(json!({"launch":format!("{signed}.{signature}")}).to_string());
        fs::write(&pending, record.to_string()).unwrap();
        if !expired {
            failure(
                lab.finish_without_another_request(lab.resume(SESSION, true)),
                &format!("before Unix time {}", exp + 300),
            );
            assert!(pending.exists());
        }
    }
    let original = fs::read(&pending).unwrap();
    let config_path = lab.home.path().join("client.json");
    let config: Value = serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    let mut changed = config.clone();
    changed["repository"] = json!("another/repo");
    fs::write(&config_path, changed.to_string()).unwrap();
    for abandon in [false, true] {
        failure(
            lab.finish_without_another_request(lab.resume(SESSION, abandon)),
            "launch bindings have changed",
        );
        assert_eq!(fs::read(&pending).unwrap(), original);
    }
    fs::write(&config_path, config.to_string()).unwrap();
    let mut wrong_session = standalone_pi("suspended");
    wrong_session["session_id"] = json!(PRIOR);
    let mut wrong_selection = standalone_pi("suspended");
    wrong_selection["model_id"] = json!("test/other");
    let wrong_workspace_type = hosted(SESSION, "running", "pi", "tui");
    for (status, entry, message) in [
        (
            "404 Not Found",
            json!({"error":"unknown_sandbox"}),
            "did not confirm session absence",
        ),
        (
            "502 Bad Gateway",
            json!({}),
            "pending session lookup returned HTTP 502",
        ),
        ("200 OK", wrong_session, "invalid hosted session lineage"),
        (
            "200 OK",
            wrong_selection,
            "does not match the pending harness selection",
        ),
        (
            "200 OK",
            wrong_workspace_type,
            "does not match the pending harness selection or workspace type",
        ),
    ] {
        let child = lab.resume(SESSION, true);
        session_status(&lab, SESSION, status, entry);
        failure(lab.finish_without_another_request(child), message);
        assert_eq!(fs::read(&pending).unwrap(), original);
    }
    let mut replacement = standalone_pi("running");
    replacement["harness_id"] = json!(NEXT_HARNESS);
    replacement["resume_from"] = json!(HARNESS);
    replacement["interface"] = json!("tui");
    let child = lab.resume(SESSION, false);
    let (request, retried) = lab.request("POST /v1/sessions");
    assert_eq!(retried, record["stage"]["Launch"]["body"].as_str().unwrap());
    respond(
        request,
        "409 Conflict",
        "",
        json!({"error":"operation_conflict"}),
    );
    session_status(&lab, SESSION, "200 OK", replacement.clone());
    failure(
        lab.finish_without_another_request(child),
        "does not match the pending harness selection",
    );
    assert_eq!(fs::read(&pending).unwrap(), original);

    let child = lab.resume(SESSION, true);
    session_status(&lab, SESSION, "200 OK", replacement);
    let output = lab.finish_without_another_request(child);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("does not end a remote session"));
    assert!(!pending.exists());
}

#[test]
fn resume_live_pi_rpc_does_not_retry_ambiguous_input() {
    let lab = Lab::new();
    let mut child = lab
        .ap(&["resume", SESSION])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (request, _) = lab.request(&format!("GET /v1/sessions/{SESSION}"));
    respond(
        request,
        "200 OK",
        "",
        hosted(SESSION, "running", "pi", "rpc"),
    );
    ready_workspace(&lab, SESSION);
    let path = format!("POST /v1/sessions/{SESSION}/pane");
    let (poll, _) = lab.request(&path);
    let input = b"{\"type\":\"get_state\"}\n";
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input).unwrap();
    let (request, body) = lab.request(&path);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        pane_input(HARNESS, Some(0), input, false)
    );
    respond(
        request,
        "502 Bad Gateway",
        "",
        json!({"error":"pane_unavailable"}),
    );
    failure(
        lab.finish_without_another_request(child),
        "pane input could not be confirmed and was not retried",
    );
    drop((stdin, poll));
}

#[test]
fn resume_structured_input_fences_lost_history_while_the_first_poll_is_in_flight() {
    let lab = Lab::new();
    let mut child = lab
        .ap(&["resume", SESSION])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    session_status(&lab, SESSION, "200 OK", standalone_pi("running"));
    let path = format!("POST /v1/sessions/{SESSION}/pane");
    let (poll, body) = lab.request(&path);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        pane_input(HARNESS, None, b"", false)
    );

    let input = b"{\"type\":\"get_state\"}\n";
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input).unwrap();
    let (request, body) = lab.request(&path);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        pane_input(HARNESS, Some(0), input, false)
    );
    respond(
        request,
        "409 Conflict",
        "",
        json!({"error":"operation_conflict"}),
    );
    let output = lab.finish_without_another_request(child);
    assert!(output.stdout.is_empty());
    failure(output, "pane input returned HTTP 409");
    drop((stdin, poll));
}

#[allow(unsafe_code)]
fn open_terminal() -> (File, File) {
    let mut master = -1;
    let mut slave = -1;
    assert_eq!(
        // SAFETY: `master` and `slave` are valid writable `c_int` pointers; optional name/termios/winsize pointers are null.
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0
    );
    // SAFETY: `openpty` returned 0, so `master` and `slave` are newly opened, unowned valid file descriptors.
    unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) }
}

#[allow(unsafe_code)]
fn terminal_output(master: &mut File, suffix: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut output = Vec::new();
    let mut bytes = [0; 1024];
    while !output.ends_with(suffix.as_bytes()) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let mut descriptor = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `descriptor` is a valid single-element `pollfd` struct matching `nfds = 1`.
        let ready = unsafe { libc::poll(&mut descriptor, 1, remaining.as_millis() as libc::c_int) };
        assert!(
            ready > 0,
            "waiting for {suffix:?}; got {:?}",
            String::from_utf8_lossy(&output)
        );
        let count = master.read(&mut bytes).unwrap();
        assert!(count > 0 && !remaining.is_zero());
        output.extend_from_slice(&bytes[..count]);
    }
    String::from_utf8(output).unwrap()
}

const RESUME_NOTICE: &str = "Last known status shown. Resuming may start a harness or sandbox.\r\n";
const RESUME_PROMPT: &str = "Select a session by number (Enter to cancel): ";

fn session_page(lab: &Lab, after: u64, entries: &[Value], next_after: Option<u64>) {
    let (request, body) = lab.request(&format!("GET /v1/sessions?after={after}"));
    assert!(body.is_empty());
    respond(
        request,
        "200 OK",
        "",
        json!({"sessions":entries,"next_after":next_after}),
    );
}

fn picker(lab: &Lab, slave: &File) -> Child {
    lab.ap(&["resume"])
        .stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

#[test]
fn resume_picker_requires_terminal_stdin_and_stdout_without_discovery() {
    let lab = Lab::new();
    let (_master, slave) = open_terminal();
    for terminal_input in [true, false] {
        let child = lab
            .ap(&["resume"])
            .stdin(if terminal_input {
                Stdio::from(slave.try_clone().unwrap())
            } else {
                Stdio::null()
            })
            .stdout(if terminal_input {
                Stdio::piped()
            } else {
                Stdio::from(slave.try_clone().unwrap())
            })
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        failure(
            lab.finish_without_another_request(child),
            "requires terminal stdin and stdout",
        );
    }
}

#[test]
fn resume_picker_does_not_resume_the_only_choice_on_blank_eof_or_bad_input() {
    let lab = Lab::new();
    for (input, error) in [
        (&b"\n"[..], None),
        (&b"\x04"[..], None),
        (
            &b"1\x04"[..],
            Some("incomplete or too long session selection"),
        ),
        (&b"2\n"[..], Some("select a session number between 1 and 1")),
        (
            &b"no\n"[..],
            Some("select a session number between 1 and 1"),
        ),
        (
            &[b'1'; 64][..],
            Some("incomplete or too long session selection"),
        ),
    ] {
        let (mut master, slave) = open_terminal();
        let child = picker(&lab, &slave);
        session_page(&lab, 0, &[hosted(SESSION, "suspended", "pi", "tui")], None);
        assert_eq!(
            terminal_output(&mut master, RESUME_PROMPT),
            format!("{RESUME_NOTICE}1) {SESSION} suspended pi test/pi\r\n{RESUME_PROMPT}")
        );
        master.write_all(input).unwrap();
        if input.len() == 64 {
            master.write_all(b"\n").unwrap();
        }
        let output = lab.finish_without_another_request(child);
        if let Some(error) = error {
            failure(output, error);
        } else {
            assert!(output.status.success());
            assert!(output.stderr.is_empty());
        }
    }
}

#[test]
fn resume_picker_refuses_no_choices_invalid_records_and_too_many_choices() {
    let lab = Lab::new();
    let (mut master, slave) = open_terminal();
    let child = picker(&lab, &slave);
    session_page(&lab, 0, &[], None);
    assert!(lab.finish_without_another_request(child).status.success());
    let message = "No sessions to resume.\r\n";
    assert_eq!(terminal_output(&mut master, message), message);

    let (master, slave) = open_terminal();
    let mut invalid = hosted(SESSION, "running", "pi", "tui");
    invalid["model_id"] = json!("test/pi\x1b[2J");
    let child = picker(&lab, &slave);
    session_page(&lab, 0, &[invalid], None);
    failure(
        lab.finish_without_another_request(child),
        "invalid hosted model ID",
    );
    let mut descriptor = libc::pollfd {
        fd: master.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    #[allow(unsafe_code)]
    // SAFETY: `descriptor` is a valid single-element `pollfd` struct matching `nfds = 1`.
    let polled = unsafe { libc::poll(&mut descriptor, 1, 0) };
    assert_eq!(polled, 0);

    let child = picker(&lab, &slave);
    let entries: Vec<_> = (0..101)
        .map(|i| hosted(&format!("{i:032x}"), "running", "pi", "tui"))
        .collect();
    session_page(&lab, 0, &entries[..75], Some(75));
    session_page(&lab, 75, &entries[75..], None);
    failure(
        lab.finish_without_another_request(child),
        "too many sessions to display",
    );
    #[allow(unsafe_code)]
    // SAFETY: `descriptor` is a valid single-element `pollfd` struct matching `nfds = 1`.
    let polled = unsafe { libc::poll(&mut descriptor, 1, 0) };
    assert_eq!(polled, 0);
}

#[test]
fn resume_picker_revalidates_the_selected_session_before_workspace_wake_or_launch() {
    let lab = Lab::new();
    lab.signing_key();
    let listed = hosted(SESSION, "suspended", "pi", "tui");
    for (field, replacement, error) in [
        ("interface", "rpc", "session changed since selection"),
        ("model_id", "test/other", "session changed since selection"),
        (
            "harness_id",
            NEXT_HARNESS,
            "session changed since selection",
        ),
        ("sandbox_id", PRIOR, "session changed since selection"),
        ("session_id", PRIOR, "invalid hosted session lineage"),
    ] {
        let (mut master, slave) = open_terminal();
        let child = picker(&lab, &slave);
        session_page(&lab, 0, std::slice::from_ref(&listed), None);
        terminal_output(&mut master, RESUME_PROMPT);
        master.write_all(b"1\n").unwrap();
        let mut current = listed.clone();
        current[field] = json!(replacement);
        session_status(&lab, SESSION, "200 OK", current);
        failure(lab.finish_without_another_request(child), error);
    }

    let (mut master, slave) = open_terminal();
    let child = picker(&lab, &slave);
    session_page(&lab, 0, &[listed], None);
    terminal_output(&mut master, RESUME_PROMPT);
    master.write_all(b"1\n").unwrap();
    session_status(
        &lab,
        SESSION,
        "404 Not Found",
        json!({"error":"unknown_session"}),
    );
    failure(
        lab.finish_without_another_request(child),
        "session lookup returned HTTP 404",
    );
}

#[test]
fn resume_picker_leaves_a_pending_session_for_explicit_recovery() {
    let lab = Lab::new();
    let id = defer_session(&lab, "pi", "rpc");
    let (mut master, slave) = open_terminal();
    let child = picker(&lab, &slave);
    session_page(&lab, 0, &[hosted(&id, "suspended", "pi", "tui")], None);
    terminal_output(&mut master, RESUME_PROMPT);
    master.write_all(b"1\n").unwrap();
    failure(
        lab.finish_without_another_request(child),
        &format!("run ap resume {id} to recover it"),
    );
}

#[test]
fn native_tui_detaches_without_eof_and_restores_terminal() {
    resume_and_detach_tui(false);
}

#[test]
fn resume_picker_attaches_a_paginated_choice_and_restores_terminal() {
    resume_and_detach_tui(true);
}

fn resume_and_detach_tui(use_picker: bool) {
    let lab = Lab::new();
    let (mut master, slave) = open_terminal();
    let termios = || {
        let mut mode = MaybeUninit::uninit();
        #[allow(unsafe_code)]
        // SAFETY: `slave` is a valid open PTY fd and `mode` points to writable `termios` storage.
        let rc = unsafe { libc::tcgetattr(slave.as_raw_fd(), mode.as_mut_ptr()) };
        assert_eq!(rc, 0);
        #[allow(unsafe_code)]
        // SAFETY: `tcgetattr` returned 0, so `mode` is initialized.
        unsafe {
            mode.assume_init()
        }
    };
    let original = termios();
    let child = if use_picker {
        let child = picker(&lab, &slave);
        session_page(
            &lab,
            0,
            &[
                hosted(ID, "running", "pi", "rpc"),
                hosted(PRIOR, "suspended", "claude", "tui"),
            ],
            Some(9),
        );
        session_page(
            &lab,
            9,
            &[
                hosted(NEXT_HARNESS, "running", "claude", "stream-json"),
                hosted(SESSION, "running", "pi", "tui"),
            ],
            None,
        );
        assert_eq!(
            terminal_output(&mut master, RESUME_PROMPT),
            format!(
                "{RESUME_NOTICE}1) {ID} running pi test/pi\r\n2) {PRIOR} suspended claude test/claude\r\n3) {NEXT_HARNESS} running claude test/claude\r\n4) {SESSION} running pi test/pi\r\n{RESUME_PROMPT}"
            )
        );
        assert_eq!(termios().c_lflag, original.c_lflag);
        master.write_all(b"4\n").unwrap();
        assert_eq!(terminal_output(&mut master, "4\r\n"), "4\r\n");
        child
    } else {
        lab.ap(&["resume", SESSION])
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let (request, _) = lab.request(&format!("GET /v1/sessions/{SESSION}"));
    respond(
        request,
        "200 OK",
        "",
        hosted(SESSION, "running", "pi", "tui"),
    );
    ready_workspace(&lab, SESSION);
    let path = format!("POST /v1/sessions/{SESSION}/pane");
    let (poll, _) = lab.request(&path);
    assert_eq!(termios().c_lflag & (libc::ICANON | libc::ECHO), 0);
    master.write_all(b"x\x1dy").unwrap();
    let (request, body) = lab.request(&path);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        pane_input(HARNESS, None, b"x", false)
    );
    respond(request, "200 OK", "", pane_frame(0, b"", false));
    assert!(lab.finish_without_another_request(child).status.success());
    let restored = termios();
    assert_eq!(restored.c_lflag, original.c_lflag);
    assert_eq!(restored.c_oflag, original.c_oflag);
    assert_eq!(restored.c_iflag, original.c_iflag);
    assert_eq!(restored.c_cc, original.c_cc);
    drop(poll);
}

#[test]
fn resume_reuses_current_workspace_and_reports_the_broker_fence() {
    let lab = Lab::new();
    let key = lab.signing_key();
    for fenced in [true, false] {
        let child = lab
            .ap(&["resume", SESSION])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (request, _) = lab.request(&format!("GET /v1/sessions/{SESSION}"));
        respond(
            request,
            "200 OK",
            "",
            hosted(SESSION, "suspended", "pi", "rpc"),
        );
        let (request, _) = lab.request("GET /v1/workspaces?after=0");
        respond(
            request,
            "200 OK",
            "",
            json!({"workspaces":[
            {"session_id":SESSION,"sandbox_id":ID,"status":"suspended","resume_from":null},
            {"session_id":SESSION,"sandbox_id":PRIOR,"status":"running","resume_from":ID}],"next_after":null}),
        );
        let (request, _) = lab.request(&format!("GET /v1/sandboxes/{PRIOR}"));
        respond(
            request,
            "200 OK",
            "",
            json!({"sandbox_id":PRIOR,"session_id":SESSION,"resume_from":ID,"status":"running"}),
        );
        let (request, body) = lab.request("POST /v1/sessions");
        let claims = signed_claims(&body, &key, "ap-host+jwt");
        assert_eq!(claims["session_id"], SESSION);
        assert_eq!(claims["sandbox_id"], PRIOR);
        assert_eq!(claims["resume_from"], HARNESS);
        if fenced {
            respond(
                request,
                "409 Conflict",
                "",
                json!({"error":"operation_conflict"}),
            );
            failure(
                lab.finish_without_another_request(child),
                "original lease expires",
            );
            assert!(
                !lab.home
                    .path()
                    .join(format!("session-{SESSION}-pending.json"))
                    .exists()
            );
        } else {
            let mut result = hosted(SESSION, "running", "pi", "rpc");
            result["harness_id"] = json!(NEXT_HARNESS);
            result["sandbox_id"] = json!(PRIOR);
            result["resume_from"] = json!(HARNESS);
            respond(request, "200 OK", "", result.clone());
            let (request, _) = lab.request(&format!("GET /v1/sessions/{SESSION}"));
            result["status"] = json!("exited");
            respond(request, "200 OK", "", result);
            failure(
                lab.finish_without_another_request(child),
                &format!("harness {NEXT_HARNESS} is exited"),
            );
        }
    }
}

#[test]
fn suspend_is_signed_for_only_the_current_harness_and_sessions_list_paginates() {
    let lab = Lab::new();
    let key = lab.signing_key();
    let child = lab
        .ap(&["suspend", SESSION])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (request, _) = lab.request(&format!("GET /v1/sessions/{SESSION}"));
    respond(
        request,
        "200 OK",
        "",
        hosted(SESSION, "running", "pi", "rpc"),
    );
    let (request, body) = lab.request(&format!("POST /v1/sessions/{SESSION}/suspend"));
    let claims = signed_claims(&body, &key, "ap-host-suspend+jwt");
    assert_eq!(claims.as_object().unwrap().len(), 9);
    assert_eq!(claims["session_id"], SESSION);
    assert_eq!(claims["sub"], HARNESS);
    assert_eq!(
        claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
        60
    );
    respond(
        request,
        "200 OK",
        "",
        hosted(SESSION, "stopping", "pi", "rpc"),
    );
    let (request, _) = lab.request(&format!("GET /v1/sessions/{SESSION}"));
    respond(
        request,
        "200 OK",
        "",
        hosted(SESSION, "suspended", "pi", "rpc"),
    );
    let output = lab.finish_without_another_request(child);
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("workspace unchanged")
    );

    let child = lab
        .ap(&["sessions"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (request, _) = lab.request("GET /v1/sessions?after=0");
    respond(
        request,
        "200 OK",
        "",
        json!({"sessions":[hosted(SESSION, "suspended", "pi", "rpc")], "next_after":9}),
    );
    let (request, _) = lab.request("GET /v1/sessions?after=9");
    respond(
        request,
        "200 OK",
        "",
        json!({"sessions":[], "next_after":null}),
    );
    let output = lab.finish_without_another_request(child);
    assert!(output.status.success());
    assert_eq!(
        output.stdout,
        format!("{SESSION} {HARNESS} suspended pi rpc test/pi {ID}\n").as_bytes()
    );
}

#[test]
fn resume_wakes_a_suspended_workspace_before_replacing_its_harness() {
    let lab = Lab::new();
    let key = lab.signing_key();
    let child = lab
        .ap(&["resume", SESSION])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut placement = hosted(SESSION, "suspended", "pi", "rpc");
    let (request, _) = lab.request(&format!("GET /v1/sessions/{SESSION}"));
    respond(request, "200 OK", "", placement.clone());
    let (request, _) = lab.request("GET /v1/workspaces?after=0");
    respond(
        request,
        "200 OK",
        "",
        json!({"workspaces":[{"session_id":SESSION,"sandbox_id":ID,"status":"running","resume_from":null}], "next_after":null}),
    );
    let (request, _) = lab.request(&format!("GET /v1/sandboxes/{ID}"));
    respond(
        request,
        "200 OK",
        "",
        json!({"sandbox_id":ID,"session_id":SESSION,"resume_from":null,"status":"suspended"}),
    );
    let suspended = workspace_entry(SESSION, ID, None, "suspended");
    workspace_list(&lab, std::slice::from_ref(&suspended));
    workspace_status(&lab, ID, suspended);
    let (request, body) = lab.request("POST /v1/sandboxes");
    assert_eq!(
        workspace_claims(&body, &key)["workspace"],
        json!({"session_id":SESSION,"resume_from":ID})
    );
    respond(request, "200 OK", "", json!({"sandbox_id":PRIOR}));
    let (request, _) = lab.request(&format!("GET /v1/sandboxes/{PRIOR}"));
    respond(
        request,
        "200 OK",
        "",
        json!({"sandbox_id":PRIOR,"session_id":SESSION,"resume_from":ID,"status":"running"}),
    );
    let (request, body) = lab.request("POST /v1/sessions");
    let claims = signed_claims(&body, &key, "ap-host+jwt");
    assert_eq!(claims["sandbox_id"], PRIOR);
    assert_eq!(claims["resume_from"], HARNESS);
    placement["sandbox_id"] = json!(PRIOR);
    placement["resume_from"] = json!(HARNESS);
    placement["harness_id"] = json!(NEXT_HARNESS);
    placement["status"] = json!("starting");
    respond(request, "200 OK", "", placement.clone());
    let (request, _) = lab.request(&format!("GET /v1/sessions/{SESSION}"));
    placement["status"] = json!("expired");
    respond(request, "200 OK", "", placement);
    failure(
        lab.finish_without_another_request(child),
        &format!("harness {NEXT_HARNESS} is expired"),
    );
}

#[test]
fn resume_live_harness_attaches_without_locking_or_consuming_an_unrelated_workspace_post() {
    let lab = Lab::new();
    lab.signing_key();
    let unrelated = lab.workspace(&["wake", PRIOR, ID]);
    let (post, _) = lab.request("POST /v1/sandboxes");
    let pending = lab.home.path().join(PENDING);
    let original = fs::read(&pending).unwrap();
    let current = hosted(SESSION, "running", "pi", "rpc");
    let child = lab.resume(SESSION, false);
    session_status(&lab, SESSION, "200 OK", current.clone());
    ready_workspace(&lab, SESSION);
    let (request, _) = lab.request(&format!("POST /v1/sessions/{SESSION}/pane"));
    respond(request, "200 OK", "", pane_frame(0, b"{}\n", true));
    let output = lab.finish_without_another_request(child);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"{}\n");
    assert_eq!(fs::read(&pending).unwrap(), original);

    drop(post);
    failure(
        lab.finish_without_another_request(unrelated),
        "ap workspace recover",
    );
    let child = lab.resume(SESSION, false);
    session_status(&lab, SESSION, "200 OK", current);
    let suspended = workspace_entry(SESSION, ID, None, "suspended");
    workspace_list(&lab, std::slice::from_ref(&suspended));
    workspace_status(&lab, ID, suspended);
    failure(
        lab.finish_without_another_request(child),
        "ap workspace recover",
    );
    assert_eq!(fs::read(&pending).unwrap(), original);
}

#[test]
fn resume_live_harness_rechecks_workspace_before_waking() {
    let lab = Lab::new();
    let child = lab.resume(SESSION, false);
    session_status(
        &lab,
        SESSION,
        "200 OK",
        hosted(SESSION, "running", "pi", "rpc"),
    );
    let suspended = workspace_entry(SESSION, ID, None, "suspended");
    workspace_list(&lab, std::slice::from_ref(&suspended));
    workspace_status(&lab, ID, suspended.clone());

    let running = workspace_entry(SESSION, PRIOR, Some(ID), "running");
    workspace_list(&lab, &[suspended, running.clone()]);
    workspace_status(&lab, PRIOR, running);
    let (request, _) = lab.request(&format!("POST /v1/sessions/{SESSION}/pane"));
    respond(request, "200 OK", "", pane_frame(0, b"{}\n", true));
    let output = lab.finish_without_another_request(child);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains(&format!("Sandbox: {PRIOR}")));
    assert!(!lab.home.path().join(PENDING).exists());
}

#[test]
fn resume_live_harness_uses_confirmed_workspace_predecessor_and_replays_ambiguous_wake() {
    const WOKEN: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let lab = Lab::new();
    let key = lab.signing_key();
    let current = hosted(SESSION, "running", "pi", "rpc");
    let prior = workspace_entry(SESSION, ID, None, "suspended");
    let failed = workspace_entry(SESSION, PRIOR, Some(ID), "expired");
    let mut recovery = failed.clone();
    recovery["recover_from"] = json!(ID);

    let child = lab.resume(SESSION, false);
    session_status(&lab, SESSION, "200 OK", current.clone());
    workspace_list(&lab, &[prior.clone(), failed.clone()]);
    workspace_status(&lab, PRIOR, recovery.clone());
    workspace_status(&lab, ID, prior.clone());
    workspace_list(&lab, &[prior.clone(), failed]);
    workspace_status(&lab, PRIOR, recovery);
    workspace_status(&lab, ID, prior);
    let (request, exact) = lab.request("POST /v1/sandboxes");
    assert_eq!(
        workspace_claims(&exact, &key)["workspace"],
        json!({"session_id":SESSION,"resume_from":ID})
    );
    respond(
        request,
        "502 Bad Gateway",
        "",
        json!({"error":"broker_unconfirmed"}),
    );
    failure(
        lab.finish_without_another_request(child),
        "ap workspace recover",
    );
    assert!(lab.home.path().join(PENDING).exists());

    let child = lab.resume(SESSION, false);
    session_status(&lab, SESSION, "200 OK", current);
    let (request, replay) = lab.request("POST /v1/sandboxes");
    assert_eq!(replay, exact);
    respond(request, "200 OK", "", json!({"sandbox_id":WOKEN}));
    workspace_status(
        &lab,
        WOKEN,
        workspace_entry(SESSION, WOKEN, Some(ID), "running"),
    );
    let (request, body) = lab.request(&format!("POST /v1/sessions/{SESSION}/pane"));
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        pane_input(HARNESS, None, b"", false)
    );
    respond(request, "200 OK", "", pane_frame(0, b"{}\n", true));
    let output = lab.finish_without_another_request(child);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"{}\n");
    assert!(!lab.home.path().join(PENDING).exists());
}

#[test]
fn resume_rejects_workspace_recovery_without_exact_predecessor_and_session() {
    let lab = Lab::new();
    lab.signing_key();
    let failed = workspace_entry(SESSION, PRIOR, Some(ID), "expired");
    for (status, recorded, recover, error) in [
        (
            "expired",
            Some(ID),
            NEXT_HARNESS,
            "invalid workspace recover_from",
        ),
        (
            "expired",
            Some(NEXT_HARNESS),
            NEXT_HARNESS,
            "mismatched workspace resume_from",
        ),
        ("suspended", Some(ID), ID, "invalid workspace recover_from"),
        ("expired", Some(ID), ID, "mismatched workspace session ID"),
    ] {
        let child = lab.resume(SESSION, false);
        session_status(
            &lab,
            SESSION,
            "200 OK",
            hosted(SESSION, "suspended", "pi", "rpc"),
        );
        workspace_list(&lab, std::slice::from_ref(&failed));
        let mut snapshot = workspace_entry(SESSION, PRIOR, recorded, status);
        snapshot["recover_from"] = json!(recover);
        workspace_status(&lab, PRIOR, snapshot);
        if error == "mismatched workspace session ID" {
            workspace_status(&lab, ID, workspace_entry(PRIOR, ID, None, "suspended"));
        }
        failure(lab.finish_without_another_request(child), error);
        assert!(!lab.home.path().join(PENDING).exists());
    }
}

#[test]
fn resume_structured_output_rejects_lost_history_and_malformed_or_incomplete_records() {
    let lab = Lab::new();
    for (interface, harness, frame, error) in [
        (
            "rpc",
            "pi",
            pane_frame(61, b"ponse\"}\n", true),
            "pane output history was lost",
        ),
        (
            "stream-json",
            "claude",
            pane_frame(0, b"{\"type\":", true),
            "closed with an incomplete JSON record",
        ),
        (
            "rpc",
            "pi",
            pane_frame(0, b"not JSON\n", true),
            "invalid JSON record",
        ),
    ] {
        let child = lab.resume(SESSION, false);
        let mut current = hosted(SESSION, "running", harness, interface);
        current["sandbox_id"] = Value::Null;
        session_status(&lab, SESSION, "200 OK", current);
        let (request, _) = lab.request(&format!("POST /v1/sessions/{SESSION}/pane"));
        respond(request, "200 OK", "", frame);
        failure(lab.finish_without_another_request(child), error);
    }
}

fn resume_rpc_tail(lab: &Lab) -> Child {
    let child = lab
        .ap(&["resume", SESSION, "--interface", "rpc", "--tail"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    session_status(lab, SESSION, "200 OK", standalone_pi("running"));
    child
}

fn rpc_tail_exchange(lab: &Lab, offset: Option<u64>, input: &[u8]) -> TcpStream {
    let (request, body) = lab.request(&format!("POST /v1/sessions/{SESSION}/pane"));
    assert!(body.len() < 64 * 1024);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        pane_input(HARNESS, offset, input, false)
    );
    request
}

#[test]
fn resume_rpc_tail_requires_explicit_rpc() {
    let lab = Lab::new();
    for args in [
        vec!["resume", SESSION, "--tail"],
        vec!["resume", SESSION, "--interface", "stream-json", "--tail"],
        vec!["resume", SESSION, "--interface", "tui", "--tail"],
        vec!["resume", SESSION, "--abandon", "--tail"],
    ] {
        let child = lab
            .ap(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        failure(lab.finish_without_another_request(child), "Usage: ap");
    }
}

#[test]
fn resume_rpc_tail_finds_record_boundary_before_correlated_input() {
    let lab = Lab::new();
    let mut child = resume_rpc_tail(&lab);
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let query = b"{\"id\":\"fresh-17\",\"type\":\"get_state\"}\n";
    stdin.write_all(query).unwrap();

    let start = 1024 * 1024 + 17;
    let truncated = b"\xffrolled";
    let poll = rpc_tail_exchange(&lab, None, b"");
    respond(poll, "200 OK", "", pane_frame(start, truncated, false));
    let offset = start + truncated.len() as u64;
    let poll = rpc_tail_exchange(&lab, Some(offset), b"");
    let previous = b"{\"type\":\"response\",\"id\":\"previous\"}\n";
    let retained = [b"{}\n".as_slice(), previous].concat();
    respond(poll, "200 OK", "", pane_frame(offset, &retained, false));
    let offset = offset + retained.len() as u64;

    let path = format!("POST /v1/sessions/{SESSION}/pane");
    let (first, body) = lab.request(&path);
    let body: Value = serde_json::from_str(&body).unwrap();
    let (poll, input) = if body == pane_input(HARNESS, Some(offset), b"", false) {
        (first, rpc_tail_exchange(&lab, Some(offset), query))
    } else {
        assert_eq!(body, pane_input(HARNESS, Some(offset), query, false));
        (rpc_tail_exchange(&lab, Some(offset), b""), first)
    };
    respond(input, "200 OK", "", pane_frame(offset, b"", false));
    let reply = b"{\"type\":\"response\",\"id\":\"fresh-17\"}\n";
    respond(poll, "200 OK", "", pane_frame(offset, reply, false));
    let offset = offset + reply.len() as u64;
    let poll = rpc_tail_exchange(&lab, Some(offset), b"");
    let mut line = Vec::new();
    stdout.read_until(b'\n', &mut line).unwrap();
    assert_eq!(line, previous);
    line.clear();
    stdout.read_until(b'\n', &mut line).unwrap();
    assert_eq!(line, reply);

    let prompt = b"{\"id\":\"prompt-17\",\"type\":\"prompt\",\"message\":\"hi\"}\n";
    stdin.write_all(prompt).unwrap();
    let input = rpc_tail_exchange(&lab, Some(offset), prompt);
    respond(input, "200 OK", "", pane_frame(offset, b"", false));
    let reply = b"{\"type\":\"response\",\"id\":\"prompt-17\"}\n";
    respond(poll, "200 OK", "", pane_frame(offset, reply, true));
    let output = lab.finish_without_another_request(child);
    assert!(output.status.success(), "{:?}", output);
    line.clear();
    stdout.read_to_end(&mut line).unwrap();
    assert_eq!(line, reply);
}

#[test]
fn resume_rpc_tail_sends_fragmented_and_batched_records_whole_then_detaches_without_eof() {
    let lab = Lab::new();
    let mut child = resume_rpc_tail(&lab);
    let mut stdin = child.stdin.take().unwrap();
    let poll = rpc_tail_exchange(&lab, None, b"");
    respond(poll, "200 OK", "", pane_frame(0, b"{}\n", false));
    let poll = rpc_tail_exchange(&lab, Some(3), b"");

    let record = format!("{{\"payload\":\"{}\"}}\n", "a".repeat(32768 - 15));
    assert_eq!(record.len(), 32768);
    let split = record.len() - 2;
    stdin.write_all(&record.as_bytes()[..split]).unwrap();
    stdin
        .write_all(&[&record.as_bytes()[split..], b"{\"id\":2}\r\n"].concat())
        .unwrap();
    drop(stdin);
    let first = rpc_tail_exchange(&lab, Some(3), record.as_bytes());
    respond(first, "200 OK", "", pane_frame(3, b"", false));
    let second = rpc_tail_exchange(&lab, Some(3), b"{\"id\":2}\r\n");
    respond(second, "200 OK", "", pane_frame(3, b"", false));
    let output = lab.finish_without_another_request(child);
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(output.stdout, b"{}\n");
    drop(poll);
}

#[test]
fn resume_rpc_tail_refuses_trailing_invalid_input_without_forwarding_it_or_eof() {
    let lab = Lab::new();
    let oversized = format!("\"{}\"\n", "a".repeat(32766));
    for (trailing, error) in [
        (oversized.as_bytes(), "input record exceeds 32768 bytes"),
        (
            b"{\"type\":\"get_state\",\"nested\":\r{\"type\":\"prompt\",\"message\":\"no\"}\r}\n"
                .as_slice(),
            "invalid JSON record in RPC pane input",
        ),
        (
            b"not JSON\n".as_slice(),
            "invalid JSON record in RPC pane input",
        ),
        (
            b"{}".as_slice(),
            "input ended with an incomplete JSON record",
        ),
    ] {
        let mut child = resume_rpc_tail(&lab);
        let mut stdin = child.stdin.take().unwrap();
        let poll = rpc_tail_exchange(&lab, None, b"");
        respond(poll, "200 OK", "", pane_frame(0, b"", false));
        let poll = rpc_tail_exchange(&lab, Some(0), b"");

        stdin.write_all(b"{}\n").unwrap();
        let valid = rpc_tail_exchange(&lab, Some(0), b"{}\n");
        respond(valid, "200 OK", "", pane_frame(0, b"", false));
        stdin.write_all(trailing).unwrap();
        drop(stdin);
        failure(lab.finish_without_another_request(child), error);
        drop(poll);
    }
}

#[test]
fn resume_rpc_tail_does_not_retry_input_or_send_eof_after_an_ambiguous_failure() {
    let lab = Lab::new();
    let mut child = resume_rpc_tail(&lab);
    let poll = rpc_tail_exchange(&lab, None, b"");
    respond(poll, "200 OK", "", pane_frame(200, b"suffix\n", false));
    let poll = rpc_tail_exchange(&lab, Some(207), b"");
    let input = b"{\"id\":1,\"type\":\"get_state\"}\n";
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input).unwrap();
    drop(stdin);
    let request = rpc_tail_exchange(&lab, Some(207), input);
    respond(
        request,
        "502 Bad Gateway",
        "",
        json!({"error":"pane_unavailable"}),
    );
    failure(
        lab.finish_without_another_request(child),
        "pane input could not be confirmed and was not retried",
    );
    drop(poll);
}

#[test]
fn resume_rpc_tail_requires_continuous_valid_output_after_the_prefix() {
    let lab = Lab::new();
    for (status, frame, stdout, error) in [
        (
            "409 Conflict",
            json!({"error":"operation_conflict"}),
            b"".as_slice(),
            "structured pane output continuity could not be confirmed",
        ),
        (
            "200 OK",
            pane_frame(208, b"{}\n", true),
            b"".as_slice(),
            "could not be read as valid JSON",
        ),
        (
            "200 OK",
            pane_frame(207, b"{}\n{bad}\n", true),
            b"{}\n".as_slice(),
            "invalid JSON record",
        ),
        (
            "200 OK",
            pane_frame(207, b"{}\n{\"unfinished\":", true),
            b"{}\n".as_slice(),
            "closed with an incomplete JSON record",
        ),
    ] {
        let child = resume_rpc_tail(&lab);
        let poll = rpc_tail_exchange(&lab, None, b"");
        respond(poll, "200 OK", "", pane_frame(200, b"suffix\n", false));
        let poll = rpc_tail_exchange(&lab, Some(207), b"");
        respond(poll, status, "", frame);
        failure_with_stdout(lab.finish_without_another_request(child), error, stdout);
    }
}

#[test]
fn resume_rpc_tail_bounds_and_requires_the_initial_record_boundary() {
    let lab = Lab::new();
    for closed in [false, true] {
        let child = resume_rpc_tail(&lab);
        let mut poll = rpc_tail_exchange(&lab, None, b"");
        let mut cursor = 1024 * 1024;
        if !closed {
            let chunk = [b'x'; 32768];
            for _ in 0..31 {
                respond(poll, "200 OK", "", pane_frame(cursor, &chunk, false));
                cursor += chunk.len() as u64;
                poll = rpc_tail_exchange(&lab, Some(cursor), b"");
            }
        }
        respond(
            poll,
            "200 OK",
            "",
            pane_frame(cursor, &[b'x'; 32768], closed),
        );
        let output = lab.finish_without_another_request(child);
        assert!(output.stdout.is_empty());
        failure(
            output,
            if closed {
                "closed before the initial record boundary"
            } else {
                "output prefix has no record boundary within 1048576 bytes"
            },
        );
    }
}

#[test]
fn resume_live_stream_with_empty_redirect_does_not_send_eof_again() {
    let lab = Lab::new();
    let child = lab
        .ap(&["resume", SESSION])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (request, _) = lab.request(&format!("GET /v1/sessions/{SESSION}"));
    respond(
        request,
        "200 OK",
        "",
        hosted(SESSION, "running", "claude", "stream-json"),
    );
    ready_workspace(&lab, SESSION);
    let path = format!("POST /v1/sessions/{SESSION}/pane");
    let (request, body) = lab.request(&path);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        pane_input(HARNESS, None, b"", false)
    );
    respond(
        request,
        "200 OK",
        "",
        pane_frame(0, b"{\"type\":\"result\"}\n", true),
    );
    let output = lab.finish_without_another_request(child);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"{\"type\":\"result\"}\n");
}

#[test]
fn cancel_accepts_non_github_default_repository_in_client_json() {
    let lab = Lab::new();
    let key = lab.signing_key();
    let config_path = lab.home.path().join("client.json");
    let mut config: Value = serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    config["project"] = json!("scratch");
    config["repository"] = json!("scratch");
    fs::write(&config_path, config.to_string()).unwrap();

    let child = lab.start_cancel(ID);
    let (request, body) = lab.request(&format!("POST /v1/sandboxes/{ID}/cancel"));
    let claims = signed_claims(&body, &key, "ap-cancel+jwt");
    assert_eq!(claims["sub"], ID);
    assert_eq!(claims["project"], "scratch");
    assert_eq!(claims["repository"], "scratch");
    respond(
        request,
        "200 OK",
        "",
        json!({"sandbox_id": ID, "status": "exited"}),
    );
    let output = lab.finish_without_another_request(child);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn new_resolves_catalog_repository_and_supports_all_harnesses() {
    let lab = Lab::new();
    let key = lab.signing_key();

    let help = lab.ap(&["new", "--help"]).output().unwrap();
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    for harness in ["pi", "claude", "codex", "agy"] {
        assert!(
            help_text.contains(harness),
            "ap new --help missing harness {harness}: {help_text}"
        );
    }

    let config_path = lab.home.path().join("client.json");
    let mut config: Value = serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    config["project"] = json!("scratch");
    config["repository"] = json!("scratch");
    config["models"] = json!({
        "pi": "test/pi",
        "claude": "test/claude",
        "codex": "test/codex",
        "agy": "test/agy",
    });
    fs::write(&config_path, config.to_string()).unwrap();

    for (harness, interface) in [("codex", "rpc"), ("agy", "rpc"), ("claude", "stream-json")] {
        let child = lab
            .ap(&[
                "new",
                "--github",
                "puma/puma",
                "--harness",
                harness,
                "--interface",
                interface,
                "--defer",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (resolve_req, resolve_body) = lab.request("POST /v1/projects/resolve");
        assert_eq!(
            serde_json::from_str::<Value>(&resolve_body).unwrap(),
            json!({"repository": "puma/puma"})
        );
        respond(
            resolve_req,
            "200 OK",
            "",
            json!({
                "project": {
                    "name": "puma",
                    "compartment": "oss",
                    "repositories": ["puma/puma"],
                    "resume_script": "echo resume\n".repeat(512)
                },
                "policy_revision": "rev-puma"
            }),
        );
        let output = lab.finish_without_another_request(child);
        assert!(
            output.status.success(),
            "ap new failed for {harness}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let receipt: Value = serde_json::from_slice(&output.stdout).unwrap();
        let id = receipt["session_id"].as_str().unwrap();
        assert_eq!(receipt["harness"], harness);
        assert_eq!(receipt["interface"], interface);

        if harness == "claude" {
            let mut child = lab
                .ap(&["resume", id, "--interface", "stream-json"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let _stdin = child.stdin.take().unwrap();
            let (launch_req, launch_body) = lab.request("POST /v1/sessions");
            let claims = signed_claims(&launch_body, &key, "ap-host+jwt");
            assert_eq!(claims["project"], "puma");
            assert_eq!(claims["compartment"], "oss");
            assert_eq!(claims["policy_revision"], "rev-puma");
            assert_eq!(claims["repository"], "puma/puma");
            assert_eq!(claims["harness"], "claude");
            respond(
                launch_req,
                "200 OK",
                "",
                lazy_hosted(id, "running", "claude", "stream-json"),
            );
            let (poll_req, _) = lab.request(&format!("GET /v1/sessions/{id}"));
            respond(
                poll_req,
                "200 OK",
                "",
                lazy_hosted(id, "running", "claude", "stream-json"),
            );
            let (pane_req, _) = lab.request(&format!("POST /v1/sessions/{id}/pane"));
            respond(
                pane_req,
                "200 OK",
                "",
                pane_frame(0, b"{\"type\":\"result\"}\n", true),
            );
            let out = lab.finish_without_another_request(child);
            assert!(
                out.status.success(),
                "resume failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        } else {
            let discard = lab.ap(&["discard", id]).output().unwrap();
            assert!(
                discard.status.success(),
                "discard failed for {harness}: {}",
                String::from_utf8_lossy(&discard.stderr)
            );
        }
    }

    let child = lab
        .ap(&[
            "new",
            "--github",
            "blocked/repo",
            "--harness",
            "codex",
            "--interface",
            "rpc",
            "--defer",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (resolve_req, _) = lab.request("POST /v1/projects/resolve");
    respond(
        resolve_req,
        "403 Forbidden",
        "",
        json!({"error": "repository_not_allowed"}),
    );
    failure(
        lab.finish_without_another_request(child),
        "not allowed by the project catalog",
    );

    let child = lab
        .ap(&[
            "new",
            "--github",
            "other/repo",
            "--harness",
            "agy",
            "--interface",
            "rpc",
            "--defer",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (resolve_req, _) = lab.request("POST /v1/projects/resolve");
    respond(
        resolve_req,
        "503 Service Unavailable",
        "",
        json!({"error": "catalog_not_configured"}),
    );
    failure(
        lab.finish_without_another_request(child),
        "must match the repository",
    );
}

#[test]
fn new_resolves_default_model_from_catalog_when_client_json_omits_models() {
    let lab = Lab::new();
    let key = lab.signing_key();

    let config_path = lab.home.path().join("client.json");
    let mut config: Value = serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    config["project"] = json!("scratch");
    config["repository"] = json!("scratch");
    config.as_object_mut().unwrap().remove("models");
    fs::write(&config_path, config.to_string()).unwrap();

    for (harness, interface, expected_model) in [
        ("codex", "rpc", "gpt-6.3-astra"),
        ("claude", "stream-json", "claude-opus-5-5"),
    ] {
        let child = lab
            .ap(&[
                "new",
                "--github",
                "puma/puma",
                "--harness",
                harness,
                "--interface",
                interface,
                "--defer",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (resolve_req, _) = lab.request("POST /v1/projects/resolve");
        respond(
            resolve_req,
            "200 OK",
            "",
            json!({
                "project": {"name": "puma", "compartment": "personal", "repositories": ["puma/puma"]},
                "policy_revision": "HEAD"
            }),
        );
        let (models_req, _) =
            lab.request(&format!("GET /v1/models?repository=puma%2Fpuma&harness={harness}"));
        respond(
            models_req,
            "200 OK",
            "",
            json!({
                "default": {"model": expected_model, "thinking_level": "medium"},
                "models": [{"id": expected_model}]
            }),
        );
        let output = lab.finish_without_another_request(child);
        assert!(
            output.status.success(),
            "ap new failed for {harness}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let receipt: Value = serde_json::from_slice(&output.stdout).unwrap();
        let id = receipt["session_id"].as_str().unwrap();
        assert_eq!(receipt["harness"], harness);
        assert_eq!(receipt["interface"], interface);
        assert_eq!(receipt["model_id"], expected_model);

        if harness == "claude" {
            let mut child = lab
                .ap(&["resume", id, "--interface", "stream-json"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let _stdin = child.stdin.take().unwrap();
            let (launch_req, launch_body) = lab.request("POST /v1/sessions");
            let claims = signed_claims(&launch_body, &key, "ap-host+jwt");
            assert_eq!(claims["project"], "puma");
            assert_eq!(claims["repository"], "puma/puma");
            assert_eq!(claims["model_id"], expected_model);
            let mut hosted_resp = lazy_hosted(id, "running", "claude", "stream-json");
            hosted_resp["model_id"] = json!(expected_model);
            respond(launch_req, "200 OK", "", hosted_resp.clone());
            let (poll_req, _) = lab.request(&format!("GET /v1/sessions/{id}"));
            respond(poll_req, "200 OK", "", hosted_resp);
            let (pane_req, _) = lab.request(&format!("POST /v1/sessions/{id}/pane"));
            respond(
                pane_req,
                "200 OK",
                "",
                pane_frame(0, b"{\"type\":\"result\"}\n", true),
            );
            let out = lab.finish_without_another_request(child);
            assert!(
                out.status.success(),
                "resume failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        } else {
            let discard = lab.ap(&["discard", id]).output().unwrap();
            assert!(
                discard.status.success(),
                "discard failed for {harness}: {}",
                String::from_utf8_lossy(&discard.stderr)
            );
        }
    }

    let child = lab
        .ap(&[
            "new",
            "--github",
            "puma/puma",
            "--harness",
            "claude",
            "--interface",
            "stream-json",
            "--defer",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (resolve_req, _) = lab.request("POST /v1/projects/resolve");
    respond(
        resolve_req,
        "200 OK",
        "",
        json!({
            "project": {"name": "puma", "compartment": "personal", "repositories": ["puma/puma"]},
            "policy_revision": "HEAD"
        }),
    );
    let (models_req, _) =
        lab.request("GET /v1/models?repository=puma%2Fpuma&harness=claude");
    respond(
        models_req,
        "503 Service Unavailable",
        "",
        json!({"error": "catalog_not_configured"}),
    );
    failure(
        lab.finish_without_another_request(child),
        "client.json models must configure claude",
    );
}
