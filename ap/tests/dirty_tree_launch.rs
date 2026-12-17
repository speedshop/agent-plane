#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        io::FromRawFd,
    },
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
};

fn write_private(path: &Path, content: &str) {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(content.as_bytes()).unwrap();
}

#[allow(unsafe_code)]
fn open_terminal() -> (File, File) {
    let mut master = -1;
    let mut slave = -1;
    assert_eq!(
        // SAFETY: `master` and `slave` are valid writable `c_int` pointers; the optional name/termios/winsize pointers are null.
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

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .env("GIT_AUTHOR_NAME", "Test User")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test User")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

#[derive(Default)]
struct RecordedRequests {
    scratch_uploads: Vec<(String, Vec<u8>, Option<String>)>,
    session_launch_claims: Vec<Value>,
}

fn decode_jwt_payload(jwt: &str) -> Value {
    let payload_b64 = jwt.split('.').nth(1).expect("jwt payload segment");
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).expect("base64 decode");
    serde_json::from_slice(&bytes).expect("json decode")
}

fn handle_request(mut stream: TcpStream, recorded: &Arc<Mutex<RecordedRequests>>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap() == 0 {
        return;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let path = parts[1];

    let mut content_length: usize = 0;
    let mut scratch_branch: Option<String> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("x-agent-plane-scratch-branch") {
                scratch_branch = Some(v.trim().to_owned());
            }
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).unwrap();
    }

    let (status, resp_body) = if method == "POST" && path.ends_with("/scratch_snapshot") {
        let session_id = path
            .strip_prefix("/v1/sessions/")
            .and_then(|rest| rest.strip_suffix("/scratch_snapshot"))
            .unwrap_or("unknown")
            .to_owned();
        recorded
            .lock()
            .unwrap()
            .scratch_uploads
            .push((session_id.clone(), body, scratch_branch));
        (
            "201 Created",
            json!({
                "session_id": session_id,
                "ref": "refs/scratch/snap0123456789abcdef"
            })
            .to_string(),
        )
    } else if method == "POST" && path == "/v1/sessions" {
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        let launch_jwt = parsed["launch"].as_str().unwrap();
        let claims = decode_jwt_payload(launch_jwt);
        recorded.lock().unwrap().session_launch_claims.push(claims);
        // Stop cleanly after capturing the launch request
        (
            "400 Bad Request",
            json!({ "error": "captured_for_test" }).to_string(),
        )
    } else {
        (
            "404 Not Found",
            json!({ "error": "unexpected_path", "path": path }).to_string(),
        )
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        resp_body.len(),
        resp_body
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn setup_client_home(dispatcher_url: &str) -> tempfile::TempDir {
    let home = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    write_private(
        &home.path().join("operator.token"),
        "test-operator-token-with-at-least-32-chars\n",
    );
    let key = SigningKey::from_bytes(&[42; 32]);
    write_private(
        &home.path().join("operator-private.pem"),
        &key.to_pkcs8_pem(Default::default()).unwrap(),
    );
    fs::write(
        home.path().join("client.json"),
        json!({
            "dispatcher_url": dispatcher_url,
            "broker_id": "broker-test",
            "project": "speedshop/demo",
            "compartment": "speedshop",
            "policy_revision": "rev-1",
            "repository": "speedshop/demo",
            "models": { "claude": "anthropic/claude-sonnet-4-6" }
        })
        .to_string(),
    )
    .unwrap();
    home
}

fn setup_origin_and_clone() -> (tempfile::TempDir, tempfile::TempDir) {
    let remote = tempfile::tempdir().unwrap();
    git(remote.path(), &["init", "--bare", "-b", "main"]);

    let work = tempfile::tempdir().unwrap();
    git(work.path(), &["init", "-b", "main"]);
    git(
        work.path(),
        &["remote", "add", "origin", remote.path().to_str().unwrap()],
    );
    fs::write(work.path().join(".gitignore"), "ignored.log\nsecrets/\n").unwrap();
    fs::write(work.path().join("tracked.txt"), "initial\n").unwrap();
    fs::write(work.path().join("to_delete.txt"), "remove me\n").unwrap();
    git(work.path(), &["add", "."]);
    git(work.path(), &["commit", "-m", "initial commit"]);
    git(work.path(), &["push", "-u", "origin", "main"]);
    // Point origin URL to a GitHub remote so ap infers speedshop/demo, while keeping
    // refs/remotes/origin/main intact as the upstream tracking ref.
    git(
        work.path(),
        &[
            "remote",
            "set-url",
            "origin",
            "git@github.com:speedshop/demo.git",
        ],
    );
    (remote, work)
}

fn run_ap_claude_in(home: &Path, work_dir: &Path) {
    let (_master, slave) = open_terminal();
    let slave_out = slave.try_clone().unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_ap"))
        .current_dir(work_dir)
        .args(["--home", home.to_str().unwrap(), "claude"])
        .stdin(Stdio::from(slave))
        .stdout(Stdio::from(slave_out))
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    // Our mock dispatcher returns 400 after capturing the launch, so ap exits non-zero.
    let stderr = String::from_utf8_lossy(&status.stderr);
    assert!(
        !status.status.success(),
        "expected mock 400 stop, stderr: {stderr}"
    );
}

#[test]
fn ap_harness_snapshots_dirty_working_tree_respecting_gitignore_without_mutating_repo() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(RecordedRequests::default()));
    let rec_clone = Arc::clone(&recorded);
    let server = thread::spawn(move || {
        for s in listener.incoming().take(2).flatten() {
            handle_request(s, &rec_clone);
        }
    });

    let home = setup_client_home(&format!("http://{addr}"));
    let (_remote, work) = setup_origin_and_clone();

    // Make uncommitted changes: modify tracked, delete tracked, add untracked, add ignored
    fs::write(work.path().join("tracked.txt"), "modified locally\n").unwrap();
    fs::remove_file(work.path().join("to_delete.txt")).unwrap();
    fs::write(work.path().join("untracked.txt"), "brand new file\n").unwrap();
    fs::write(work.path().join("ignored.log"), "must not leak\n").unwrap();
    fs::create_dir_all(work.path().join("secrets")).unwrap();
    fs::write(work.path().join("secrets/key.pem"), "super secret\n").unwrap();

    let status_before = git(work.path(), &["status", "--porcelain=v1"]);
    let head_before = git(work.path(), &["rev-parse", "HEAD"]);

    run_ap_claude_in(home.path(), work.path());
    let _ = server;

    // Local repo must be completely untouched
    assert_eq!(
        git(work.path(), &["status", "--porcelain=v1"]),
        status_before
    );
    assert_eq!(git(work.path(), &["rev-parse", "HEAD"]), head_before);

    let rec = recorded.lock().unwrap();
    assert_eq!(
        rec.scratch_uploads.len(),
        1,
        "expected 1 scratch snapshot upload"
    );
    let (session_id, bundle_bytes, branch) = &rec.scratch_uploads[0];
    assert_eq!(branch.as_deref(), Some("main"));
    assert!(
        bundle_bytes.starts_with(b"# v2 git bundle\n")
            || bundle_bytes.starts_with(b"# v3 git bundle\n"),
        "expected git bundle header"
    );

    // Unpack the uploaded bundle into a fresh repo and verify exact contents
    let unpack = tempfile::tempdir().unwrap();
    let bundle_path = unpack.path().join("uploaded.bundle");
    fs::write(&bundle_path, bundle_bytes).unwrap();
    let checkout_dir = unpack.path().join("checkout");
    fs::create_dir_all(&checkout_dir).unwrap();
    git(&checkout_dir, &["init", "--quiet"]);
    git(
        &checkout_dir,
        &[
            "fetch",
            "--quiet",
            bundle_path.to_str().unwrap(),
            "refs/scratch/upload",
        ],
    );
    git(&checkout_dir, &["checkout", "--quiet", "FETCH_HEAD"]);

    assert_eq!(
        fs::read_to_string(checkout_dir.join("tracked.txt")).unwrap(),
        "modified locally\n"
    );
    assert_eq!(
        fs::read_to_string(checkout_dir.join("untracked.txt")).unwrap(),
        "brand new file\n"
    );
    assert!(
        !checkout_dir.join("to_delete.txt").exists(),
        "deleted file must not exist in snapshot"
    );
    assert!(
        !checkout_dir.join("ignored.log").exists(),
        "gitignored file must not exist in snapshot"
    );
    assert!(
        !checkout_dir.join("secrets/key.pem").exists(),
        "gitignored directory must not exist in snapshot"
    );

    // Verify signed launch JWT binds session_id and git_ref
    assert_eq!(rec.session_launch_claims.len(), 1);
    let claims = &rec.session_launch_claims[0];
    assert_eq!(claims["session_id"].as_str(), Some(session_id.as_str()));
    assert_eq!(
        claims["git_ref"].as_str(),
        Some("refs/scratch/snap0123456789abcdef")
    );
}

#[test]
fn ap_harness_snapshots_unpushed_local_branch_with_clean_tree() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(RecordedRequests::default()));
    let rec_clone = Arc::clone(&recorded);
    let server = thread::spawn(move || {
        for s in listener.incoming().take(2).flatten() {
            handle_request(s, &rec_clone);
        }
    });

    let home = setup_client_home(&format!("http://{addr}"));
    let (_remote, work) = setup_origin_and_clone();

    // Create a local unpushed branch with a clean working tree
    git(work.path(), &["checkout", "-b", "feat/unpushed-work"]);
    fs::write(work.path().join("feature.txt"), "unpushed feature\n").unwrap();
    git(work.path(), &["add", "feature.txt"]);
    git(work.path(), &["commit", "-m", "unpushed local commit"]);
    let local_head = git(work.path(), &["rev-parse", "HEAD"]);

    run_ap_claude_in(home.path(), work.path());
    let _ = server;

    let rec = recorded.lock().unwrap();
    assert_eq!(
        rec.scratch_uploads.len(),
        1,
        "expected scratch upload for unpushed branch"
    );
    let (_session_id, bundle_bytes, branch) = &rec.scratch_uploads[0];
    assert_eq!(branch.as_deref(), Some("feat/unpushed-work"));

    // Verify the bundle preserves the exact unpushed commit
    let unpack = tempfile::tempdir().unwrap();
    let bundle_path = unpack.path().join("uploaded.bundle");
    fs::write(&bundle_path, bundle_bytes).unwrap();
    let checkout_dir = unpack.path().join("checkout");
    fs::create_dir_all(&checkout_dir).unwrap();
    git(&checkout_dir, &["init", "--quiet"]);
    git(
        &checkout_dir,
        &[
            "fetch",
            "--quiet",
            bundle_path.to_str().unwrap(),
            "refs/scratch/upload",
        ],
    );
    git(&checkout_dir, &["checkout", "--quiet", "FETCH_HEAD"]);

    assert_eq!(git(&checkout_dir, &["rev-parse", "HEAD"]), local_head);
    assert_eq!(
        fs::read_to_string(checkout_dir.join("feature.txt")).unwrap(),
        "unpushed feature\n"
    );
    assert_eq!(
        rec.session_launch_claims[0]["git_ref"].as_str(),
        Some("refs/scratch/snap0123456789abcdef")
    );
}

#[test]
fn ap_harness_skips_scratch_snapshot_when_clean_and_pushed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(RecordedRequests::default()));
    let rec_clone = Arc::clone(&recorded);
    let server = thread::spawn(move || {
        for s in listener.incoming().take(1).flatten() {
            handle_request(s, &rec_clone);
        }
    });

    let home = setup_client_home(&format!("http://{addr}"));
    let (_remote, work) = setup_origin_and_clone();

    run_ap_claude_in(home.path(), work.path());
    let _ = server;

    let rec = recorded.lock().unwrap();
    assert!(
        rec.scratch_uploads.is_empty(),
        "clean pushed repo should not upload scratch snapshot"
    );
    assert_eq!(rec.session_launch_claims.len(), 1);
    assert!(
        rec.session_launch_claims[0].get("git_ref").is_none(),
        "clean pushed repo launch JWT must omit git_ref"
    );
}
