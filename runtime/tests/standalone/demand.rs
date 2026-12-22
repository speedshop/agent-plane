use super::*;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};
use std::os::unix::net::UnixListener;

fn reply(listener: &UnixListener, harness: &str, after: &str, id: &str, status: &str) {
    let start = Instant::now();
    let mut peer = loop {
        match listener.accept() {
            Ok((peer, _)) => break peer,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(start.elapsed() < Duration::from_secs(5));
                sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("{e}"),
        }
    };
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n{}") {
        let mut next = [0];
        peer.read_exact(&mut next).unwrap();
        request.push(next[0]);
        assert!(request.len() < 1024);
    }
    let wire = String::from_utf8(request).unwrap();
    assert!(wire.starts_with(&format!(
        "POST /v1/harnesses/{harness}/workspace HTTP/1.1\r\n"
    )));
    let proof = wire
        .lines()
        .find_map(|line| line.strip_prefix("authorization: Bearer "))
        .unwrap();
    let fields = proof.split('.').collect::<Vec<_>>();
    assert_eq!(fields.len(), 4);
    assert_eq!(fields[0], "v1");
    assert_eq!(fields[2], after);
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(URL_SAFE_NO_PAD.encode([6; 64]).as_bytes()).unwrap();
    mac.update(format!("ap-workspace-demand-v1\n{harness}\n{after}\n{}", fields[1]).as_bytes());
    assert_eq!(format!("{:x}", mac.finalize().into_bytes()), fields[3]);
    let body = json!({"sandbox_id":id,"status":status}).to_string();
    let response = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    peer.write_all(response.as_bytes()).unwrap();
}

fn place(server: &Server, id: &str, previous: Option<&str>) {
    let mut mac =
        <Hmac<Sha512> as Mac>::new_from_slice(URL_SAFE_NO_PAD.encode([5; 64]).as_bytes()).unwrap();
    mac.update(format!("ap-workspace-v1:{id}").as_bytes());
    let token = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    server.request(
        TOKEN,
        Some(&server.sign(&workspace(id, previous, &token))),
        200,
    );
    wait_status(server, id, "running");
}

#[test]
fn hosted_tools_request_one_workspace_on_demand_and_wake_the_same_disk() {
    let (_dir, vm) = fake_harness();
    let server = harness_server(vm.clone(), 2);
    let dispatcher = UnixListener::bind(server.events.join("dispatcher.sock")).unwrap();
    dispatcher.set_nonblocking(true).unwrap();
    let harness = format!("{:032x}", 4);
    let job = job(&server).with_file_name(&harness);
    server.http(
        "runtime.sock",
        TOKEN,
        "POST",
        "/v1/harnesses",
        &hosted_body(&server, 4, None, true),
        200,
    );
    wait_for_pids(&server.events.join("clis"), 1);
    let mut vmm = boot_fake_harness(&job, &vm);
    let control = fs::read_to_string(server.events.join(format!("control-{harness}"))).unwrap();
    let control = Path::new(control.trim_end());
    let socket = control.with_file_name("sandbox");
    let socket = socket.to_str().unwrap();
    let mut guest = UnixStream::connect(control).unwrap();
    guest.write_all(&[1]).unwrap();
    wait_for_file(&job.join("ready"));
    let body = json!({"tool":"read","arguments":{"path":"README"}}).to_string();
    let token = URL_SAFE_NO_PAD.encode([3; 64]);
    server.http(socket, "wrong", "POST", "/v1/tools", &body, 401);
    server.http(socket, &token, "POST", "/v1/tools", "{}", 400);
    assert!(!workspace_disk(&server).exists());
    assert!(dispatcher.accept().is_err());
    let read = || {
        assert_eq!(
            server.http(socket, &token, "POST", "/v1/tools", &body, 200)["exit_code"],
            0
        )
    };
    thread::scope(|scope| {
        let one = scope.spawn(read);
        let two = scope.spawn(read);
        reply(&dispatcher, &harness, "new", ID, "starting");
        place(&server, ID, None);
        reply(&dispatcher, &harness, "new", ID, "running");
        one.join().unwrap();
        two.join().unwrap();
    });
    assert!(dispatcher.accept().is_err());
    let disk = workspace_disk(&server).join("storage.raw");
    fs::write(&disk, "persistent edit").unwrap();
    suspend(&server, ID);
    thread::scope(|scope| {
        let turn = scope.spawn(read);
        reply(&dispatcher, &harness, "new", ID, "suspended");
        place(&server, WAKE, Some(ID));
        reply(&dispatcher, &harness, ID, WAKE, "running");
        turn.join().unwrap();
    });
    assert_eq!(fs::read_to_string(disk).unwrap(), "persistent edit");
    suspend(&server, WAKE);
    harness_suspend(&server, &harness, "ap-harness-suspend+jwt", &[200, 503]);
    let mut byte = [1];
    guest.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [0]);
    vmm.kill().unwrap();
    vmm.wait().unwrap();
}

#[test]
fn hosted_tools_execute_concurrently_without_blocking() {
    let (_dir, vm) = fake_harness();
    let server = harness_server(vm.clone(), 2);
    let dispatcher = UnixListener::bind(server.events.join("dispatcher.sock")).unwrap();
    dispatcher.set_nonblocking(true).unwrap();
    let harness = format!("{:032x}", 4);
    let job = job(&server).with_file_name(&harness);
    server.http(
        "runtime.sock",
        TOKEN,
        "POST",
        "/v1/harnesses",
        &hosted_body(&server, 4, None, true),
        200,
    );
    wait_for_pids(&server.events.join("clis"), 1);
    let mut vmm = boot_fake_harness(&job, &vm);
    let control = fs::read_to_string(server.events.join(format!("control-{harness}"))).unwrap();
    let control = Path::new(control.trim_end());
    let socket = control.with_file_name("sandbox");
    let socket = socket.to_str().unwrap();
    let mut guest = UnixStream::connect(control).unwrap();
    guest.write_all(&[1]).unwrap();
    wait_for_file(&job.join("ready"));
    let body = json!({"tool":"read","arguments":{"path":"README"}}).to_string();
    let token = URL_SAFE_NO_PAD.encode([3; 64]);
    let read = || {
        assert_eq!(
            server.http(socket, &token, "POST", "/v1/tools", &body, 200)["exit_code"],
            0
        )
    };
    thread::scope(|scope| {
        let init = scope.spawn(read);
        reply(&dispatcher, &harness, "new", ID, "starting");
        place(&server, ID, None);
        reply(&dispatcher, &harness, "new", ID, "running");
        init.join().unwrap();
    });
    fs::File::create(server.events.join("barrier-exec")).unwrap();
    thread::scope(|scope| {
        let one = scope.spawn(read);
        let two = scope.spawn(read);
        one.join().unwrap();
        two.join().unwrap();
    });
    let concurrent = fs::read_dir(&server.events)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("exec-"))
        .count();
    assert_eq!(concurrent, 2);
    suspend(&server, ID);
    harness_suspend(&server, &harness, "ap-harness-suspend+jwt", &[200, 503]);
    let mut byte = [1];
    guest.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [0]);
    vmm.kill().unwrap();
    vmm.wait().unwrap();
}

#[test]
fn hosted_tools_fail_fast_on_terminal_422_workspace_demand_without_retrying() {
    let (_dir, vm) = fake_harness();
    let server = harness_server(vm.clone(), 2);
    let dispatcher = UnixListener::bind(server.events.join("dispatcher.sock")).unwrap();
    dispatcher.set_nonblocking(true).unwrap();
    let harness = format!("{:032x}", 4);
    let job = job(&server).with_file_name(&harness);
    server.http(
        "runtime.sock",
        TOKEN,
        "POST",
        "/v1/harnesses",
        &hosted_body(&server, 4, None, true),
        200,
    );
    wait_for_pids(&server.events.join("clis"), 1);
    let mut vmm = boot_fake_harness(&job, &vm);
    let control = fs::read_to_string(server.events.join(format!("control-{harness}"))).unwrap();
    let control = Path::new(control.trim_end());
    let socket = control.with_file_name("sandbox");
    let socket = socket.to_str().unwrap();
    let mut guest = UnixStream::connect(control).unwrap();
    guest.write_all(&[1]).unwrap();
    wait_for_file(&job.join("ready"));

    let body = json!({"tool":"read","arguments":{"path":"README"}}).to_string();
    let token = URL_SAFE_NO_PAD.encode([3; 64]);
    let request_count = std::sync::atomic::AtomicUsize::new(0);
    let stop = std::sync::atomic::AtomicBool::new(false);
    thread::scope(|scope| {
        let responder = scope.spawn(|| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !stop.load(std::sync::atomic::Ordering::Acquire) && Instant::now() < deadline {
                match dispatcher.accept() {
                    Ok((mut peer, _)) => {
                        request_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                        let mut buf = [0u8; 1024];
                        let _ = peer.read(&mut buf);
                        let err_body = json!({"error":"workspace_startup_failed","detail":"fatal 422"}).to_string();
                        let response = format!(
                            "HTTP/1.1 422 Unprocessable Entity\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{err_body}",
                            err_body.len()
                        );
                        let _ = peer.write_all(response.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        });
        let started = Instant::now();
        let reply = server.http(socket, &token, "POST", "/v1/tools", &body, 422);
        let elapsed = started.elapsed();
        stop.store(true, std::sync::atomic::Ordering::Release);
        responder.join().unwrap();
        assert_eq!(
            request_count.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "expected terminal 422 workspace demand to fail fast on first attempt (reply={reply}, elapsed={elapsed:?})"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "422 took too long: {elapsed:?}"
        );
    });

    harness_suspend(&server, &harness, "ap-harness-suspend+jwt", &[200, 503]);
    let mut byte = [1];
    guest.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [0]);
    vmm.kill().unwrap();
    vmm.wait().unwrap();
}

#[test]
fn hosted_tools_recover_after_unexpected_sandbox_crash_reusing_workspace_disk() {
    let (_dir, vm) = fake_harness();
    let server = harness_server(vm.clone(), 2);
    let dispatcher = UnixListener::bind(server.events.join("dispatcher.sock")).unwrap();
    dispatcher.set_nonblocking(true).unwrap();
    let harness = format!("{:032x}", 4);
    let job = job(&server).with_file_name(&harness);
    server.http(
        "runtime.sock",
        TOKEN,
        "POST",
        "/v1/harnesses",
        &hosted_body(&server, 4, None, true),
        200,
    );
    wait_for_pids(&server.events.join("clis"), 1);
    let mut vmm = boot_fake_harness(&job, &vm);
    let control = fs::read_to_string(server.events.join(format!("control-{harness}"))).unwrap();
    let control = Path::new(control.trim_end());
    let socket = control.with_file_name("sandbox");
    let socket = socket.to_str().unwrap();
    let mut guest = UnixStream::connect(control).unwrap();
    guest.write_all(&[1]).unwrap();
    wait_for_file(&job.join("ready"));
    let body = json!({"tool":"read","arguments":{"path":"README"}}).to_string();
    let token = URL_SAFE_NO_PAD.encode([3; 64]);
    let read = || {
        assert_eq!(
            server.http(socket, &token, "POST", "/v1/tools", &body, 200)["exit_code"],
            0
        )
    };
    thread::scope(|scope| {
        let init = scope.spawn(read);
        reply(&dispatcher, &harness, "new", ID, "starting");
        place(&server, ID, None);
        reply(&dispatcher, &harness, "new", ID, "running");
        init.join().unwrap();
    });

    let disk = workspace_disk(&server).join("storage.raw");
    fs::write(&disk, "persistent before crash").unwrap();

    assert_eq!(send_signal(workspace_vmm(&server), libc::SIGKILL), 0);
    let crashed = workspace_result(&server, ID);
    assert_eq!(crashed["status"], "exited");
    assert_eq!(crashed["workspace_ready"], true);

    thread::scope(|scope| {
        let turn = scope.spawn(read);
        reply(&dispatcher, &harness, "new", ID, "running");
        place(&server, WAKE, Some(ID));
        reply(&dispatcher, &harness, ID, WAKE, "running");
        turn.join().unwrap();
    });
    assert_eq!(fs::read_to_string(disk).unwrap(), "persistent before crash");
    suspend(&server, WAKE);
    harness_suspend(&server, &harness, "ap-harness-suspend+jwt", &[200, 503]);
    let mut byte = [1];
    guest.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [0]);
    vmm.kill().unwrap();
    vmm.wait().unwrap();
}

#[test]
fn hosted_tools_fail_fast_with_actionable_409_on_terminal_409_workspace_demand() {
    let (_dir, vm) = fake_harness();
    let server = harness_server(vm.clone(), 2);
    let dispatcher = UnixListener::bind(server.events.join("dispatcher.sock")).unwrap();
    dispatcher.set_nonblocking(true).unwrap();
    let harness = format!("{:032x}", 4);
    let job = job(&server).with_file_name(&harness);
    server.http(
        "runtime.sock",
        TOKEN,
        "POST",
        "/v1/harnesses",
        &hosted_body(&server, 4, None, true),
        200,
    );
    wait_for_pids(&server.events.join("clis"), 1);
    let mut vmm = boot_fake_harness(&job, &vm);
    let control = fs::read_to_string(server.events.join(format!("control-{harness}"))).unwrap();
    let control = Path::new(control.trim_end());
    let socket = control.with_file_name("sandbox");
    let socket = socket.to_str().unwrap();
    let mut guest = UnixStream::connect(control).unwrap();
    guest.write_all(&[1]).unwrap();
    wait_for_file(&job.join("ready"));

    let body = json!({"tool":"read","arguments":{"path":"README"}}).to_string();
    let token = URL_SAFE_NO_PAD.encode([3; 64]);
    let request_count = std::sync::atomic::AtomicUsize::new(0);
    let stop = std::sync::atomic::AtomicBool::new(false);
    thread::scope(|scope| {
        let responder = scope.spawn(|| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !stop.load(std::sync::atomic::Ordering::Acquire) && Instant::now() < deadline {
                match dispatcher.accept() {
                    Ok((mut peer, _)) => {
                        request_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                        let mut buf = [0u8; 1024];
                        let _ = peer.read(&mut buf);
                        let err_body = json!({"error":"operation_conflict"}).to_string();
                        let response = format!(
                            "HTTP/1.1 409 Conflict\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{err_body}",
                            err_body.len()
                        );
                        let _ = peer.write_all(response.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        });
        let (status, raw_reply) = server.http_response(socket, &token, "POST", "/v1/tools", &body);
        stop.store(true, std::sync::atomic::Ordering::Release);
        responder.join().unwrap();
        assert_eq!(status, 409, "POST /v1/tools: {raw_reply}");
        let reply: Value = serde_json::from_str(&raw_reply).unwrap();
        assert_eq!(request_count.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(reply["error"], "workspace_unavailable");
        assert!(
            reply["detail"]
                .as_str()
                .unwrap_or("")
                .contains("409"),
            "expected actionable detail in 409 reply: {reply}"
        );
    });

    harness_suspend(&server, &harness, "ap-harness-suspend+jwt", &[200, 503]);
    let mut byte = [1];
    guest.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [0]);
    vmm.kill().unwrap();
    vmm.wait().unwrap();
}
