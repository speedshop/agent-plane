use super::*;

const ALLOC: &str = "979ce89d-554e-43c2-a1b1-8f0518228cb2";

fn allocate(server: &Server, id: &str) -> Child {
    Command::new(env!("CARGO_BIN_EXE_ap-runtime"))
        .arg(server.dir.path())
        .args(["allocated", id, ALLOC])
        .stdin(Stdio::null())
        .spawn()
        .unwrap()
}

fn queue(server: &Server, lease: &str, code: u16) {
    server.http(
        "runtime.sock",
        TOKEN,
        "POST",
        "/v1/nomad/sandboxes",
        &json!({"lease":lease}).to_string(),
        code,
    );
}

#[test]
fn nomad_allocation_owns_the_only_supervisor_across_runtime_restart() {
    let (_dir, vm) = fake_machine();
    let mut server =
        Server::with_config(json!({"host_id":"lab","smolvm":vm,"nomad":true,"max_cpus":1}));
    let lease = server.sign(&claims());
    server.request(TOKEN, Some(&lease), 404);
    queue(&server, "invalid", 403);
    queue(&server, &lease, 202);
    queue(&server, &lease, 202);
    server.request(TOKEN, None, 202);
    let (cap_code, cap_body) = server.http_response(
        "runtime.sock",
        TOKEN,
        "POST",
        "/v1/nomad/sandboxes",
        &json!({"lease": server.sign(&workload(2, 1, 512))}).to_string(),
    );
    assert_eq!(cap_code, 503, "{cap_body}");
    assert_eq!(
        serde_json::from_str::<Value>(&cap_body).ok(),
        Some(json!({"error": "capacity_exhausted"})),
        "capacity exhaustion must return structured capacity_exhausted JSON: {cap_body}"
    );
    assert!(!allocate(&server, "../invalid").wait().unwrap().success());
    assert!(!server.events.join("invocations").exists());
    let mut owner = allocate(&server, ID);
    wait_for_pids(&server.events.join("boots"), 1);
    assert_eq!(
        fs::read_to_string(job(&server).join("allocation")).unwrap(),
        ALLOC
    );
    assert_eq!(
        wait_for_invocations(&server, 1),
        [child_pid(owner.id(), |_| true) as i32]
    );
    assert!(!allocate(&server, ID).wait().unwrap().success());
    server.restart();
    queue(&server, &lease, 200);
    assert_eq!(server.request(TOKEN, None, 200)["status"], "running");
    fs::File::create(server.events.join("finish")).unwrap();
    assert!(owner.wait().unwrap().success());
    assert_eq!(server.wait()["stdout"], "ran once\n");
    assert_eq!(wait_for_invocations(&server, 1).len(), 1);
}

#[test]
fn nomad_does_not_send_failed_guest_diagnostics_to_allocation_logs() {
    let (_dir, vm) = engine("printf 'private-diagnostic-sentinel' >&2; exit 7");
    let server = Server::with_config(json!({"host_id":"lab","smolvm":vm,"nomad":true}));
    queue(&server, &server.sign(&workspace_lease(ID, None, 30)), 202);
    let output = Command::new(env!("CARGO_BIN_EXE_ap-runtime"))
        .arg(server.dir.path())
        .args(["allocated", ID, ALLOC])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(server.wait()["exit_code"], 125);
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("private-diagnostic-sentinel"));
}

#[test]
fn nomad_does_not_requeue_a_surviving_direct_supervisor() {
    let (_dir, vm) = fake_machine();
    let mut server = Server::new(vm.clone());
    server.request(TOKEN, Some(&server.sign(&claims())), 200);
    wait_for_pids(&server.events.join("boots"), 1);
    fs::write(
        server.dir.path().join("runtime.json"),
        json!({"host_id":"lab","smolvm":vm,"nomad":true}).to_string(),
    )
    .unwrap();
    server.restart();
    assert_eq!(server.request(TOKEN, None, 200)["status"], "running");
    fs::File::create(server.events.join("finish")).unwrap();
    assert_eq!(server.wait()["exit_code"], 0);
}

#[test]
fn nomad_workspace_wakes_in_a_new_allocation_with_its_existing_disk() {
    let (_dir, vm) = fake_workspace();
    let server = Server::with_config(json!({"host_id":"lab","smolvm":vm,"nomad":true}));
    for (id, previous) in [(ID, None), (WAKE, Some(ID))] {
        queue(
            &server,
            &server.sign(&workspace_lease(id, previous, 30)),
            202,
        );
        let mut owner = allocate(&server, id);
        wait_for_file(&job(&server).with_file_name(id).join("allocation"));
        wait_status(&server, id, "running");
        let path = workspace_disk(&server).join("storage.raw");
        if previous.is_none() {
            fs::write(path, "edits from first allocation").unwrap();
        } else {
            assert_eq!(
                fs::read_to_string(path).unwrap(),
                "edits from first allocation"
            );
        }
        suspend(&server, id);
        assert!(owner.wait().unwrap().success());
    }
    lifecycle(&server, WAKE, "archive", 200);
    assert!(!workspace_disk(&server).exists());
}

#[test]
fn nomad_queued_expiry_returns_capacity_without_a_vm() {
    let (_dir, vm) = fake_machine();
    let server =
        Server::with_config(json!({"host_id":"lab","smolvm":vm,"nomad":true,"max_cpus":1}));
    let mut data = claims();
    data["exp"] = json!(data["iat"].as_u64().unwrap() + 2);
    queue(&server, &server.sign(&data), 202);
    wait_for_file(&job(&server).join("result"));
    assert_eq!(server.wait()["stderr"], "compute lease expired");
    assert!(!allocate(&server, ID).wait().unwrap().success());
    assert!(!server.events.join("invocations").exists());
    queue(&server, &server.sign(&workload(2, 1, 512)), 202);
}

#[test]
fn nomad_late_allocations_cannot_revive_interrupted_or_canceled_work() {
    let (_dir, vm) = fake_machine();
    let mut server = Server::with_config(json!({"host_id":"lab","smolvm":vm,"nomad":true}));
    queue(&server, &server.sign(&claims()), 202);
    lifecycle(&server, ID, "cancel", 200);
    assert_eq!(server.wait()["stderr"], "command canceled");
    assert!(!allocate(&server, ID).wait().unwrap().success());
    let second = workload(2, 1, 512);
    let id = second["sub"].as_str().unwrap();
    queue(&server, &server.sign(&second), 202);
    server.restart();
    assert_eq!(server.wait_for(id)["stderr"], "sandbox supervisor lost");
    assert!(!allocate(&server, id).wait().unwrap().success());
    assert!(!server.events.join("invocations").exists());
}

#[test]
fn nomad_queued_harness_suspends_without_a_sandbox_and_allocated_harness_stops_independently() {
    let (_dir, vm) = fake_harness();
    let server = configured_harness(vm, 1, true);
    let launch = |n| {
        server.http(
            "runtime.sock",
            TOKEN,
            "POST",
            "/v1/nomad/harnesses",
            &harness_body(&server, n, None),
            202,
        )
    };
    launch(1);
    harness_suspend(&server, ID, "ap-harness-suspend+jwt", &[200, 202]);
    wait_for_file(&job(&server).join("result"));
    assert_eq!(harness_status(&server, ID)["status"], "suspended");
    assert!(!allocate(&server, ID).wait().unwrap().success());
    assert!(!server.events.join("clis").exists());
    launch(2);
    let id = format!("{:032x}", 2);
    let mut owner = allocate(&server, &id);
    wait_for_pids(&server.events.join("clis"), 1);
    assert_eq!(harness_status(&server, &id)["status"], "starting");
    harness_suspend(&server, &id, "ap-harness-suspend+jwt", &[200, 503]);
    wait_for_file(&job(&server).with_file_name(&id).join("result"));
    assert!(owner.wait().unwrap().success());
    assert_eq!(harness_status(&server, &id)["status"], "suspended");
    assert_eq!(
        fs::read_dir(server.dir.path().join("spaces"))
            .unwrap()
            .count(),
        0
    );
}

fn large_harness_body(server: &Server, n: u32) -> String {
    let id = if n == 1 {
        ID.to_owned()
    } else {
        format!("{n:032x}")
    };
    let identity = json!({
        "generation": 1,
        "pane_token": URL_SAFE_NO_PAD.encode([1; 64]),
        "model_token": URL_SAFE_NO_PAD.encode([2; 64]),
        "files": {
            "AGENTS.md": "a".repeat(64 * 1024),
        },
    });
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
    let grant = server.sign_as(
        "ap-harness+jwt",
        &json!({
            "aud": "lab",
            "sub": id,
            "jti": format!("{:032x}", 200 + n),
            "iat": now,
            "exp": now + 60,
            "session_id": format!("{:032x}", 100 + n),
            "project": "example",
            "compartment": "lab",
            "harness": "pi",
            "interface": "rpc",
            "model_id": "fixture",
            "sandbox_id": null,
            "cpus": 1,
            "memory_mib": 1536,
            "sealed": URL_SAFE_NO_PAD.encode([nonce.as_slice(), &encrypted].concat()),
        }),
    );
    assert!(
        grant.len() > 65_537,
        "test lease must exceed the legacy 64 KiB handoff limit"
    );
    json!({"lease": grant}).to_string()
}

#[test]
fn large_harness_lease_over_64kib_succeeds_in_nomad_and_direct_supervise_modes() {
    {
        let (_dir, vm) = fake_harness();
        let server = configured_harness(vm, 1, true);
        server.http(
            "runtime.sock",
            TOKEN,
            "POST",
            "/v1/nomad/harnesses",
            &large_harness_body(&server, 1),
            202,
        );
        let mut owner = allocate(&server, ID);
        wait_for_pids(&server.events.join("clis"), 1);
        assert_eq!(harness_status(&server, ID)["status"], "starting");
        harness_suspend(&server, ID, "ap-harness-suspend+jwt", &[200, 503]);
        wait_for_file(&job(&server).join("result"));
        assert!(owner.wait().unwrap().success());
        assert_eq!(harness_status(&server, ID)["status"], "suspended");
    }

    {
        let (_dir, vm) = fake_harness();
        let server = configured_harness(vm, 1, false);
        server.http(
            "runtime.sock",
            TOKEN,
            "POST",
            "/v1/harnesses",
            &large_harness_body(&server, 1),
            200,
        );
        wait_for_pids(&server.events.join("clis"), 1);
        assert_eq!(harness_status(&server, ID)["status"], "starting");
        harness_suspend(&server, ID, "ap-harness-suspend+jwt", &[200, 503]);
        wait_for_file(&job(&server).join("result"));
        assert_eq!(harness_status(&server, ID)["status"], "suspended");
    }
}

fn harness_body_with_files(server: &Server, n: u32, files: Value) -> String {
    let id = if n == 1 {
        ID.to_owned()
    } else {
        format!("{n:032x}")
    };
    let identity = json!({
        "generation": 1,
        "pane_token": URL_SAFE_NO_PAD.encode([1; 64]),
        "model_token": URL_SAFE_NO_PAD.encode([2; 64]),
        "files": files,
    });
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
    let grant = server.sign_as(
        "ap-harness+jwt",
        &json!({
            "aud": "lab",
            "sub": id,
            "jti": format!("{:032x}", 300 + n),
            "iat": now,
            "exp": now + 60,
            "session_id": format!("{:032x}", 200 + n),
            "project": "example",
            "compartment": "lab",
            "harness": "pi",
            "interface": "rpc",
            "model_id": "fixture",
            "sandbox_id": null,
            "cpus": 1,
            "memory_mib": 1536,
            "sealed": URL_SAFE_NO_PAD.encode([nonce.as_slice(), &encrypted].concat()),
        }),
    );
    json!({"lease": grant}).to_string()
}

#[test]
fn harness_config_files_materialize_readonly_and_reject_unsafe_paths() {
    use std::os::unix::fs::PermissionsExt;

    let (_dir, vm) = fake_harness();
    let server = configured_harness(vm, 1, false);

    let invalid_cases = [
        json!({"../escape.txt": "bad"}),
        json!({"/etc/passwd": "bad"}),
        json!({"a/./b.txt": "bad"}),
        json!({"a\0b.txt": "bad"}),
        json!({"session.json": "bad"}),
        json!({"session.token": "bad"}),
        json!({"ext": "file", "ext/sub.mjs": "conflict"}),
        json!({"big.txt": "x".repeat(512 * 1024 + 1)}),
    ];
    for (idx, bad_files) in invalid_cases.into_iter().enumerate() {
        let body = harness_body_with_files(&server, 10 + idx as u32, bad_files);
        server.http("runtime.sock", TOKEN, "POST", "/v1/harnesses", &body, 403);
    }

    let valid_files = json!({
        "AGENTS.md": "# Instructions\n",
        "skills/demo/SKILL.md": "# Demo skill\n",
        "extensions/custom.mjs": "export default function() {}\n",
    });
    let body = harness_body_with_files(&server, 1, valid_files);
    server.http("runtime.sock", TOKEN, "POST", "/v1/harnesses", &body, 200);
    wait_for_pids(&server.events.join("clis"), 1);

    let config_dir = job(&server).join("engine/config");
    assert_eq!(
        fs::read_to_string(config_dir.join("AGENTS.md")).unwrap(),
        "# Instructions\n"
    );
    assert_eq!(
        fs::read_to_string(config_dir.join("skills/demo/SKILL.md")).unwrap(),
        "# Demo skill\n"
    );
    assert_eq!(
        fs::read_to_string(config_dir.join("extensions/custom.mjs")).unwrap(),
        "export default function() {}\n"
    );
    assert_eq!(
        fs::metadata(config_dir.join("extensions/custom.mjs"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o444
    );
    assert_eq!(
        fs::metadata(config_dir.join("extensions"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o555
    );

    harness_suspend(&server, ID, "ap-harness-suspend+jwt", &[200, 503]);
    wait_for_file(&job(&server).join("result"));
    assert_eq!(harness_status(&server, ID)["status"], "suspended");
}
