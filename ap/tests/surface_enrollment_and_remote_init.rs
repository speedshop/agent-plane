#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, Permissions},
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    process::{Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

fn ap_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ap")
}

fn run_ap(home: &Path, args: &[&str], stdin_data: Option<&str>) -> Output {
    let mut cmd = Command::new(ap_bin());
    cmd.arg("--home")
        .arg(home)
        .args(args)
        .env_remove("http_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn ap");
    if let Some(data) = stdin_data {
        let mut stdin = child.stdin.take().expect("open stdin");
        stdin.write_all(data.as_bytes()).expect("write stdin");
    }
    child.wait_with_output().expect("wait for ap")
}

#[test]
fn ap_init_supports_private_and_tailnet_binds_and_refuses_wildcard_or_public_ips() {
    let tmp = tempfile::tempdir().expect("create tempdir");

    let tailnet_home = tmp.path().join("tailnet-home");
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
                    "version": "1.0.0"
                },
                {
                    "name": "broker",
                    "command": "/bin/sleep",
                    "args": ["60"],
                    "version": "1.0.0"
                },
                {
                    "name": "provisioner",
                    "command": "/bin/sleep",
                    "args": ["60"],
                    "version": "1.0.0"
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let out = run_ap(
        &tailnet_home,
        &[
            "init",
            "--bundle",
            bundle.to_str().unwrap(),
            "--bind",
            "100.64.0.42",
            "--no-register",
        ],
        None,
    );
    assert!(
        out.status.success(),
        "tailnet ap init failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let net_path = tailnet_home.join("daemon/network.json");
    assert_eq!(
        fs::symlink_metadata(&net_path).unwrap().mode() & 0o777,
        0o600
    );
    let net: Value = serde_json::from_slice(&fs::read(&net_path).unwrap()).unwrap();
    assert_eq!(net["topology"], "single-machine");
    assert_eq!(net["client_bind"], "100.64.0.42");
    assert_eq!(net["operator_bind"], "100.64.0.42");
    assert_eq!(net["internal_bind"], "127.0.0.1");
    assert_eq!(net["network_scope"], "tailnet");

    let manifest: Value =
        serde_json::from_slice(&fs::read(tailnet_home.join("daemon/services.json")).unwrap())
            .unwrap();
    let services = manifest["services"].as_array().unwrap();
    let dispatcher = services.iter().find(|s| s["name"] == "dispatcher").unwrap();
    let broker = services.iter().find(|s| s["name"] == "broker").unwrap();
    let provisioner = services
        .iter()
        .find(|s| s["name"] == "provisioner")
        .unwrap();
    assert_eq!(dispatcher["env"]["DISPATCHER_BIND_HOST"], "100.64.0.42");
    assert_eq!(broker["env"]["BROKER_OPERATOR_BIND_HOST"], "100.64.0.42");
    assert_eq!(broker["env"]["BROKER_INTERNAL_BIND_HOST"], "127.0.0.1");
    assert_eq!(provisioner["env"]["INTERNAL_BIND_HOST"], "127.0.0.1");

    let homelab_home = tmp.path().join("homelab-home");
    let out_priv = run_ap(
        &homelab_home,
        &[
            "init",
            "--skip-download",
            "--bind",
            "10.20.30.40",
            "--no-register",
        ],
        None,
    );
    assert!(
        out_priv.status.success(),
        "private IP ap init failed: {}",
        String::from_utf8_lossy(&out_priv.stderr)
    );
    let priv_net: Value =
        serde_json::from_slice(&fs::read(homelab_home.join("daemon/network.json")).unwrap())
            .unwrap();
    assert_eq!(priv_net["network_scope"], "private");
    assert_eq!(priv_net["client_bind"], "10.20.30.40");

    for forbidden_ip in ["0.0.0.0", "::", "203.0.113.5", "169.254.169.254"] {
        let bad_home = tmp.path().join(format!("bad-{}", forbidden_ip.replace([':', '.'], "_")));
        let bad_out = run_ap(
            &bad_home,
            &[
                "init",
                "--skip-download",
                "--bind",
                forbidden_ip,
                "--no-register",
            ],
            None,
        );
        assert!(
            !bad_out.status.success(),
            "ap init --bind {forbidden_ip} must fail closed"
        );
    }

    let bad_bundle = tmp.path().join("bad-bundle");
    fs::create_dir(&bad_bundle).unwrap();
    fs::write(
        bad_bundle.join("services.json"),
        serde_json::to_vec_pretty(&json!({
            "services": [
                {
                    "name": "dispatcher",
                    "command": "/bin/sleep",
                    "args": ["60"],
                    "version": "1.0.0",
                    "env": {
                        "DISPATCHER_BIND_HOST": "0.0.0.0"
                    }
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let bad_bundle_home = tmp.path().join("bad-bundle-home");
    let bad_bundle_out = run_ap(
        &bad_bundle_home,
        &[
            "init",
            "--bundle",
            bad_bundle.to_str().unwrap(),
            "--no-register",
        ],
        None,
    );
    assert!(
        !bad_bundle_out.status.success(),
        "bundle binding to 0.0.0.0 must be rejected"
    );
}

type StoredSurfaces = Arc<Mutex<Vec<Value>>>;
type MockSurfaceBroker = (String, StoredSurfaces, Arc<AtomicBool>, thread::JoinHandle<()>);

fn spawn_mock_surface_broker() -> MockSurfaceBroker {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock broker");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let stored: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let stored_clone = Arc::clone(&stored);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        while !stop_clone.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    handle_http_request(stream, &stored_clone);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    (origin, stored, stop, handle)
}

fn handle_http_request(mut stream: TcpStream, stored: &Arc<Mutex<Vec<Value>>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse().unwrap_or(0);
        }
    }

    let mut body_bytes = vec![0u8; content_length];
    if content_length > 0 {
        let _ = reader.read_exact(&mut body_bytes);
    }

    let (status, resp_body) = match (method, path) {
        ("POST", "/v1/surfaces") => {
            let payload: Value = serde_json::from_slice(&body_bytes).unwrap_or(json!({}));
            stored.lock().unwrap().push(payload.clone());
            let record = json!({
                "name": payload["name"],
                "kind": payload["kind"],
                "provider": payload["provider"],
                "tier": payload["tier"],
                "runtimes": payload["runtimes"],
                "features": payload["features"],
                "optional_operations": payload["optional_operations"],
                "credential_configured": payload.get("credential").and_then(Value::as_str).map(|s| !s.is_empty()).unwrap_or(false),
                "status": "active"
            });
            ("201 Created", record.to_string())
        }
        ("GET", "/v1/surfaces") => {
            let list: Vec<Value> = stored
                .lock()
                .unwrap()
                .iter()
                .map(|p| {
                    json!({
                        "name": p["name"],
                        "kind": p["kind"],
                        "provider": p["provider"],
                        "tier": p["tier"],
                        "runtimes": p["runtimes"],
                        "features": p["features"],
                        "optional_operations": p["optional_operations"],
                        "credential_configured": true,
                        "status": "active"
                    })
                })
                .collect();
            ("200 OK", json!({ "surfaces": list }).to_string())
        }
        _ => ("404 Not Found", json!({ "error": "not_found" }).to_string()),
    };

    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(response.as_bytes());
}

#[test]
fn ap_surface_add_enrolls_uniformly_verifies_external_plugin_and_stores_secrets_only_in_broker() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let home = tmp.path().join("home");

    let init_out = run_ap(&home, &["init", "--skip-download", "--no-register"], None);
    assert!(init_out.status.success());

    let (broker_origin, broker_stored, stop_server, server_handle) = spawn_mock_surface_broker();
    fs::write(
        home.join("client.json"),
        json!({
            "dispatcher_url": broker_origin,
            "broker_id": "test-broker",
            "project": "example",
            "compartment": "lab",
            "policy_revision": "rev-1",
            "repository": "acme/web-app"
        })
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(home.join("client.json"), Permissions::from_mode(0o600)).unwrap();

    let plugin_src = tmp.path().join("modal-plugin.py");
    let plugin_code = concat!(
        "#!/usr/bin/env python3\n",
        "import json, sys\n",
        "req = json.loads(sys.stdin.readline())\n",
        "if req['method'] == 'surface.capabilities':\n",
        "    print(json.dumps({\n",
        "        'jsonrpc': '2.0',\n",
        "        'id': req['id'],\n",
        "        'result': {\n",
        "            'mandatory': ['create','state','exec_bounded','read_file','write_file','terminate'],\n",
        "            'optional': ['prepare_image', 'snapshot']\n",
        "        }\n",
        "    }))\n",
    );
    fs::write(&plugin_src, plugin_code).unwrap();
    fs::set_permissions(&plugin_src, Permissions::from_mode(0o700)).unwrap();
    let plugin_sha256 = format!("{:x}", Sha256::digest(plugin_code.as_bytes()));

    let no_stdin = run_ap(&home, &["surface", "add", "kvm-homelab", "--provider", "kvm"], None);
    assert!(!no_stdin.status.success(), "surface add without --stdin must fail");

    let bad_sha = run_ap(
        &home,
        &[
            "surface",
            "add",
            "modal-us",
            "--provider",
            "modal",
            "--plugin-source",
            plugin_src.to_str().unwrap(),
            "--plugin-sha256",
            &"0".repeat(64),
            "--stdin",
        ],
        Some("modal-secret-token-xyz\n"),
    );
    assert!(!bad_sha.status.success(), "mismatched plugin sha256 must fail");
    assert!(!home.join("plugins/modal-us").exists());

    let kvm_secret = "ssh-ed25519-private-kvm-secret-1111";
    let out_kvm = run_ap(
        &home,
        &["surface", "add", "kvm-homelab", "--provider", "kvm", "--stdin"],
        Some(kvm_secret),
    );
    assert!(
        out_kvm.status.success(),
        "kvm enroll failed: {}",
        String::from_utf8_lossy(&out_kvm.stderr)
    );
    assert!(!String::from_utf8_lossy(&out_kvm.stdout).contains(kvm_secret));

    let nomad_secret = "nomad-sandboxes-acl-secret-2222";
    let out_nomad = run_ap(
        &home,
        &["surface", "add", "nomad-prod", "--kind", "nomad", "--stdin"],
        Some(nomad_secret),
    );
    assert!(out_nomad.status.success());

    let k8s_secret = "kubeconfig-sandboxes-secret-3333";
    let out_k8s = run_ap(
        &home,
        &[
            "surface",
            "add",
            "k8s-gpu",
            "--kind",
            "kubernetes",
            "--feature",
            "gpu",
            "--stdin",
        ],
        Some(k8s_secret),
    );
    assert!(out_k8s.status.success());

    let modal_secret = "modal-api-token-secret-4444";
    let out_modal = run_ap(
        &home,
        &[
            "surface",
            "add",
            "modal-us",
            "--provider",
            "modal",
            "--plugin-source",
            plugin_src.to_str().unwrap(),
            "--plugin-sha256",
            &plugin_sha256,
            "--stdin",
        ],
        Some(modal_secret),
    );
    assert!(
        out_modal.status.success(),
        "modal enroll failed: {}",
        String::from_utf8_lossy(&out_modal.stderr)
    );
    let modal_stdout = String::from_utf8_lossy(&out_modal.stdout);
    assert!(modal_stdout.contains("tier=elastic"));
    assert!(modal_stdout.contains("optional_ops=prepare_image,snapshot"));
    assert!(!modal_stdout.contains(modal_secret));

    let installed_plugin = home.join("plugins/modal-us");
    assert!(installed_plugin.is_file());
    assert_eq!(
        fs::symlink_metadata(&installed_plugin).unwrap().mode() & 0o777,
        0o700
    );

    let list_out = run_ap(&home, &["surfaces"], None);
    assert!(list_out.status.success());
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_stdout.contains("kvm-homelab"));
    assert!(list_stdout.contains("nomad-prod"));
    assert!(list_stdout.contains("k8s-gpu"));
    assert!(list_stdout.contains("modal-us"));
    for secret in [kvm_secret, nomad_secret, k8s_secret, modal_secret] {
        assert!(!list_stdout.contains(secret));
    }

    let broker_records = broker_stored.lock().unwrap();
    assert_eq!(broker_records.len(), 4);
    assert_eq!(broker_records[0]["credential"], kvm_secret);
    assert_eq!(broker_records[1]["credential"], nomad_secret);
    assert_eq!(broker_records[2]["credential"], k8s_secret);
    assert_eq!(broker_records[3]["credential"], modal_secret);
    assert_eq!(broker_records[3]["tier"], "elastic");
    assert_eq!(
        broker_records[3]["optional_operations"],
        json!(["prepare_image", "snapshot"])
    );

    let local_surfaces_raw = fs::read_to_string(home.join("surfaces.json")).unwrap();
    let catalog_projects = fs::read_to_string(home.join("catalog/projects.yml")).unwrap();
    let catalog_default = fs::read_to_string(home.join("catalog/templates/default.yml")).unwrap();
    for secret in [kvm_secret, nomad_secret, k8s_secret, modal_secret] {
        assert!(
            !local_surfaces_raw.contains(secret),
            "secret must never be written to local provisioner surfaces.json"
        );
        assert!(
            !catalog_projects.contains(secret) && !catalog_default.contains(secret),
            "secret must never be written to template catalog"
        );
    }

    stop_server.store(true, Ordering::SeqCst);
    let _ = server_handle.join();
}

#[test]
fn ap_surface_add_enrolls_harness_only_operation_based_plugin() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let home = tmp.path().join("home");

    let init_out = run_ap(&home, &["init", "--skip-download", "--no-register"], None);
    assert!(init_out.status.success());

    let (broker_origin, broker_stored, stop_server, server_handle) = spawn_mock_surface_broker();
    fs::write(
        home.join("client.json"),
        json!({
            "dispatcher_url": broker_origin,
            "broker_id": "test-broker",
            "project": "example",
            "compartment": "lab",
            "policy_revision": "rev-1",
            "repository": "acme/web-app"
        })
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(home.join("client.json"), Permissions::from_mode(0o600)).unwrap();

    let plugin_src = tmp.path().join("exedev-harness-only.py");
    let plugin_code = concat!(
        "#!/usr/bin/env python3\n",
        "import json, sys\n",
        "req = json.loads(sys.stdin.readline())\n",
        "if req['method'] == 'surface.capabilities':\n",
        "    print(json.dumps({\n",
        "        'jsonrpc': '2.0',\n",
        "        'id': req['id'],\n",
        "        'result': {'operations': ['place_harness', 'terminate']}\n",
        "    }))\n",
    );
    fs::write(&plugin_src, plugin_code).unwrap();
    fs::set_permissions(&plugin_src, Permissions::from_mode(0o755)).unwrap();
    let plugin_sha256 = format!("{:x}", Sha256::digest(plugin_code.as_bytes()));

    let out = run_ap(
        &home,
        &[
            "surface",
            "add",
            "exedev-harnesses",
            "--provider",
            "exedev",
            "--plugin-source",
            plugin_src.to_str().unwrap(),
            "--plugin-sha256",
            &plugin_sha256,
            "--stdin",
        ],
        Some("exedev-secret-token"),
    );
    assert!(
        out.status.success(),
        "harness-only operation-based plugin enroll failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let broker_records = broker_stored.lock().unwrap();
    assert_eq!(broker_records.len(), 1);
    assert_eq!(broker_records[0]["name"], "exedev-harnesses");
    assert_eq!(broker_records[0]["workloads"], json!(["harness"]));
    assert_eq!(
        broker_records[0]["optional_operations"],
        json!(["place_harness"])
    );

    stop_server.store(true, Ordering::SeqCst);
    let _ = server_handle.join();
}
