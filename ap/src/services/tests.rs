use super::*;
use crate::{hosted::BROKER_HOST_KEY, nomad::Appliance};
use std::os::unix::fs::symlink;

mod preview_install;

const REPO: &str = "octocat/Hello-World";
const MODEL_FILE: &str = r#"{"pi":"local/model"}"#;
const GUEST: &str = "harnesses/boot/ap-harness-guest";

fn put(root: &Path, name: &str, bytes: &str) {
    let path = root.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn controls(bundle: &Path) {
    for role in &ROLES[1..] {
        put(bundle, &format!("{role}.tar"), role);
    }
}

fn runtime(bundle: &Path) {
    put(bundle, "ap-runtime", "runtime");
    put(bundle, GUEST, "guest");
    put(bundle, "harnesses/pi.tar", "pi archive");
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn lab() -> tempfile::TempDir {
    tempfile::tempdir_in("/tmp").unwrap()
}

fn settings(dir: &Path, role: &str) -> Value {
    serde_json::from_slice(&fs::read(dir.join(role).join("config/settings.json")).unwrap()).unwrap()
}

#[test]
fn nomad_dispatch_is_broker_only_and_the_worker_cannot_change_surfaces() {
    let lab = lab();
    let root = lab.path().join("cluster");
    let remote = lab.path().join("remote");
    let bundle = lab.path().join("bundle");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&remote).unwrap();
    controls(&bundle);
    runtime(&bundle);
    let dispatch = crate::existing::tests::dispatch_fixture(lab.path());
    assert!(Services::install_control(&root, &bundle, REPO, None, &[], Some(&dispatch)).is_err());
    Services::install_control(
        &root,
        &bundle,
        REPO,
        Some(worker_target()),
        &[],
        Some(&dispatch),
    )
    .unwrap();
    let services = Services::load(&root).unwrap().unwrap();
    let dir = &services.dir;
    let token = fs::read_to_string(lab.path().join("token")).unwrap();
    assert_eq!(settings(dir, "provisioner")["PROVISIONER_SURFACE"], "nomad");
    assert_eq!(
        settings(dir, "broker")["BROKER_NOMAD_FILE"],
        "/config/nomad.json"
    );
    let broker = dir.join("broker/config");
    assert_eq!(mode(&broker.join("nomad-key.pem")), 0o600);
    assert_eq!(mode(&broker.join("nomad.token")), 0o600);
    assert_eq!(
        fs::read_to_string(broker.join("nomad.token")).unwrap(),
        token
    );
    for role in services.roles() {
        let config = job_config(&services, role);
        let hosts = flag_values(&config, "--allow-host");
        if role == "broker" {
            assert_eq!(hosts, ["nomad.test"]);
        } else {
            assert!(hosts.is_empty());
        }
        assert!(!config.to_string().contains(&token));
        assert!(!config.to_string().contains("PRIVATE KEY"));
    }
    let mut enrollment = Enrollment::load(dir, BROKER_HOST_KEY).unwrap();
    let wire = serde_json::to_string(&enrollment).unwrap();
    assert!(enrollment.nomad);
    assert!(!wire.contains(&token));
    assert!(!wire.contains("nomad.test"));
    let receive = || Enrollment::decode(wire.as_bytes()).unwrap();
    assert!(Services::worker(&remote, &bundle, receive()).is_err());
    put(&remote, crate::worker::RUNTIME_ONLY, "1");
    let worker = Services::worker(&remote, &bundle, receive()).unwrap();
    worker.verify_worker(&enrollment).unwrap();
    enrollment.nomad = false;
    assert!(worker.verify_worker(&enrollment).is_err());
}

#[test]
fn compute_installs_and_pins_only_its_own_sandbox_archive() {
    use sha2::Digest;
    let lab = lab();
    let bundle = lab.path().join("bundle");
    let local = lab.path().join("local/cluster");
    let control = lab.path().join("control/cluster");
    let remote = lab.path().join("worker");
    for dir in [&local, &control, &remote] {
        fs::create_dir_all(dir).unwrap();
    }
    controls(&bundle);
    runtime(&bundle);
    let input = bundle.join("sandbox.tar");
    symlink("ap-runtime", &input).unwrap();
    assert!(Services::install(&local, &bundle, REPO, None, &[]).is_err());
    assert!(!local.join("services").exists());
    fs::remove_file(&input).unwrap();
    put(&bundle, "sandbox.tar", "local");
    put(
        &bundle,
        "ap-runtime",
        r#"#!/bin/sh
set -eu
d="$1/public-images/25bf8e1a2393f1108d37029b3df5593236c755742ec93465bbafa9b290bddcf6"
mkdir -p "$d"
mv "$1/sandbox.tar" "$d/archive.tar"
chmod 500 "$d"
exit 1
"#,
    );
    assert!(Services::install(&local, &bundle, REPO, None, &[]).is_err());
    assert!(!local.join("services").exists());
    assert_eq!(fs::read_dir(&local).unwrap().count(), 0);
    put(
        &bundle,
        "ap-runtime",
        "#!/bin/sh\nset -eu\ntest \"$2\" = prepare-sandbox-base\ntest -f \"$1/runtime.json\"\nmv \"$1/sandbox.tar\" \"$1/prepared\"\n",
    );
    let installed = Services::install(&local, &bundle, REPO, None, &[]).unwrap();
    let controller =
        Services::install(&control, &bundle, REPO, Some(worker_target()), &[]).unwrap();
    assert!(!controller.dir.join("runtime/sandbox.tar").exists());
    controller.require_remote().unwrap();
    assert!(installed.require_remote().is_err());
    assert!(controller.require_worker().is_err());
    let enrollment = Enrollment::load(&controller.dir, BROKER_HOST_KEY).unwrap();
    put(&bundle, "sandbox.tar", "worker");
    let worker = Services::worker(&remote, &bundle, enrollment).unwrap();
    worker.require_worker().unwrap();
    assert!(worker.require_remote().is_err());
    for (services, expected) in [(&installed, "local"), (&worker, "worker")] {
        let runtime = services.dir.join("runtime");
        let archive = runtime.join("prepared");
        assert_eq!(mode(&archive), 0o400);
        assert_eq!(fs::read_to_string(archive).unwrap(), expected);
        let config: Value =
            serde_json::from_slice(&fs::read(runtime.join("runtime.json")).unwrap()).unwrap();
        assert_eq!(config["sandbox_base"], true);
        assert_eq!(
            config["sandbox_sha256"],
            format!("{:x}", sha2::Sha256::digest(expected))
        );
    }
}

#[test]
fn install_rejects_invalid_hosted_model_manifests() {
    let lab = lab();
    let bundle = lab.path().join("bundle");
    let root = lab.path().join("cluster");
    fs::create_dir(&root).unwrap();
    controls(&bundle);
    runtime(&bundle);
    for invalid in [
        "{}".to_string(),
        r#"["valid","valid"]"#.to_string(),
        r#"{"pi":null,"claude":"valid"}"#.to_string(),
        r#"{"pi":5}"#.to_string(),
        r#"{"pi":""}"#.to_string(),
        r#"{"pi":"model with spaces"}"#.to_string(),
        r#"{"pi":"model\n"}"#.to_string(),
        r#"{"pi":"/model"}"#.to_string(),
        r#"{"pi":"m\u00f6del"}"#.to_string(),
        r#"{"pi":"first","pi":"second"}"#.to_string(),
        r#"{"pi":"valid","other":"valid"}"#.to_string(),
        json!({"pi":"a".repeat(201)}).to_string(),
    ] {
        put(&bundle, "hosted.json", &invalid);
        let err = Services::install(&root, &bundle, REPO, None, &[])
            .err()
            .unwrap();
        assert!(err.to_string().contains("hosted.json"), "{err:#}");
        assert!(!root.join("services").exists());
    }
    fs::remove_file(bundle.join("hosted.json")).unwrap();
    symlink("missing.json", bundle.join("hosted.json")).unwrap();
    assert!(Services::install(&root, &bundle, REPO, None, &[]).is_err());
}

#[test]
fn install_shares_a_unique_host_key_only_with_local_broker_and_runtime() {
    let lab = lab();
    let bundle = lab.path().join("bundle");
    controls(&bundle);
    runtime(&bundle);
    put(&bundle, "harnesses/claude.tar", "claude archive");
    let mut previous_key = None;
    for models in [
        json!({"pi":"local/model"}),
        json!({"pi":"a".repeat(200),"claude":"claude-sonnet-4-6"}),
        json!({}),
    ] {
        if models.as_object().unwrap().is_empty() {
            fs::remove_file(bundle.join("hosted.json")).unwrap();
            fs::remove_dir_all(bundle.join("harnesses")).unwrap();
        } else {
            put(&bundle, "hosted.json", &models.to_string());
        }
        let home = tempfile::tempdir_in(lab.path()).unwrap();
        let root = home.path().join("cluster");
        fs::create_dir(&root).unwrap();
        let services = Services::install(&root, &bundle, REPO, None, &[]).unwrap();
        let spec = services.job("dispatcher", Uuid::new_v4()).unwrap();
        let dir = services.dir;
        let enabled = !models["pi"].is_null();
        assert_eq!(spec.to_string().contains("/tmp/panes.sock"), enabled);
        assert_eq!(
            settings(&dir, "dispatcher")["DISPATCHER_PANE_SOCKET"] == "/tmp/panes.sock",
            enabled
        );
        let client: Value =
            serde_json::from_slice(&fs::read(dir.join("client.json")).unwrap()).unwrap();
        if enabled {
            assert_eq!(client["models"], models);
        } else {
            assert!(client.get("models").is_none());
        }
        let broker_key = dir.join(BROKER_HOST_KEY);
        let runtime_key = dir.join(RUNTIME_HOST_KEY);
        let broker = settings(&dir, "broker");
        if models["pi"].is_null() {
            assert!(broker["BROKER_HOST_KEY_FILE"].is_null());
            assert!(broker["BROKER_PI_MODEL"].is_null());
            assert!(broker["BROKER_CLAUDE_MODEL"].is_null());
            assert!(!broker_key.exists());
            assert!(!dir.join("runtime/harnesses").exists());
            continue;
        }
        let key = fs::read_to_string(&broker_key).unwrap();
        assert_eq!(key, fs::read_to_string(&runtime_key).unwrap());
        assert_eq!(key.len(), 64);
        assert!(
            key.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_ne!(previous_key.replace(key.clone()), Some(key.clone()));
        assert_eq!(mode(&broker_key), 0o600);
        assert_eq!(mode(&runtime_key), 0o600);
        assert_eq!(broker["BROKER_HOST_KEY_FILE"], "/config/host.key");
        assert_eq!(broker["BROKER_PI_MODEL"], models["pi"]);
        assert_eq!(broker["BROKER_CLAUDE_MODEL"], models["claude"]);
        let guest = dir.join("runtime").join(GUEST);
        assert_eq!(mode(&guest), 0o700);
        assert_eq!(fs::read_to_string(guest).unwrap(), "guest");
        assert_eq!(
            fs::read_to_string(dir.join("runtime/harnesses/pi.tar")).unwrap(),
            "pi archive"
        );
        let claude = dir.join("runtime/harnesses/claude.tar");
        if models["claude"].is_null() {
            assert!(!claude.exists());
        } else {
            assert_eq!(fs::read_to_string(claude).unwrap(), "claude archive");
        }
        for role in ["dispatcher", "provisioner", "broker"] {
            assert!(!settings(&dir, role).to_string().contains(&key));
        }
        for role in ["dispatcher", "provisioner"] {
            assert_eq!(
                fs::read_dir(dir.join(role).join("config")).unwrap().count(),
                2
            );
        }
    }
}

#[test]
fn worker_installs_required_remote_assets_and_refuses_enrollment_changes() {
    let lab = lab();
    let control = lab.path().join("control");
    let cluster = control.join("cluster");
    let bundle = lab.path().join("bundle");
    fs::create_dir_all(&cluster).unwrap();
    put(&bundle, "hosted.json", MODEL_FILE);
    controls(&bundle);
    let worker = serde_json::from_value(json!({
        "host":"worker.local","port":22,"user":"worker","identity":"/key",
        "known_hosts":"/hosts","ap":"/bin/ap","home":"/home/worker/plane","bundle":"/release"
    }))
    .unwrap();
    let services = Services::install(&cluster, &bundle, REPO, Some(worker), &[]).unwrap();
    assert!(!services.dir.join("ap-runtime").exists());
    assert!(!services.dir.join("runtime/harnesses").exists());
    let enrollment = Enrollment::load(&services.dir, BROKER_HOST_KEY).unwrap();
    let wire = serde_json::to_vec(&enrollment).unwrap();
    let receive = || Enrollment::decode(&wire).unwrap();
    let remote = lab.path().join("remote");
    let worker_bundle = lab.path().join("worker-bundle");
    fs::create_dir(&remote).unwrap();
    put(&worker_bundle, "ap-runtime", "runtime");
    put(&worker_bundle, GUEST, "guest");
    put(&worker_bundle, "harnesses/claude.tar", "wrong archive");
    let error = Services::worker(&remote, &worker_bundle, receive())
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .contains("missing bundle file harnesses/pi.tar")
    );
    assert!(!remote.join("services").exists());
    symlink("claude.tar", worker_bundle.join("harnesses/pi.tar")).unwrap();
    let error = Services::worker(&remote, &worker_bundle, receive())
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .contains("invalid bundle file harnesses/pi.tar")
    );
    fs::remove_file(worker_bundle.join("harnesses/pi.tar")).unwrap();
    put(&worker_bundle, "harnesses/pi.tar", "pi archive");
    let worker = Services::worker(&remote, &worker_bundle, receive()).unwrap();
    fs::remove_dir_all(&worker_bundle).unwrap();
    worker.verify_worker(&receive()).unwrap();
    assert_eq!(
        fs::read(worker.dir.join(RUNTIME_HOST_KEY)).unwrap(),
        fs::read(services.dir.join(BROKER_HOST_KEY)).unwrap()
    );
    assert_eq!(mode(&worker.dir.join(RUNTIME_HOST_KEY)), 0o600);
    assert_eq!(mode(&worker.dir.join("runtime").join(GUEST)), 0o700);
    assert!(!worker.dir.join("runtime/harnesses/claude.tar").exists());
    for (field, replacement) in [
        ("host_key", json!("0".repeat(64))),
        ("models", json!({"pi":"different/model"})),
    ] {
        let mut input: Value = serde_json::from_slice(&wire).unwrap();
        input["hosted"][field] = replacement;
        let different = Enrollment::decode(&serde_json::to_vec(&input).unwrap()).unwrap();
        assert_eq!(
            worker.verify_worker(&different).unwrap_err().to_string(),
            "refusing to change existing enrollment"
        );
    }
    let mut legacy = receive();
    legacy.hosted = None;
    assert!(worker.verify_worker(&legacy).is_err());
    let legacy_root = lab.path().join("legacy");
    fs::create_dir(&legacy_root).unwrap();
    put(&worker_bundle, "ap-runtime", "runtime");
    let legacy_wire = serde_json::to_vec(&legacy).unwrap();
    assert!(
        !std::str::from_utf8(&legacy_wire)
            .unwrap()
            .contains("hosted")
    );
    let legacy_worker = Services::worker(
        &legacy_root,
        &worker_bundle,
        Enrollment::decode(&legacy_wire).unwrap(),
    )
    .unwrap();
    legacy_worker.verify_worker(&legacy).unwrap();
    assert!(!legacy_worker.dir.join("runtime/harnesses").exists());
    assert!(legacy_worker.verify_worker(&receive()).is_err());
}

const PI_URL: &str = "https://server.example/v1/chat/completions";
const CLAUDE_URL: &str = "https://other.example/v1/messages";

fn inference_manifest() -> Value {
    json!({"session_request_limit":100,"pi":{"url":PI_URL,"model":"upstream-model"}})
}

fn inference_bundle(bundle: &Path) {
    controls(bundle);
    runtime(bundle);
    put(bundle, "harnesses/claude.tar", "claude archive");
    put(bundle, "hosted.json", MODEL_FILE);
    put(bundle, "inference.json", &inference_manifest().to_string());
    put(bundle, "model.tar", "model image");
}

fn job_config(services: &Services, role: &str) -> Value {
    services.job(role, Uuid::nil()).unwrap()["TaskGroups"][0]["Tasks"][0]["Config"].clone()
}

fn flag_values<'a>(config: &'a Value, flag: &str) -> Vec<&'a str> {
    config["args"]
        .as_array()
        .unwrap()
        .windows(2)
        .filter(|pair| pair[0] == flag)
        .map(|pair| pair[1].as_str().unwrap())
        .collect()
}

fn worker_target() -> Worker {
    serde_json::from_value(json!({
        "host":"worker.local","port":22,"user":"worker","identity":"/key",
        "known_hosts":"/hosts","ap":"/bin/ap","home":"/home/worker/plane","bundle":"/release"
    }))
    .unwrap()
}

#[test]
fn deployment_binds_private_provider_keys_without_exporting_them_to_workers_or_jobs() {
    let lab = lab();
    let root = lab.path().join("cluster");
    let bundle = lab.path().join("bundle");
    fs::create_dir(&root).unwrap();
    inference_bundle(&bundle);
    let secret = token();
    let key = json!({"url":PI_URL,"model":"upstream-model","api_key":secret});
    for invalid in [
        json!([]),
        json!([{"api_key":secret}]),
        json!([{"url":PI_URL,"model":"upstream-model","api_key":format!("sk-ant-oat-{secret}")}]),
        json!([{"url":PI_URL,"model":"upstream-model","api_key":format!("{secret}\ninvalid")}]),
    ] {
        let error = ProviderKey::read(invalid.to_string().as_bytes())
            .err()
            .unwrap();
        assert!(!format!("{error:?}").contains(&secret));
    }
    for invalid in [
        json!([key, key]),
        json!([{"url":CLAUDE_URL,"model":"upstream-model","api_key":secret}]),
        json!([{"url":PI_URL,"model":"different","api_key":secret}]),
    ] {
        let keys = ProviderKey::read(invalid.to_string().as_bytes()).unwrap();
        assert!(Services::install(&root, &bundle, REPO, Some(worker_target()), &keys).is_err());
        assert!(!root.join("services").exists());
    }
    let keys = ProviderKey::read(json!([key]).to_string().as_bytes()).unwrap();
    let error = Services::install(&root, &bundle, REPO, None, &keys)
        .err()
        .unwrap();
    assert!(error.to_string().contains("--worker"));
    assert!(!root.join("services").exists());
    let services = Services::install(&root, &bundle, REPO, Some(worker_target()), &keys).unwrap();
    let dir = &services.dir;
    let path = dir.join("broker/config/pi.key.json");
    assert_eq!(mode(&path), 0o600);
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap(),
        key
    );
    assert_eq!(
        settings(dir, "broker")["BROKER_PI_UPSTREAM_API_KEY_FILE"],
        "/config/pi.key.json"
    );
    for role in services.roles() {
        assert!(
            !services
                .job(role, Uuid::nil())
                .unwrap()
                .to_string()
                .contains(&secret)
        );
    }
    for role in ["broker", "dispatcher", "provisioner"] {
        assert!(!settings(dir, role).to_string().contains(&secret));
    }
    let enrollment = Enrollment::load(dir, BROKER_HOST_KEY).unwrap();
    assert!(
        !serde_json::to_string(&enrollment)
            .unwrap()
            .contains(&secret)
    );
    for path in [
        dir.join("client.json"),
        dir.join("inference.json"),
        dir.join("hosted.json"),
    ] {
        assert!(!fs::read_to_string(path).unwrap().contains(&secret));
    }
}

#[test]
fn inference_requires_exactly_the_hosted_harnesses_and_a_regular_model_archive() {
    let lab = lab();
    let bundle = lab.path().join("bundle");
    let root = lab.path().join("cluster");
    fs::create_dir(&root).unwrap();
    inference_bundle(&bundle);
    for hosted in [
        None,
        Some(r#"{"claude":"local/model"}"#),
        Some(r#"{"pi":"local/model","claude":"local/claude"}"#),
    ] {
        if let Some(hosted) = hosted {
            put(&bundle, "hosted.json", hosted);
        } else {
            fs::remove_file(bundle.join("hosted.json")).unwrap();
        }
        let error = Services::install(&root, &bundle, REPO, None, &[])
            .err()
            .unwrap();
        assert!(error.to_string().contains("hosted.json"), "{error:#}");
        assert!(!root.join("services").exists());
    }
    put(&bundle, "hosted.json", MODEL_FILE);
    fs::remove_file(bundle.join("model.tar")).unwrap();
    for replacement in [None, Some(""), Some("symlink")] {
        match replacement {
            Some("symlink") => symlink("broker.tar", bundle.join("model.tar")).unwrap(),
            Some(bytes) => put(&bundle, "model.tar", bytes),
            None => (),
        }
        let error = Services::install(&root, &bundle, REPO, None, &[])
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("bundle file model.tar"),
            "{error:#}"
        );
        assert!(!root.join("services").exists());
        if replacement.is_some() {
            fs::remove_file(bundle.join("model.tar")).unwrap();
        }
    }
    fs::remove_file(bundle.join("inference.json")).unwrap();
    symlink("missing.json", bundle.join("inference.json")).unwrap();
    assert!(Services::install(&root, &bundle, REPO, None, &[]).is_err());
    assert!(!root.join("services").exists());
}

#[test]
fn inference_rejects_ambiguous_https_urls_and_malformed_manifests() {
    let lab = lab();
    let dir = lab.path();
    for url in [
        "http://server.example/v1/chat/completions",
        "https://server.example/v1/messages",
        "https://server.example/v1/chat/completions/",
        "https://server.example/v1/chat/completions?",
        "https://server.example/v1/chat/completions#fragment",
        "https://server.example/a/../v1/chat/completions",
        "https://server.example/v1/chat/%63ompletions",
        "https://user@server.example/v1/chat/completions",
        "https://@server.example/v1/chat/completions",
        "https://*.example/v1/chat/completions",
        "https://server.example./v1/chat/completions",
        "https://server..example/v1/chat/completions",
        "https://-server.example/v1/chat/completions",
        "https://server%2eexample/v1/chat/completions",
        "https://server.example\\/v1/chat/completions",
        "https://server.example\t/v1/chat/completions",
        "https://server.example:0/v1/chat/completions",
        "https://server.example:65536/v1/chat/completions",
        "https://server.example:/v1/chat/completions",
        "https://localhost/v1/chat/completions",
        "https://foo.localhost/v1/chat/completions",
        "https://127.0.0.1/v1/chat/completions",
        "https://0x7f.0x1/v1/chat/completions",
        "https://[::1]/v1/chat/completions",
    ] {
        let mut manifest = inference_manifest();
        manifest["pi"]["url"] = json!(url);
        put(dir, "inference.json", &manifest.to_string());
        let error = Inference::load(dir).err().unwrap();
        assert!(
            error.to_string().contains("upstream URL"),
            "{url}: {error:#}"
        );
    }
    for manifest in [
        "{}".to_owned(),
        r#"{"session_request_limit":100}"#.to_owned(),
        r#"[100, {"url":"https://server.example/v1/chat/completions","model":"model"}]"#.to_owned(),
        format!(r#"{{"session_request_limit":100,"pi":["{PI_URL}","model"]}}"#),
        format!(
            r#"{{"session_request_limit":100,"pi":{{"url":"{PI_URL}","model":"x","model":"y"}}}}"#
        ),
        inference_manifest()
            .to_string()
            .replace("\"pi\"", "\"unknown\""),
    ] {
        put(dir, "inference.json", &manifest);
        assert!(Inference::load(dir).is_err(), "{manifest}");
    }
    for (field, value) in [
        ("session_request_limit", json!(0)),
        ("session_request_limit", json!(1_000_001)),
        ("session_request_limit", json!(-1)),
        ("session_request_limit", json!("100")),
        ("session_request_limit", json!(1.5)),
        ("claude", Value::Null),
        ("pi", json!({"url":PI_URL,"model":"not a model"})),
        ("pi", json!({"url":PI_URL,"model":"a".repeat(201)})),
        (
            "pi",
            json!({"url":PI_URL,"model":"model","credential":"secret"}),
        ),
    ] {
        let mut manifest = inference_manifest();
        manifest[field] = value;
        put(dir, "inference.json", &manifest.to_string());
        assert!(Inference::load(dir).is_err(), "{manifest}");
    }
}

#[test]
fn inference_isolates_gateway_mounts_credentials_and_broker_egress_across_reload() {
    let lab = lab();
    let bundle = lab.path().join("bundle");
    inference_bundle(&bundle);
    for (models, pi, claude, hosts, limit) in [
        (
            json!({"pi":"local/pi"}),
            Some(PI_URL),
            None,
            vec!["server.example"],
            1,
        ),
        (
            json!({"claude":"local/claude"}),
            None,
            Some(CLAUDE_URL),
            vec!["other.example"],
            1_000_000,
        ),
        (
            json!({"pi":"local/pi","claude":"local/claude"}),
            Some(PI_URL),
            Some(CLAUDE_URL),
            vec!["server.example", "other.example"],
            100,
        ),
        (
            json!({"pi":"local/pi","claude":"local/claude"}),
            Some(PI_URL),
            Some("https://SERVER.EXAMPLE:8443/v1/messages"),
            vec!["server.example"],
            100,
        ),
    ] {
        let home = tempfile::tempdir_in(lab.path()).unwrap();
        let root = home.path().join("cluster");
        fs::create_dir(&root).unwrap();
        put(&bundle, "hosted.json", &models.to_string());
        let mut manifest = json!({"session_request_limit":limit});
        for (harness, url) in [("pi", pi), ("claude", claude)] {
            if let Some(url) = url {
                manifest[harness] = json!({"url":url,"model":format!("upstream/{harness}")});
            }
        }
        put(&bundle, "inference.json", &manifest.to_string());
        let installed = Services::install(&root, &bundle, REPO, None, &[]).unwrap();
        let services = Services::load(&root).unwrap().unwrap();
        let dir = &services.dir;
        let broker = settings(dir, "broker");
        let gateway = fs::read_to_string(dir.join(GATEWAY_TOKEN)).unwrap();
        assert_eq!(gateway.len(), 64);
        assert!(
            gateway
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        assert_eq!(mode(&dir.join(GATEWAY_TOKEN)), 0o600);
        assert_eq!(fs::read_dir(dir.join("model/config")).unwrap().count(), 1);
        assert!(!dir.join("model/data").exists());
        assert_eq!(broker["BROKER_GATEWAY_TOKEN"], gateway);
        assert_ne!(broker["BROKER_DISPATCHER_TOKEN"], gateway);
        assert_ne!(broker["BROKER_PROVISIONER_TOKEN"], gateway);
        assert_eq!(broker["BROKER_SESSION_REQUEST_LIMIT"], limit.to_string());
        assert_eq!(mode(&dir.join("model.tar")), 0o600);
        assert_eq!(
            fs::read_to_string(dir.join("model.tar")).unwrap(),
            "model image"
        );
        for (harness, url) in [("PI", pi), ("CLAUDE", claude)] {
            let key = harness.to_ascii_lowercase();
            assert_eq!(broker[format!("BROKER_{harness}_MODEL")], models[&key]);
            assert_eq!(broker[format!("BROKER_{harness}_UPSTREAM_URL")], json!(url));
            assert_eq!(
                broker[format!("BROKER_{harness}_UPSTREAM_MODEL")],
                manifest[&key]["model"]
            );
        }
        assert_eq!(
            services.roles(),
            ["runtime", "provisioner", "broker", "model", "dispatcher"]
        );
        for role in services.roles() {
            let config = job_config(&services, role);
            assert_eq!(config, job_config(&installed, role));
            assert_eq!(
                flag_values(&config, "--allow-host"),
                if role == "broker" {
                    hosts.clone()
                } else {
                    vec![]
                }
            );
            for flag in ["--net", "--allow-host-pattern", "--allow-cidr", "--port"] {
                assert!(flag_values(&config, flag).is_empty(), "{role}: {flag}");
            }
            assert!(!config.to_string().contains(&gateway));
        }
        for role in ["provisioner", "dispatcher"] {
            let settings = settings(dir, role).to_string();
            assert!(!settings.contains(&gateway));
            assert!(!settings.contains("UPSTREAM"));
        }
        let job = services.job("model", Uuid::nil()).unwrap();
        assert_eq!(job["ID"], "ap-model");
        assert_eq!(job["Type"], "service");
        let config = job_config(&services, "model");
        assert_eq!(flag_values(&config, "--cpus"), ["1"]);
        assert_eq!(flag_values(&config, "--mem"), ["768"]);
        assert_eq!(
            flag_values(&config, "--volume"),
            [format!(
                "{}/model/config:/config:ro:uid=1000,gid=0",
                dir.display()
            )]
        );
        assert_eq!(
            flag_values(&config, "--mount-socket"),
            [format!("{}/broker.sock:/tmp/broker.sock", dir.display())]
        );
        assert_eq!(
            flag_values(&config, "--expose-socket"),
            [format!(
                "/tmp/gateway.sock:{}/runtime/gateway.sock",
                dir.display()
            )]
        );
        assert_eq!(flag_values(&config, "--"), ["/app/gateway"]);
        assert!(
            flag_values(&job_config(&services, "dispatcher"), "--mount-socket")
                .contains(&format!("{}/broker.sock:/tmp/broker.sock", dir.display()).as_str())
        );
    }
}

#[test]
fn hosted_workers_forward_dispatcher_and_only_configured_gateways() {
    let lab = lab();
    let bundle = lab.path().join("bundle");
    inference_bundle(&bundle);
    for enabled in [true, false] {
        let home = tempfile::tempdir_in(lab.path()).unwrap();
        let root = home.path().join("cluster");
        fs::create_dir(&root).unwrap();
        if !enabled {
            fs::remove_file(bundle.join("inference.json")).unwrap();
        }
        Services::install(&root, &bundle, REPO, Some(worker_target()), &[]).unwrap();
        let services = Services::load(&root).unwrap().unwrap();
        let dir = &services.dir;
        let config = job_config(&services, "runtime");
        assert_eq!(config["command"], Worker::ssh());
        assert_eq!(
            config["args"].as_array().unwrap().last().unwrap(),
            "worker.local"
        );
        assert_eq!(
            flag_values(&config, "-L"),
            [format!(
                "{}/runtime/runtime.sock:/home/worker/plane/cluster/services/runtime/runtime.sock",
                dir.display()
            )]
        );
        let expected = format!(
            "/home/worker/plane/cluster/services/runtime/gateway.sock:{}/runtime/gateway.sock",
            dir.display()
        );
        let dispatcher = format!(
            "/home/worker/plane/cluster/services/dispatcher.sock:{}/dispatcher.sock",
            dir.display()
        );
        assert_eq!(
            flag_values(&config, "-R"),
            if enabled {
                vec![expected.as_str(), dispatcher.as_str()]
            } else {
                vec![dispatcher.as_str()]
            }
        );
        assert!(
            config["args"]
                .as_array()
                .unwrap()
                .contains(&json!("-oExitOnForwardFailure=yes"))
        );
        assert_eq!(dir.join("model.tar").exists(), enabled);
        assert_eq!(services.roles().contains(&"model"), enabled);
        assert!(!dir.join("ap-runtime").exists());
        let enrollment = Enrollment::load(dir, BROKER_HOST_KEY).unwrap();
        let bytes = serde_json::to_vec(&enrollment).unwrap();
        let wire = std::str::from_utf8(&bytes).unwrap();
        assert!(!wire.contains("upstream"));
        assert!(!wire.contains(PI_URL));
        if enabled {
            assert!(!wire.contains(&fs::read_to_string(dir.join(GATEWAY_TOKEN)).unwrap()));
        }
        let worker_root = home.path().join("worker");
        fs::create_dir(&worker_root).unwrap();
        let worker =
            Services::worker(&worker_root, &bundle, Enrollment::decode(&bytes).unwrap()).unwrap();
        assert_eq!(worker.roles(), ["runtime"]);
        assert!(!worker.dir.join("model.tar").exists());
        assert!(!worker.dir.join("inference.json").exists());
        assert!(!worker.dir.join(GATEWAY_TOKEN).exists());
    }
}

#[test]
fn inference_rejects_paths_incompatible_with_private_socket_forwarding() {
    let lab = lab();
    let bundle = lab.path().join("bundle");
    inference_bundle(&bundle);
    let parent = lab.path().join("cluster");
    let longest_home = 99 - parent.join("services/dispatcher.sock").as_os_str().len();
    let long = lab
        .path()
        .join("a".repeat(longest_home - 1))
        .join("cluster");
    let escaped = lab.path().join("back\\slash").join("cluster");
    for (root, reason) in [(&long, "model gateway socket"), (&escaped, "backslashes")] {
        fs::create_dir_all(root).unwrap();
        let error = Services::install(root, &bundle, REPO, Some(worker_target()), &[])
            .err()
            .unwrap();
        assert!(error.to_string().contains(reason), "{error:#}");
        assert!(!root.join("services").exists());
    }
}

#[test]
fn upgrade_harnesses_exchanges_the_installed_set_only_when_idle() {
    use std::os::unix::fs::MetadataExt;
    let lab = lab();
    let root = lab.path().join("cluster");
    let bundle = lab.path().join("bundle");
    let replacement = lab.path().join("replacement");
    put(
        &root,
        "agent.json",
        r#"{"ports":{"http":14646,"rpc":14647,"serf":14648}}"#,
    );
    put(&root, "token", &Uuid::nil().to_string());
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    controls(&bundle);
    runtime(&bundle);
    put(
        &bundle,
        "hosted.json",
        r#"{"pi":"fixture","claude":"fixture"}"#,
    );
    put(&bundle, "harnesses/claude.tar", "claude archive");
    let services = Services::install(&root, &bundle, REPO, None, &[]).unwrap();
    let appliance = Appliance::open(root).unwrap();
    let upgrade = |running| services.upgrade(&appliance, "harnesses", &replacement, running);
    let dir = services.dir.join("runtime/harnesses");
    let inode = || fs::metadata(&dir).unwrap().ino();
    let before = inode();
    let key = fs::read(dir.join("host.key")).unwrap();
    put(&replacement, GUEST, "new guest");
    put(&replacement, "harnesses/pi.tar", "new pi");
    put(&replacement, "harnesses/host.key", "not the host identity");
    assert!(
        upgrade(false)
            .unwrap_err()
            .to_string()
            .contains("claude.tar")
    );
    assert_eq!(inode(), before);
    put(&replacement, "harnesses/claude.tar", "new claude");
    assert!(
        upgrade(true)
            .unwrap_err()
            .to_string()
            .contains("stop the appliance")
    );
    let lock = File::create(services.dir.join("runtime/runtime.lock")).unwrap();
    lock.try_lock().unwrap();
    for role in ["harnesses", "runtime"] {
        let err = services
            .upgrade(&appliance, role, &replacement, false)
            .unwrap_err();
        assert!(err.to_string().contains("runtime lock"), "{err:#}");
    }
    drop(lock);
    put(&services.dir, "runtime/jobs/pending/claim", "active");
    assert!(
        upgrade(false)
            .unwrap_err()
            .to_string()
            .contains("unfinished work")
    );
    put(&services.dir, "runtime/jobs/pending/result", "finished");
    put(&dir, "boot/extra", "keep");
    assert!(
        upgrade(false)
            .unwrap_err()
            .to_string()
            .contains("unexpected entry")
    );
    assert_eq!(fs::read(dir.join("boot/extra")).unwrap(), b"keep");
    fs::remove_file(dir.join("boot/extra")).unwrap();
    assert_eq!(inode(), before);
    upgrade(false).unwrap();
    assert_ne!(inode(), before);
    assert_eq!(fs::read(dir.join("host.key")).unwrap(), key);
    assert_eq!(
        fs::read(dir.join("boot/ap-harness-guest")).unwrap(),
        b"new guest"
    );
    assert_eq!(fs::read(dir.join("pi.tar")).unwrap(), b"new pi");
    assert_eq!(fs::read(dir.join("claude.tar")).unwrap(), b"new claude");
    assert_eq!(mode(&dir.join("pi.tar")), 0o600);
    assert_eq!(mode(&dir.join("boot/ap-harness-guest")), 0o700);
}

#[test]
fn upgrade_model_replaces_only_the_archive_and_requires_inference_to_be_enabled() {
    let lab = lab();
    let bundle = lab.path().join("bundle");
    let replacement = lab.path().join("replacement");
    inference_bundle(&bundle);
    put(&replacement, "model.tar", "updated image");
    for enabled in [true, false] {
        let home = tempfile::tempdir_in(lab.path()).unwrap();
        let root = home.path().join("cluster");
        put(
            &root,
            "agent.json",
            r#"{"ports":{"http":14646,"rpc":14647,"serf":14648}}"#,
        );
        put(&root, "token", &Uuid::nil().to_string());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        if !enabled {
            fs::remove_file(bundle.join("inference.json")).unwrap();
        }
        let appliance = Appliance::open(root.clone()).unwrap();
        let services = Services::install(&root, &bundle, REPO, None, &[]).unwrap();
        let dir = &services.dir;
        let broker = settings(dir, "broker");
        if enabled {
            let token = fs::read(dir.join(GATEWAY_TOKEN)).unwrap();
            let config = job_config(&services, "model");
            assert!(
                services
                    .upgrade(&appliance, "model", lab.path(), false)
                    .is_err()
            );
            assert_eq!(
                fs::read_to_string(dir.join("model.tar")).unwrap(),
                "model image"
            );
            services
                .upgrade(&appliance, "model", &replacement, false)
                .unwrap();
            assert_eq!(
                fs::read_to_string(dir.join("model.tar")).unwrap(),
                "updated image"
            );
            assert_eq!(fs::read(dir.join(GATEWAY_TOKEN)).unwrap(), token);
            assert_eq!(job_config(&services, "model"), config);
        } else {
            assert!(
                services
                    .upgrade(&appliance, "model", &replacement, false)
                    .is_err()
            );
            assert!(!dir.join("model.tar").exists());
            assert!(!dir.join(GATEWAY_TOKEN).exists());
            assert!(flag_values(&job_config(&services, "broker"), "--allow-host").is_empty());
            assert!(broker.get("BROKER_GATEWAY_TOKEN").is_none());
        }
        assert_eq!(settings(dir, "broker"), broker);
    }
}

#[test]
fn model_readiness_checks_authenticated_and_unsigned_get_health() {
    use std::{
        io::{BufRead, BufReader, Write},
        os::unix::net::UnixListener,
    };

    let lab = lab();
    let bundle = lab.path().join("bundle");
    let root = lab.path().join("cluster");
    fs::create_dir(&root).unwrap();
    inference_bundle(&bundle);
    let services = Services::install(&root, &bundle, REPO, None, &[]).unwrap();
    for (statuses, success) in [
        (vec![204, 401], true),
        (vec![204, 204], false),
        (vec![200], false),
    ] {
        let socket = services.socket("model");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let gateway = fs::read_to_string(services.dir.join(GATEWAY_TOKEN)).unwrap();
        let server = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            for (i, status) in statuses.into_iter().enumerate() {
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(err)
                            if err.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(5))
                        }
                        Err(err) => panic!("gateway readiness request not received: {err}"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let lines: Vec<_> = BufReader::new(&mut stream)
                    .lines()
                    .map(|line| line.unwrap())
                    .take_while(|line| !line.is_empty())
                    .collect();
                assert_eq!(lines[0], "GET /health HTTP/1.1");
                assert_eq!(
                    lines.iter().find(|line| line.starts_with("authorization:")),
                    (i == 0)
                        .then(|| format!("authorization: Bearer {gateway}"))
                        .as_ref()
                );
                write!(
                    stream,
                    "HTTP/1.1 {status} Status\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
            }
        });
        let result = services.check("model", Duration::ZERO);
        server.join().unwrap();
        assert_eq!(result.is_ok(), success, "{result:?}");
        fs::remove_file(socket).unwrap();
    }
}
