#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use serde_json::{Value as JsonValue, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_ap-catalog")
}

struct StdioClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl StdioClient {
    fn spawn() -> Self {
        let mut child = Command::new(bin_path())
            .arg("serve-stdio")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn ap-catalog serve-stdio");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn call(&mut self, op: &str, params: JsonValue) -> JsonValue {
        let req = json!({ "op": op, "params": params });
        writeln!(self.stdin, "{req}").expect("write request");
        self.stdin.flush().expect("flush request");
        let mut line = String::new();
        self.stdout.read_line(&mut line).expect("read response");
        serde_json::from_str(&line).expect("parse response JSON")
    }
}

impl Drop for StdioClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn conformance_fixtures_pass_over_blackbox_stdio() {
    let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/template_catalog/fixtures/conformance.json");
    let raw = fs::read_to_string(&fixture_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", fixture_path.display()));
    let suite: JsonValue = serde_json::from_str(&raw).expect("valid fixture json");
    let cases = suite["cases"].as_array().expect("cases array");

    let mut client = StdioClient::spawn();

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let op = case["op"].as_str().unwrap();

        let tmp = tempfile::tempdir().unwrap();
        if let Some(files) = case.get("files").and_then(JsonValue::as_object) {
            for (rel, content) in files {
                let target = tmp.path().join(rel);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).unwrap();
                }
                fs::write(&target, content.as_str().unwrap()).unwrap();
            }
        }

        let resp = match op {
            "inspect" => client.call("inspect", json!({ "dir": tmp.path().to_str().unwrap() })),
            "load" => client.call(
                "load",
                json!({ "path": tmp.path().to_str().unwrap(), "revision": "v1" }),
            ),
            "load_and_resolve" => {
                let loaded = client.call(
                    "load",
                    json!({ "path": tmp.path().to_str().unwrap(), "revision": "v1" }),
                );
                assert_eq!(loaded["ok"], true, "case {name}: load failed: {loaded}");
                let mut params = case["resolve_params"].clone();
                params
                    .as_object_mut()
                    .unwrap()
                    .insert("snapshot".to_owned(), loaded["result"].clone());
                client.call("resolve_project", params)
            }
            _ => client.call(op, case["params"].clone()),
        };

        let expect_ok = case["expect_ok"].as_bool().unwrap();
        assert_eq!(
            resp["ok"].as_bool(),
            Some(expect_ok),
            "case {name}: unexpected ok in {resp}"
        );

        if let Some(expected_result) = case.get("expect_result") {
            assert_eq!(
                &resp["result"], expected_result,
                "case {name}: result mismatch"
            );
        }
        if let Some(expected_kind) = case.get("expect_error_kind").and_then(JsonValue::as_str) {
            assert_eq!(
                resp["error"]["kind"].as_str(),
                Some(expected_kind),
                "case {name}: error kind mismatch in {resp}"
            );
        }
        if let Some(fields) = case.get("expect_fields").and_then(JsonValue::as_object) {
            for (k, v) in fields {
                assert_eq!(
                    &resp["result"][k], v,
                    "case {name}: field {k} mismatch in {resp}"
                );
            }
        }
        if let Some(substrings) = case
            .get("expect_error_substrings")
            .and_then(JsonValue::as_array)
        {
            let errs: Vec<&str> = resp["result"]["errors"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(JsonValue::as_str)
                .collect();
            let joined = errs.join("\n");
            for sub in substrings {
                let needle = sub.as_str().unwrap();
                assert!(
                    joined.contains(needle),
                    "case {name}: expected {needle:?} in {joined:?}"
                );
            }
        }
        if let Some(expected_resolved) = case.get("expect_resolved").and_then(JsonValue::as_object)
        {
            for (k, v) in expected_resolved {
                assert_eq!(
                    &resp["result"][k], v,
                    "case {name}: resolved.{k} mismatch in {resp}"
                );
            }
        }
    }
}

#[test]
fn template_and_project_files_validate_and_reject_escapes() {
    let mut client = StdioClient::spawn();
    let tmp = tempfile::tempdir().unwrap();
    let write = |rel: &str, body: &str| {
        let p = tmp.path().join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
    };

    write(
        "routes.yml",
        "openai:\n  provider: openai\n  inference_provider: openai\n  auth_mode: api_key\n  allowed_harnesses: [pi]\n  inference_policies: [unrestricted]\n",
    );
    write("templates/dev/custom.mjs", "export default function() {}\n");
    write(
        "templates/dev/files/extensions/auto.mjs",
        "export default function() {}\n",
    );
    write(
        "templates/dev.yml",
        "name: dev\nscope: reusable\nharnesses: [pi]\nfiles:\n  extensions/custom.mjs: templates/dev/custom.mjs\ngrants:\n  inference:\n    policy: unrestricted\n    routes: [openai]\n    models: [gpt-6.3-astra]\n    default:\n      model: gpt-6.3-astra\n",
    );
    write(
        "projects/app/project.yml",
        "name: app\ncompartment: personal\ninference_policy: unrestricted\ndefault_template: dev\nfiles:\n  extra/note.txt: projects/app/note.txt\n",
    );
    write("projects/app/note.txt", "hello\n");
    write("projects/app/files/extensions/proj.mjs", "export default function() {}\n");

    let inspect = client.call("inspect", json!({ "dir": tmp.path().to_str().unwrap() }));
    assert_eq!(inspect["ok"], true, "inspect failed: {inspect}");
    assert_eq!(inspect["result"]["ok"], true, "inspect errors: {inspect}");

    let loaded = client.call(
        "load",
        json!({ "path": tmp.path().to_str().unwrap(), "revision": "v1" }),
    );
    assert_eq!(loaded["ok"], true, "load failed: {loaded}");
    assert_eq!(
        loaded["result"]["templates"]["dev"]["files"]["extensions/custom.mjs"],
        "templates/dev/custom.mjs"
    );
    assert_eq!(
        loaded["result"]["projects"]["app"]["files"]["extra/note.txt"],
        "projects/app/note.txt"
    );

    write(
        "templates/dev.yml",
        "name: dev\nscope: reusable\nharnesses: [pi]\nfiles:\n  ../escape.mjs: templates/dev/custom.mjs\n  extensions/bad.mjs: ../../etc/passwd\ngrants:\n  inference:\n    policy: unrestricted\n    routes: [openai]\n    models: [gpt-6.3-astra]\n    default:\n      model: gpt-6.3-astra\n",
    );
    let bad_inspect = client.call("inspect", json!({ "dir": tmp.path().to_str().unwrap() }));
    assert_eq!(bad_inspect["result"]["ok"], false, "expected inspect failure: {bad_inspect}");
    let errs = bad_inspect["result"]["errors"].to_string();
    assert!(errs.contains("destination path is invalid"), "errors: {errs}");
    assert!(errs.contains("escapes catalog root"), "errors: {errs}");

    let bad_load = client.call(
        "load",
        json!({ "path": tmp.path().to_str().unwrap(), "revision": "v1" }),
    );
    assert_eq!(bad_load["ok"], false, "expected load failure: {bad_load}");
}

#[test]
fn inspect_rejects_connection_slugs_invalid_for_broker() {
    let mut client = StdioClient::spawn();
    let tmp = tempfile::tempdir().unwrap();
    let write = |rel: &str, content: &str| {
        let p = tmp.path().join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
    };

    write(
        "routes.yml",
        "openai:\n  inference_provider: openai\n  billing: api_key\n  inference_policies: [unrestricted]\n  priority: 10\n",
    );
    write(
        "templates/bad.yml",
        "name: bad\nscope: reusable\nharnesses: [pi]\ngrants:\n  inference:\n    policy: unrestricted\n    routes: [openai]\n    models: [gpt-6.3-astra]\n    default:\n      model: gpt-6.3-astra\n  env:\n    GH_TOKEN:\n      connection: procurement_express-github\n      repositories: [rubberstamp/po-app]\n  mcp:\n    heroku:\n      connection: procurement_express-heroku\n      granted: [\"*\"]\n    sentry:\n      connection: bad--slug-\n      granted: [\"*\"]\n",
    );

    let inspect = client.call("inspect", json!({ "dir": tmp.path().to_str().unwrap() }));
    assert_eq!(inspect["ok"], true, "inspect rpc failed: {inspect}");
    assert_eq!(
        inspect["result"]["ok"], false,
        "expected inspect to reject underscore and malformed connection slugs: {inspect}"
    );
    let errs = inspect["result"]["errors"].to_string();
    assert!(errs.contains("procurement_express-github"), "errors: {errs}");
    assert!(errs.contains("procurement_express-heroku"), "errors: {errs}");
    assert!(errs.contains("bad--slug-"), "errors: {errs}");
}

#[test]
fn mcp_grant_exposure_validates_and_normalizes_direct_opt_out() {
    let mut client = StdioClient::spawn();
    let tmp = tempfile::tempdir().unwrap();
    let write = |rel: &str, content: &str| {
        let p = tmp.path().join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
    };

    write(
        "routes.yml",
        "openai:\n  inference_provider: openai\n  billing: api_key\n  inference_policies: [unrestricted]\n  priority: 10\n",
    );
    write(
        "projects.yml",
        "demo:\n  compartment: lab\n  default_template: good\n  repositories: [acme/demo]\n",
    );
    write(
        "templates/good.yml",
        "name: good\nscope: reusable\nharnesses: [pi]\ngrants:\n  inference:\n    policy: unrestricted\n    routes: [openai]\n    models: [gpt-6.3-astra]\n    default:\n      model: gpt-6.3-astra\n  mcp:\n    sentry:\n      connection: acme-sentry\n      granted: [\"*\"]\n      exposure: direct\n    linear:\n      connection: acme-linear\n      granted: [\"*\"]\n      direct: true\n    github:\n      connection: acme-github\n      granted: [\"*\"]\n      exposure: progressive\n",
    );

    let load = client.call(
        "load",
        json!({ "path": tmp.path().to_str().unwrap(), "revision": "v1" }),
    );
    assert_eq!(load["ok"], true, "expected valid exposure config to load: {load}");
    let grants = &load["result"]["templates"]["good"]["grants"]["mcp"];
    assert_eq!(grants["sentry"]["exposure"], "direct");
    assert_eq!(grants["linear"]["exposure"], "direct");
    assert_eq!(grants["github"]["exposure"], "progressive");

    let bad_tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(bad_tmp.path().join("templates")).unwrap();
    fs::write(
        bad_tmp.path().join("routes.yml"),
        "openai:\n  inference_provider: openai\n  billing: api_key\n  inference_policies: [unrestricted]\n  priority: 10\n",
    )
    .unwrap();
    fs::write(
        bad_tmp.path().join("projects.yml"),
        "demo:\n  compartment: lab\n  default_template: bad\n  repositories: [acme/demo]\n",
    )
    .unwrap();
    fs::write(
        bad_tmp.path().join("templates/bad.yml"),
        "name: bad\nscope: reusable\nharnesses: [pi]\ngrants:\n  inference:\n    policy: unrestricted\n    routes: [openai]\n    models: [gpt-6.3-astra]\n    default:\n      model: gpt-6.3-astra\n  mcp:\n    sentry:\n      connection: acme-sentry\n      granted: [\"*\"]\n      exposure: invalid-mode\n",
    )
    .unwrap();

    let bad_load = client.call(
        "load",
        json!({ "path": bad_tmp.path().to_str().unwrap(), "revision": "v1" }),
    );
    assert_eq!(bad_load["ok"], false, "expected invalid exposure to fail load: {bad_load}");

    let inspect = client.call("inspect", json!({ "dir": bad_tmp.path().to_str().unwrap() }));
    assert_eq!(inspect["ok"], true);
    assert_eq!(inspect["result"]["ok"], false, "expected inspect to reject invalid exposure: {inspect}");
}

#[test]
fn mcp_grant_upstream_headers_validates_and_rejects_disallowed_or_malformed_headers() {
    let mut client = StdioClient::spawn();
    let tmp = tempfile::tempdir().unwrap();
    let write = |dir: &Path, rel: &str, content: &str| {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
    };

    write(
        tmp.path(),
        "routes.yml",
        "openai:\n  inference_provider: openai\n  billing: api_key\n  inference_policies: [unrestricted]\n  priority: 10\n",
    );
    write(
        tmp.path(),
        "projects.yml",
        "demo:\n  compartment: lab\n  default_template: good\n  repositories: [acme/demo]\n",
    );
    write(
        tmp.path(),
        "templates/good.yml",
        "name: good\nscope: reusable\nharnesses: [pi]\ngrants:\n  inference:\n    policy: unrestricted\n    routes: [openai]\n    models: [gpt-6.3-astra]\n    default:\n      model: gpt-6.3-astra\n  mcp:\n    datadog:\n      connection: acme-datadog\n      upstream_url: https://mcp.datadoghq.com/api/unstable/mcp-server/mcp\n      upstream_headers:\n        X-Datadog-MCP-Toolsets: all\n      granted: [\"*\"]\n",
    );

    let inspect = client.call("inspect", json!({ "dir": tmp.path().to_str().unwrap() }));
    assert_eq!(inspect["ok"], true, "inspect rpc failed: {inspect}");
    assert_eq!(inspect["result"]["ok"], true, "expected valid upstream_headers to pass inspect: {inspect}");

    let load = client.call(
        "load",
        json!({ "path": tmp.path().to_str().unwrap(), "revision": "v1" }),
    );
    assert_eq!(load["ok"], true, "expected valid upstream_headers to load: {load}");
    assert_eq!(
        load["result"]["templates"]["good"]["grants"]["mcp"]["datadog"]["upstream_headers"]["X-Datadog-MCP-Toolsets"],
        "all"
    );

    let bad_cases = [
        ("Authorization: Bearer leaked", "Authorization"),
        ("Cookie: session=abc", "Cookie"),
        ("Host: evil.example", "Host"),
        ("Proxy-Authorization: Basic abc", "Proxy-Authorization"),
        ("Bad Header: ok", "Bad Header"),
        ("X-Empty: \"\"", "X-Empty"),
        ("X-Crlf: \"ok\\r\\nInjected: yes\"", "X-Crlf"),
    ];

    for (header_yaml, label) in bad_cases {
        let bad_tmp = tempfile::tempdir().unwrap();
        write(
            bad_tmp.path(),
            "routes.yml",
            "openai:\n  inference_provider: openai\n  billing: api_key\n  inference_policies: [unrestricted]\n  priority: 10\n",
        );
        write(
            bad_tmp.path(),
            "projects.yml",
            "demo:\n  compartment: lab\n  default_template: bad\n  repositories: [acme/demo]\n",
        );
        write(
            bad_tmp.path(),
            "templates/bad.yml",
            &format!(
                "name: bad\nscope: reusable\nharnesses: [pi]\ngrants:\n  inference:\n    policy: unrestricted\n    routes: [openai]\n    models: [gpt-6.3-astra]\n    default:\n      model: gpt-6.3-astra\n  mcp:\n    datadog:\n      connection: acme-datadog\n      upstream_headers:\n        {header_yaml}\n      granted: [\"*\"]\n"
            ),
        );

        let bad_inspect = client.call("inspect", json!({ "dir": bad_tmp.path().to_str().unwrap() }));
        assert_eq!(bad_inspect["ok"], true);
        assert_eq!(
            bad_inspect["result"]["ok"], false,
            "expected inspect to reject upstream_headers case {label}: {bad_inspect}"
        );

        let bad_load = client.call(
            "load",
            json!({ "path": bad_tmp.path().to_str().unwrap(), "revision": "v1" }),
        );
        assert_eq!(
            bad_load["ok"], false,
            "expected load to reject upstream_headers case {label}: {bad_load}"
        );
    }

    let non_map_tmp = tempfile::tempdir().unwrap();
    write(
        non_map_tmp.path(),
        "routes.yml",
        "openai:\n  inference_provider: openai\n  billing: api_key\n  inference_policies: [unrestricted]\n  priority: 10\n",
    );
    write(
        non_map_tmp.path(),
        "projects.yml",
        "demo:\n  compartment: lab\n  default_template: bad\n  repositories: [acme/demo]\n",
    );
    write(
        non_map_tmp.path(),
        "templates/bad.yml",
        "name: bad\nscope: reusable\nharnesses: [pi]\ngrants:\n  inference:\n    policy: unrestricted\n    routes: [openai]\n    models: [gpt-6.3-astra]\n    default:\n      model: gpt-6.3-astra\n  mcp:\n    datadog:\n      connection: acme-datadog\n      upstream_headers: [not-a-map]\n      granted: [\"*\"]\n",
    );
    let non_map_inspect = client.call("inspect", json!({ "dir": non_map_tmp.path().to_str().unwrap() }));
    assert_eq!(non_map_inspect["result"]["ok"], false, "expected inspect to reject non-mapping upstream_headers: {non_map_inspect}");
    let non_map_load = client.call(
        "load",
        json!({ "path": non_map_tmp.path().to_str().unwrap(), "revision": "v1" }),
    );
    assert_eq!(non_map_load["ok"], false, "expected load to reject non-mapping upstream_headers: {non_map_load}");
}
