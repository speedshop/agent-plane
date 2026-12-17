#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use std::fs;
use std::os::unix::fs::symlink;
use std::process::{Command, Stdio};
use std::io::Write;

fn ap_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ap")
}

fn write_base_catalog(dir: &std::path::Path) {
    fs::create_dir_all(dir.join("templates")).unwrap();
    fs::create_dir_all(dir.join("shared")).unwrap();
    fs::create_dir_all(dir.join("rules")).unwrap();

    fs::write(
        dir.join("routes.yml"),
        r#"
claude-sub:
  provider: claude-code
  inference_provider: anthropic
  tags: [subscription, usa-no-train]
  allowed_harnesses: [pi, claude]
  inference_policies: [usa-no-train, unrestricted]
openrouter:
  provider: openrouter
  inference_provider: openrouter
  tags: [api-key]
  allowed_harnesses: [pi]
  inference_policies: [unrestricted]
"#,
    )
    .unwrap();

    fs::write(
        dir.join("shared/sandbox-locked.yml"),
        r#"
granted:
  cpu: 2
  memory: 4GiB
  network: none
requestable:
  cpu: 8
  memory: 16GiB
"#,
    )
    .unwrap();

    fs::write(
        dir.join("shared/base-template.yml"),
        r#"
scope: reusable
harnesses: [pi, claude]
grants:
  inference:
    routes: [claude-sub]
    default: {model: claude-opus-5-5, thinking: medium}
    models: ["*"]
    policy: usa-no-train
  sandbox:
    $include: ./sandbox-locked.yml
"#,
    )
    .unwrap();
}

#[test]
fn catalog_check_resolves_includes_extends_and_passes_starlark_rules() {
    let dir = tempfile::tempdir().unwrap();
    write_base_catalog(dir.path());

    fs::write(
        dir.path().join("templates/dev.yml"),
        r#"
name: dev
extends: ../shared/base-template.yml
grants:
  sandbox:
    $include: ../shared/sandbox-locked.yml
    granted:
      cpu: 4
"#,
    )
    .unwrap();

    fs::write(
        dir.path().join("rules/guardrails.star"),
        r#"
def check_template(template, routes):
    sandbox = template.get("grants", {}).get("sandbox", {}).get("granted", {})
    if sandbox.get("network") == "public":
        fail("grants.sandbox.granted.network cannot be public")
    if sandbox.get("cpu", 0) > 8:
        fail("grants.sandbox.granted.cpu exceeds maximum 8")
    inf = template.get("grants", {}).get("inference", {})
    for r in inf.get("routes", []):
        route = routes.get(r, {})
        if "usa-no-train" not in route.get("tags", []):
            fail("route " + r + " lacks required usa-no-train tag")
"#,
    )
    .unwrap();

    let output = Command::new(ap_bin())
        .args(["catalog", "check", "--catalog", dir.path().to_str().unwrap()])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "expected pass, stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("OK: checked 1 template(s) against 1 rule(s)"), "stdout={stdout}");

    // Also verify --json output
    let json_out = Command::new(ap_bin())
        .args(["catalog", "check", "--catalog", dir.path().to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(json_out.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["templates_checked"], 1);
    assert_eq!(parsed["rules_loaded"], 1);
    assert_eq!(parsed["violations"].as_array().unwrap().len(), 0);
}

#[test]
fn catalog_check_fails_closed_with_rule_and_template_on_violation() {
    let dir = tempfile::tempdir().unwrap();
    write_base_catalog(dir.path());

    fs::write(
        dir.path().join("templates/risky.yml"),
        r#"
name: risky
extends: ../shared/base-template.yml
grants:
  sandbox:
    granted:
      cpu: 2
      memory: 4GiB
      network: public
"#,
    )
    .unwrap();

    fs::write(
        dir.path().join("rules/no_public_net.star"),
        r#"
def check_template(template, routes):
    net = template.get("grants", {}).get("sandbox", {}).get("granted", {}).get("network")
    if net == "public":
        fail("grants.sandbox.granted.network must not be public")
"#,
    )
    .unwrap();

    let output = Command::new(ap_bin())
        .args(["catalog", "check", "--catalog", dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("FAIL template \"risky\" violated rule \"no_public_net\""), "stderr={stderr}");
    assert!(stderr.contains("grants.sandbox.granted.network must not be public"), "stderr={stderr}");

    let json_out = Command::new(ap_bin())
        .args(["catalog", "check", "--catalog", dir.path().to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(!json_out.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(parsed["ok"], false);
    let violations = parsed["violations"].as_array().unwrap();
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0]["template"], "risky");
    assert_eq!(violations[0]["rule"], "no_public_net");
    assert_eq!(violations[0]["field"], "grants.sandbox.granted.network");
}

#[test]
fn catalog_check_rejects_cycles_path_escape_symlink_escape_and_io_in_starlark() {
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret.yml"), "network: public\n").unwrap();

    // 1. Cycle detection
    let dir_cycle = tempfile::tempdir().unwrap();
    write_base_catalog(dir_cycle.path());
    fs::write(dir_cycle.path().join("shared/a.yml"), "$include: ./b.yml\n").unwrap();
    fs::write(dir_cycle.path().join("shared/b.yml"), "$include: ./a.yml\n").unwrap();
    fs::write(
        dir_cycle.path().join("templates/cyclic.yml"),
        "name: cyclic\nextends: ../shared/base-template.yml\ngrants:\n  sandbox:\n    $include: ../shared/a.yml\n",
    )
    .unwrap();
    let out = Command::new(ap_bin())
        .args(["catalog", "check", dir_cycle.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Include cycle detected"), "stderr={stderr}");

    // 2. Path escape via ..
    let dir_escape = tempfile::tempdir().unwrap();
    write_base_catalog(dir_escape.path());
    fs::write(
        dir_escape.path().join("templates/escape.yml"),
        "name: escape\nextends: ../../../../etc/hosts\n",
    )
    .unwrap();
    let out = Command::new(ap_bin())
        .args(["catalog", "check", dir_escape.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("escapes catalog root"), "stderr={stderr}");

    // 3. Symlink escape outside catalog root
    let dir_sym = tempfile::tempdir().unwrap();
    write_base_catalog(dir_sym.path());
    symlink(
        outside.path().join("secret.yml"),
        dir_sym.path().join("shared/evil-link.yml"),
    )
    .unwrap();
    fs::write(
        dir_sym.path().join("templates/sym.yml"),
        "name: sym\nextends: ../shared/base-template.yml\ngrants:\n  sandbox:\n    $include: ../shared/evil-link.yml\n",
    )
    .unwrap();
    let out = Command::new(ap_bin())
        .args(["catalog", "check", dir_sym.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("escapes catalog root"), "stderr={stderr}");

    // 4. Zero-I/O Starlark sandbox rejects open() and import
    let dir_io = tempfile::tempdir().unwrap();
    write_base_catalog(dir_io.path());
    fs::write(
        dir_io.path().join("templates/ok.yml"),
        "name: ok\nextends: ../shared/base-template.yml\n",
    )
    .unwrap();
    fs::write(
        dir_io.path().join("rules/evil.star"),
        "def check_template(template, routes):\n    open('/etc/passwd')\n",
    )
    .unwrap();
    let out = Command::new(ap_bin())
        .args(["catalog", "check", dir_io.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("forbidden in hermetic Starlark sandbox"), "stderr={stderr}");
}

#[test]
fn policy_eval_starlark_supports_check_template_and_filter_models() {
    let req = serde_json::json!({
        "mode": "filter_models",
        "rules": [{
            "name": "no_legacy",
            "source": "def filter_models(models, context):\n    return [m for m in models if 'legacy' not in m.get('tags', []) and m.get('id', '').startswith('claude-')]\n"
        }],
        "models": [
            {"id": "claude-opus-5-5", "tags": ["anthropic", "usa-no-train"]},
            {"id": "claude-old", "tags": ["legacy"]},
            {"id": "gpt-6", "tags": ["openai"]}
        ],
        "context": {"template": "dev"}
    });

    let mut child = Command::new(ap_bin())
        .args(["policy", "eval-starlark"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(serde_json::to_string(&req).unwrap().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    let models = parsed["models"].as_array().unwrap();
    assert_eq!(models.len(), 1);
    assert_eq!(models[0]["id"], "claude-opus-5-5");
}
