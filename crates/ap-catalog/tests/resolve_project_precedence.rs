#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use serde_json::{Value as JsonValue, json};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

fn call_stdio(requests: &[JsonValue]) -> Vec<JsonValue> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ap-catalog"))
        .arg("serve-stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn ap-catalog serve-stdio");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut responses = Vec::new();
    for req in requests {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        responses.push(serde_json::from_str(&line).unwrap());
    }
    drop(stdin);
    let _ = child.wait();
    responses
}

#[test]
fn resolve_project_prefers_exact_name_and_sole_repo_over_alphabetical_secondary_repo() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("templates")).unwrap();
    std::fs::write(
        root.join("routes.yml"),
        r#"
anthropic:
  provider: anthropic
  billing: api_key
  priority: 10
  inference_policies: [usa-no-train, unrestricted]
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("templates/adquick.yml"),
        r#"
name: adquick
scope: compartment-pinned
compartment: adquick
harnesses: [pi, claude]
grants:
  inference:
    policy: usa-no-train
    default: claude-opus-5-5
    models: [claude-opus-5-5]
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("templates/speedshop.yml"),
        r#"
name: speedshop
scope: compartment-pinned
compartment: speedshop
harnesses: [pi, claude]
grants:
  inference:
    policy: usa-no-train
    default: claude-opus-5-5
    models: [claude-opus-5-5]
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("projects.yml"),
        r#"
projects:
  - name: adquick
    compartment: adquick
    default_template: adquick
    repositories:
      - adquick/adquick
      - speedshop/client_notes
  - name: speedshop/client_notes
    compartment: speedshop
    default_template: speedshop
    repositories:
      - speedshop/client_notes
"#,
    )
    .unwrap();

    let load_resps = call_stdio(&[json!({
        "op": "load",
        "params": { "path": root.to_str().unwrap(), "revision": "HEAD" }
    })]);
    let load_resp = &load_resps[0];
    assert_eq!(load_resp["ok"], json!(true), "load failed: {load_resp}");
    let snapshot = load_resp["result"].clone();

    let resolve_resps = call_stdio(&[json!({
        "op": "resolve_project",
        "params": {
            "snapshot": snapshot,
            "repository": "speedshop/client_notes",
            "visibility": "private"
        }
    })]);
    let resp = &resolve_resps[0];
    assert_eq!(resp["ok"], json!(true), "resolve failed: {resp}");
    assert_eq!(resp["result"]["name"], json!("speedshop/client_notes"));
    assert_eq!(resp["result"]["compartment"], json!("speedshop"));
    assert_eq!(resp["result"]["template"]["name"], json!("speedshop"));
}

#[test]
fn grants_share_transcript_requires_boolean_and_preserves_true() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("templates")).unwrap();
    std::fs::write(
        root.join("routes.yml"),
        r#"
anthropic:
  provider: anthropic
  billing: api_key
  priority: 10
  inference_policies: [unrestricted]
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("projects.yml"),
        "projects: []\n",
    )
    .unwrap();
    std::fs::write(
        root.join("templates/bad.yml"),
        r#"
name: bad
scope: reusable
harnesses: [pi]
grants:
  share_transcript: "yes"
  inference:
    policy: unrestricted
    default: claude-opus-5-5
    models: [claude-opus-5-5]
"#,
    )
    .unwrap();

    let bad_resp = &call_stdio(&[json!({
        "op": "load",
        "params": { "path": root.to_str().unwrap(), "revision": "HEAD" }
    })])[0];
    assert_eq!(bad_resp["ok"], json!(false));
    assert!(
        bad_resp["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("grants.share_transcript must be a boolean"),
        "unexpected error: {bad_resp}"
    );

    std::fs::write(
        root.join("projects.yml"),
        "projects: []\n",
    )
    .unwrap();
    std::fs::write(
        root.join("templates/bad.yml"),
        r#"
name: bad
scope: reusable
harnesses: [pi]
grants:
  share_transcript: true
  inference:
    policy: unrestricted
    default: claude-opus-5-5
    models: [claude-opus-5-5]
"#,
    )
    .unwrap();

    let ok_resp = &call_stdio(&[json!({
        "op": "load",
        "params": { "path": root.to_str().unwrap(), "revision": "HEAD" }
    })])[0];
    assert_eq!(ok_resp["ok"], json!(true), "load failed: {ok_resp}");
    assert_eq!(
        ok_resp["result"]["templates"]["bad"]["grants"]["share_transcript"],
        json!(true)
    );
}

#[test]
fn template_setup_script_resolves_for_rule_matched_and_falls_back_for_declared_projects() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("templates")).unwrap();
    std::fs::write(
        root.join("routes.yml"),
        r#"
anthropic:
  provider: anthropic
  billing: api_key
  priority: 10
  inference_policies: [unrestricted]
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("templates/github.yml"),
        r#"
name: github
scope: reusable
harnesses: [pi]
setup: |
  #!/bin/sh
  echo template-setup
grants:
  inference:
    policy: unrestricted
    default: claude-opus-5-5
    models: [claude-opus-5-5]
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("projects.yml"),
        r#"
projects:
  - name: acme/custom
    compartment: personal
    default_template: github
    repositories: [acme/custom]
    setup: |
      #!/bin/sh
      echo project-setup
  - name: acme/inherited
    compartment: personal
    default_template: github
    repositories: [acme/inherited]
project_rules:
  - owner: nateberkopec
    compartment: personal
    inference_policy: unrestricted
    default_template: github
"#,
    )
    .unwrap();

    let load_resp = &call_stdio(&[json!({
        "op": "load",
        "params": { "path": root.to_str().unwrap(), "revision": "HEAD" }
    })])[0];
    assert_eq!(load_resp["ok"], json!(true), "load failed: {load_resp}");
    let snapshot = load_resp["result"].clone();

    // 1. Rule-matched repository inherits template setup_script
    let rule_resp = &call_stdio(&[json!({
        "op": "resolve_project",
        "params": {
            "snapshot": snapshot,
            "repository": "nateberkopec/rack-proof",
            "visibility": "public"
        }
    })])[0];
    assert_eq!(rule_resp["ok"], json!(true), "rule resolve failed: {rule_resp}");
    assert!(
        rule_resp["result"]["setup_script"]
            .as_str()
            .unwrap_or("")
            .contains("template-setup"),
        "expected rule-matched repo to inherit template setup_script, got: {rule_resp}"
    );

    // 2. Declared project without setup inherits template setup_script
    let inherited_resp = &call_stdio(&[json!({
        "op": "resolve_project",
        "params": {
            "snapshot": snapshot,
            "repository": "acme/inherited",
            "visibility": "public"
        }
    })])[0];
    assert_eq!(inherited_resp["ok"], json!(true));
    assert!(
        inherited_resp["result"]["setup_script"]
            .as_str()
            .unwrap_or("")
            .contains("template-setup"),
        "expected declared project without setup to inherit template setup_script, got: {inherited_resp}"
    );

    // 3. Declared project with its own setup overrides template setup_script
    let custom_resp = &call_stdio(&[json!({
        "op": "resolve_project",
        "params": {
            "snapshot": snapshot,
            "repository": "acme/custom",
            "visibility": "public"
        }
    })])[0];
    assert_eq!(custom_resp["ok"], json!(true));
    assert!(
        custom_resp["result"]["setup_script"]
            .as_str()
            .unwrap_or("")
            .contains("project-setup"),
        "expected declared project setup to override template setup, got: {custom_resp}"
    );
}
