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
