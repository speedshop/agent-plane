use std::fs;
use std::process::Command;

fn ap_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ap")
}

#[test]
fn catalog_validate_accepts_canonical_template_format() {
    let dir = tempfile::tempdir().unwrap();
    let templates = dir.path().join("templates");
    fs::create_dir_all(&templates).unwrap();

    fs::write(
        dir.path().join("routes.yml"),
        r#"
claude-code:
  provider: claude-code
  inference_provider: anthropic
  billing: Claude Max subscription
  allowed_harnesses: [pi, claude]
  inference_policies: [usa-no-train, unrestricted]
chatgpt:
  provider: openai
  inference_provider: openai
  billing: ChatGPT Pro subscription
  allowed_harnesses: [pi, codex]
  inference_policies: [usa-no-train, unrestricted]
vercel:
  provider: vercel-ai-gateway
  inference_provider: vercel-ai-gateway
  billing: Vercel AI Gateway API key
  allowed_harnesses: [pi]
  inference_policies: [unrestricted]
"#,
    )
    .unwrap();

    fs::write(
        dir.path().join("models.yml"),
        r#"
models:
  - id: claude-opus-5-5
    route: claude-code
    harnesses: [pi, claude]
    thinking_levels: [low, medium, high]
    tags: [anthropic, usa-no-train]
  - id: gpt-6.3-astra
    route: chatgpt
    harnesses: [pi, codex]
    thinking_levels: [low, medium, high]
    tags: [openai, usa-no-train]
"#,
    )
    .unwrap();

    fs::write(
        dir.path().join("projects.yml"),
        r#"
default_template: acme-dev
projects:
  - name: acme/web-app
    compartment: acme
    inference_policy: usa-no-train
    repositories: [github.com/acme/web-app]
    default_template: acme-dev
"#,
    )
    .unwrap();

    fs::write(
        templates.join("acme-dev.yml"),
        r#"
name: acme-dev
scope: compartment-pinned
project: acme/web-app
compartment: acme
repositories: [github.com/acme/web-app]

harnesses: [pi, claude, codex]
inference:
  routes: [claude-code, chatgpt]
  default: {model: claude-opus-5-5, thinking: medium}
  models: ["*"]
  policy: usa-no-train

grants:
  sandbox:
    granted: {cpu: 2, memory: 4GiB, surfaces: [homelab]}
    requestable: {cpu: 16, memory: 32GiB, surfaces: [homelab]}
  env:
    GH_TOKEN:
      connection: acme-github
      repositories: [acme/web-app]
      permissions: {contents: write, pull_requests: write}
  mcp:
    sentry:
      connection: acme-sentry
      granted: [list_issues]
      requestable: [resolve_issue]
"#,
    )
    .unwrap();

    let output = Command::new(ap_bin())
        .args(["catalog", "validate", dir.path().to_str().unwrap()])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "expected success, stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("1 templates"), "unexpected stdout: {stdout}");
}

#[test]
fn catalog_validate_rejects_policy_mismatch_env_requestable_and_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let templates = dir.path().join("templates");
    fs::create_dir_all(&templates).unwrap();

    fs::write(
        dir.path().join("routes.yml"),
        r#"
vercel:
  provider: vercel-ai-gateway
  inference_policies: [unrestricted]
"#,
    )
    .unwrap();

    fs::write(
        templates.join("bad.yml"),
        r#"
name: bad
harnesses: [pi]
inference:
  routes: [vercel]
  default: {model: claude-opus-5-5, thinking: medium}
  models: ["*"]
  policy: usa-no-train
grants:
  env:
    GH_TOKEN:
      connection: acme-github
      requestable: [write]
"#,
    )
    .unwrap();

    let output = Command::new(ap_bin())
        .args(["catalog", "validate", dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("lacks it"), "expected policy error: {stderr}");
    assert!(
        stderr.contains("cannot declare requestable"),
        "expected env requestable error: {stderr}"
    );

    // Plaintext secret check
    fs::write(
        templates.join("bad.yml"),
        "name: leak\n# ghp_1234567890abcdefghij123456\n",
    )
    .unwrap();
    let output = Command::new(ap_bin())
        .args(["catalog", "validate", dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Secret pattern"),
        "expected secret error: {stderr}"
    );
}
