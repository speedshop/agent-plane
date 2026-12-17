#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use std::fs;
use std::path::Path;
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

#[test]
fn catalog_check_supports_project_folder_layout_and_inline_templates_without_models_or_projects_yml() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("shared")).unwrap();
    fs::create_dir_all(dir.path().join("templates")).unwrap();
    fs::create_dir_all(dir.path().join("projects/cookpad")).unwrap();
    fs::create_dir_all(dir.path().join("rules")).unwrap();

    fs::write(
        dir.path().join("routes.yml"),
        r#"openai:
  provider: openai
  tags: [openai, usa-no-train]
  allowed_harnesses: [pi, codex]
  inference_policies: [usa-no-train, unrestricted]
"#,
    )
    .unwrap();

    fs::write(
        dir.path().join("shared/inf.yml"),
        r#"routes: [openai]
default:
  model: gpt-6.3-astra
models: ["*"]
policy: usa-no-train
"#,
    )
    .unwrap();

    fs::write(
        dir.path().join("templates/github.yml"),
        r#"name: github
scope: reusable
harnesses: [pi, codex]
grants:
  inference:
    routes: [openai]
    default:
      model: gpt-6.3-astra
    models: ["*"]
    policy: unrestricted
  sandbox:
    granted:
      network: public
      cpu: 1
"#,
    )
    .unwrap();

    fs::write(
        dir.path().join("repo_rules.yml"),
        r#"default_template: github
rules:
  - owner: "*"
    visibility: public
    compartment: oss
    default_template: github
"#,
    )
    .unwrap();

    fs::write(
        dir.path().join("projects/cookpad/project.yml"),
        r#"name: cookpad/global-web
compartment: cookpad
repositories:
  - https://github.com/cookpad/global-web.git
template:
  harnesses: [pi]
  grants:
    inference:
      "$include": "../../shared/inf.yml"
    sandbox:
      granted:
        network: public
        cpu: 2
"#,
    )
    .unwrap();

    fs::write(
        dir.path().join("projects/cookpad/setup"),
        "#!/usr/bin/env bash\necho ok\n",
    )
    .unwrap();

    fs::write(
        dir.path().join("rules/guard.star"),
        r#"def check_template(template, routes):
    cpu = template.get("grants", {}).get("sandbox", {}).get("granted", {}).get("cpu", 0)
    if cpu > 4:
        fail("cpu too high")
"#,
    )
    .unwrap();

    let out = Command::new(ap_bin())
        .args(["catalog", "check", dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "expected folder catalog check to succeed; stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("checked 2 template(s) against 1 rule(s)"),
        "stdout={stdout}"
    );

    // Now violate Starlark rule on inline project template and verify it fails closed
    fs::write(
        dir.path().join("projects/cookpad/project.yml"),
        r#"name: cookpad/global-web
compartment: cookpad
template:
  harnesses: [pi]
  grants:
    inference:
      "$include": "../../shared/inf.yml"
    sandbox:
      granted:
        network: public
        cpu: 9
"#,
    )
    .unwrap();

    let fail_out = Command::new(ap_bin())
        .args(["catalog", "check", dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !fail_out.status.success(),
        "expected Starlark policy violation on inline project template"
    );
    let fail_stderr = String::from_utf8_lossy(&fail_out.stderr);
    assert!(
        fail_stderr.contains("cpu too high"),
        "expected Starlark message, got: {fail_stderr}"
    );
}

struct MarkdownYamlBlock {
    heading_stack: Vec<(String, String)>, // (raw_title, github_slug)
    body: String,
}

fn github_heading_slug(title: &str) -> String {
    let mut slug = String::new();
    for ch in title.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            slug.push(ch.to_ascii_lowercase());
        } else if ch == ' ' {
            slug.push('-');
        }
    }
    slug
}

fn parse_atx_heading(line: &str) -> Option<(usize, String)> {
    let trimmed = line.trim_start();
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = &trimmed[hashes..];
    if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let title = rest.trim().trim_end_matches('#').trim();
    if title.is_empty() {
        return None;
    }
    Some((hashes, title.to_owned()))
}

fn parse_fence_open(line: &str) -> Option<(usize, char, usize, String)> {
    let indent = line.bytes().take_while(|&b| b == b' ').count();
    let rest = &line[indent..];
    let fence_char = rest.chars().next()?;
    if fence_char != '`' && fence_char != '~' {
        return None;
    }
    let fence_len = rest.bytes().take_while(|&b| b == fence_char as u8).count();
    if fence_len < 3 {
        return None;
    }
    let info = rest[fence_len..].trim();
    // CommonMark: backtick info strings cannot contain backticks.
    if fence_char == '`' && info.contains('`') {
        return None;
    }
    let lang = info
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    Some((indent, fence_char, fence_len, lang))
}

fn is_fence_close(line: &str, fence_char: char, fence_len: usize) -> bool {
    let trimmed = line.trim_start();
    let count = trimmed
        .bytes()
        .take_while(|&b| b == fence_char as u8)
        .count();
    count >= fence_len && trimmed[count..].trim().is_empty()
}

fn extract_yaml_blocks(markdown: &str) -> Vec<MarkdownYamlBlock> {
    let mut heading_stack: Vec<(usize, String, String)> = Vec::new();
    let mut blocks = Vec::new();
    let mut in_fence: Option<(usize, char, usize, String, Vec<String>)> = None;

    for line in markdown.lines() {
        if let Some((indent, fence_char, fence_len, lang, mut lines)) = in_fence.take() {
            if is_fence_close(line, fence_char, fence_len) {
                if lang == "yaml" || lang == "yml" {
                    blocks.push(MarkdownYamlBlock {
                        heading_stack: heading_stack
                            .iter()
                            .map(|(_, t, s)| (t.clone(), s.clone()))
                            .collect(),
                        body: lines.join("\n") + "\n",
                    });
                }
            } else {
                let stripped = if indent > 0 {
                    let leading_spaces = line.bytes().take_while(|&b| b == b' ').count();
                    &line[leading_spaces.min(indent)..]
                } else {
                    line
                };
                lines.push(stripped.to_owned());
                in_fence = Some((indent, fence_char, fence_len, lang, lines));
            }
            continue;
        }

        if let Some((indent, fence_char, fence_len, lang)) = parse_fence_open(line) {
            in_fence = Some((indent, fence_char, fence_len, lang, Vec::new()));
            continue;
        }

        if let Some((level, title)) = parse_atx_heading(line) {
            while heading_stack.last().is_some_and(|(l, _, _)| *l >= level) {
                heading_stack.pop();
            }
            let slug = github_heading_slug(&title);
            heading_stack.push((level, title, slug));
        }
    }

    blocks
}

fn find_readme_template_blocks(markdown: &str) -> Vec<String> {
    let yaml_blocks = extract_yaml_blocks(markdown);

    let mut matched: Vec<&MarkdownYamlBlock> = yaml_blocks
        .iter()
        .filter(|b| {
            b.heading_stack
                .iter()
                .any(|(_, slug)| slug == "templates-deploy-an-agent-with-one-file")
        })
        .collect();

    // Resilient fallback if the Templates heading is renamed.
    if matched.is_empty() {
        matched = yaml_blocks
            .iter()
            .filter(|b| {
                b.heading_stack
                    .iter()
                    .any(|(title, _)| title.to_ascii_lowercase().contains("template"))
            })
            .collect();
    }

    if matched.len() > 1 {
        let template_like: Vec<&MarkdownYamlBlock> = matched
            .iter()
            .copied()
            .filter(|b| {
                b.body.lines().any(|l| {
                    let t = l.trim_start();
                    t.starts_with("name:") || t.starts_with("harnesses:") || t.starts_with("grants:")
                })
            })
            .collect();
        if !template_like.is_empty() {
            matched = template_like;
        }
    }

    matched.into_iter().map(|b| b.body.clone()).collect()
}

#[test]
fn readme_template_validates_with_ap_catalog_linter() {
    let readme_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../README.md");
    let readme = fs::read_to_string(&readme_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", readme_path.display()));

    let templates = find_readme_template_blocks(&readme);
    assert!(
        !templates.is_empty(),
        "could not find a fenced yaml template block under README.md#templates-deploy-an-agent-with-one-file"
    );

    let dir = tempfile::tempdir().unwrap();
    let templates_dir = dir.path().join("templates");
    fs::create_dir_all(&templates_dir).unwrap();
    for (idx, body) in templates.iter().enumerate() {
        fs::write(templates_dir.join(format!("readme-template-{idx}.yml")), body).unwrap();
    }

    let validate_out = Command::new(ap_bin())
        .args(["catalog", "validate", dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        validate_out.status.success(),
        "README template failed `ap catalog validate`:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&validate_out.stdout),
        String::from_utf8_lossy(&validate_out.stderr)
    );
    let expected_count = format!("{} templates", templates.len());
    let validate_stdout = String::from_utf8_lossy(&validate_out.stdout);
    assert!(
        validate_stdout.contains(&expected_count),
        "unexpected `ap catalog validate` output: {validate_stdout}"
    );

    let check_out = Command::new(ap_bin())
        .args([
            "catalog",
            "check",
            "--catalog",
            dir.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        check_out.status.success(),
        "README template failed `ap catalog check`:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&check_out.stdout).unwrap();
    assert_eq!(parsed["ok"], true, "parsed={parsed}");
    assert_eq!(parsed["templates_checked"], templates.len());
    assert_eq!(parsed["errors"].as_array().unwrap().len(), 0);
    assert_eq!(parsed["violations"].as_array().unwrap().len(), 0);
}
