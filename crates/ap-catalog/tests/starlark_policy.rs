#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use serde_json::{Value as JsonValue, json};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

fn call_stdio(op: &str, params: JsonValue) -> JsonValue {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ap-catalog"))
        .arg("serve-stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn ap-catalog serve-stdio");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let req = json!({ "op": op, "params": params });
    writeln!(stdin, "{req}").unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    drop(stdin);
    let _ = child.wait();
    serde_json::from_str(&line).unwrap()
}

#[test]
fn starlark_check_template_enforces_guardrails_and_extracts_field_hints() {
    let rule = r#"
def check_template(template, routes):
    grants = template.get("grants", {})
    sandbox = grants.get("sandbox", {}).get("granted", {})
    if sandbox.get("cpu", 0) > 4:
        fail("grants.sandbox.granted.cpu cannot exceed 4")
    if grants.get("share_transcript") == True:
        compartment = template.get("compartment", "")
        if compartment != "personal" and not (compartment == "" and template.get("name") == "puma"):
            fail("transcript sharing forbidden", field="grants.share_transcript")
"#;

    let ok_resp = call_stdio(
        "check_template",
        json!({
            "rules": [{"name": "guard", "source": rule}],
            "template": {
                "name": "puma",
                "compartment": "",
                "grants": {
                    "sandbox": {"granted": {"cpu": 4}},
                    "share_transcript": true
                }
            },
            "routes": {}
        }),
    );
    assert_eq!(ok_resp["ok"], true);
    assert_eq!(ok_resp["result"]["ok"], true);

    let cpu_resp = call_stdio(
        "check_template",
        json!({
            "rules": [{"name": "guard", "source": rule}],
            "template": {
                "name": "client-dev",
                "compartment": "acme",
                "grants": {
                    "sandbox": {"granted": {"cpu": 8}},
                    "share_transcript": false
                }
            },
            "routes": {}
        }),
    );
    assert_eq!(cpu_resp["result"]["ok"], false);
    let v = &cpu_resp["result"]["violations"][0];
    assert_eq!(v["rule"], "guard");
    assert_eq!(v["template"], "client-dev");
    assert_eq!(v["field"], "grants.sandbox.granted.cpu");

    let explicit_field_resp = call_stdio(
        "check_template",
        json!({
            "rules": [{"name": "guard", "source": rule}],
            "template": {
                "name": "client-dev",
                "compartment": "acme",
                "grants": {
                    "sandbox": {"granted": {"cpu": 2}},
                    "share_transcript": true
                }
            },
            "routes": {}
        }),
    );
    assert_eq!(explicit_field_resp["result"]["ok"], false);
    assert_eq!(
        explicit_field_resp["result"]["violations"][0]["field"],
        "grants.share_transcript"
    );
}

#[test]
fn starlark_filter_models_supports_helper_defs_slicing_and_dict_mutation() {
    let rule = r#"
def _is_digits(s):
    if len(s) == 0:
        return False
    for ch in list(s):
        if ch not in "0123456789":
            return False
    return True

def _pad(s, width):
    out = s
    for _ in range(width):
        if len(out) >= width:
            return out
        out = "0" + out
    return out

def filter_models(models, template, routes):
    best = {}
    for m in models:
        parts = m.get("id", "").lower().split("-")
        if len(parts) < 2 or not _is_digits(parts[-1]):
            continue
        fam = "-".join(parts[:-1])
        ver = _pad(parts[-1], 4)
        if fam not in best or ver > best[fam]:
            best[fam] = ver

    out = []
    for m in models:
        parts = m.get("id", "").lower().split("-")
        if len(parts) >= 2 and _is_digits(parts[-1]):
            fam = "-".join(parts[:-1])
            ver = _pad(parts[-1], 4)
            if ver < best.get(fam, ""):
                continue
        out.append(m)
    return out
"#;

    let resp = call_stdio(
        "filter_models",
        json!({
            "rules": [{"name": "latest", "source": rule}],
            "models": [
                {"id": "claude-opus-4"},
                {"id": "claude-opus-10"},
                {"id": "gpt-preview"}
            ],
            "context": {},
            "routes": {}
        }),
    );
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["result"]["ok"], true);
    let ids: Vec<&str> = resp["result"]["models"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["claude-opus-10", "gpt-preview"]);
}

#[test]
fn starlark_rank_surfaces_supports_comprehensions_and_concatenation() {
    let rule = r#"
def rank_surfaces(request, surfaces):
    if request.get("compartment") == "oss":
        elastic = [s["id"] for s in surfaces if s["tier"] == "elastic"]
        owned = [s["id"] for s in surfaces if s["tier"] == "owned"]
        return elastic + owned
    return [s["id"] for s in surfaces if s["tier"] == "owned"]
"#;

    let resp = call_stdio(
        "rank_surfaces",
        json!({
            "rules": [{"name": "rank", "source": rule}],
            "request": {"compartment": "oss"},
            "surfaces": [
                {"id": "homelab", "tier": "owned"},
                {"id": "exedev", "tier": "elastic"}
            ]
        }),
    );
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["result"]["ok"], true);
    assert_eq!(resp["result"]["surfaces"], json!(["exedev", "homelab"]));
}

#[test]
fn starlark_sandbox_blocks_io_imports_step_exhaustion_and_deep_recursion() {
    let import_resp = call_stdio(
        "check_template",
        json!({
            "rules": [{"name": "imp", "source": "import os\ndef check_template(t, r):\n    pass\n"}],
            "template": {"name": "dev"},
            "routes": {}
        }),
    );
    assert_eq!(import_resp["result"]["ok"], false);
    assert!(
        import_resp["result"]["violations"][0]["message"]
            .as_str()
            .unwrap()
            .contains("forbidden in hermetic Starlark sandbox")
    );

    let open_resp = call_stdio(
        "check_template",
        json!({
            "rules": [{"name": "io", "source": "def check_template(t, r):\n    open('/etc/passwd')\n"}],
            "template": {"name": "dev"},
            "routes": {}
        }),
    );
    assert_eq!(open_resp["result"]["ok"], false);
    assert!(
        open_resp["result"]["violations"][0]["message"]
            .as_str()
            .unwrap()
            .contains("forbidden in hermetic Starlark sandbox")
    );

    let budget_rule = r#"
def check_template(t, r):
    n = 0
    for i in range(1000):
        for j in range(1000):
            n += 1
"#;
    let budget_resp = call_stdio(
        "check_template",
        json!({
            "rules": [{"name": "spin", "source": budget_rule}],
            "template": {"name": "dev"},
            "routes": {}
        }),
    );
    assert_eq!(budget_resp["result"]["ok"], false);
    assert!(
        budget_resp["result"]["violations"][0]["message"]
            .as_str()
            .unwrap()
            .contains("exceeded step budget")
    );

    let recurse_rule = r#"
def boom(n):
    return boom(n + 1)
def check_template(t, r):
    boom(0)
"#;
    let recurse_resp = call_stdio(
        "check_template",
        json!({
            "rules": [{"name": "rec", "source": recurse_rule}],
            "template": {"name": "dev"},
            "routes": {}
        }),
    );
    assert_eq!(recurse_resp["result"]["ok"], false);
    assert!(
        recurse_resp["result"]["violations"][0]["message"]
            .as_str()
            .unwrap()
            .contains("recursion depth exceeded")
    );
}
