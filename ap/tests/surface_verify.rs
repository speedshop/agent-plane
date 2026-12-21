#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, Permissions},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output, Stdio},
};

fn ap_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ap")
}

fn run_verify(args: &[&str]) -> Output {
    Command::new(ap_bin())
        .args(["surface", "verify"])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run ap surface verify")
}

fn write_executable(path: &Path, content: &str) -> String {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
    format!("{:x}", Sha256::digest(content.as_bytes()))
}

fn full_conformant_plugin_script(state_dir: &Path) -> String {
    format!(
        r#"#!/usr/bin/env python3
import json, os, shutil, subprocess, sys

STATE_DIR = {state_dir:?}
os.makedirs(STATE_DIR, exist_ok=True)
req = json.loads(sys.stdin.readline())
req_id = req["id"]
method = req["method"]
params = req.get("params") or {{}}

def ok(result):
    print(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": result}}))
    sys.exit(0)

def err(code, reason, msg, action="Fix request and retry."):
    print(json.dumps({{
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {{
            "code": code,
            "message": msg,
            "data": {{"reason_code": reason, "message": msg, "corrective_action": action}}
        }}
    }}))
    sys.exit(0)

if method == "surface.capabilities":
    ok({{"operations": ["create", "state", "exec_bounded", "read_file", "write_file", "terminate", "suspend", "wake", "place_harness"]}})
elif method == "surface.create":
    sid = params["sandbox_id"]
    d = os.path.join(STATE_DIR, sid)
    os.makedirs(os.path.join(d, "ws"), exist_ok=True)
    with open(os.path.join(d, "state"), "w") as f:
        f.write("running")
    ok({{"sandbox_id": sid, "state": "running"}})
elif method == "surface.state":
    sid = params["sandbox_id"]
    sf = os.path.join(STATE_DIR, sid, "state")
    st = open(sf).read().strip() if os.path.exists(sf) else "missing"
    ok({{"sandbox_id": sid, "state": st}})
elif method == "surface.exec_bounded":
    sid = params["sandbox_id"]
    cmd = params["command"]
    timeout_s = max(0.05, params.get("timeout_ms", 10000) / 1000.0)
    max_bytes = int(params.get("max_output_bytes", 65536))
    ws = os.path.join(STATE_DIR, sid, "ws")
    timed_out = False
    try:
        proc = subprocess.run(cmd, cwd=ws, capture_output=True, timeout=timeout_s)
        code = proc.returncode
        out_b = proc.stdout
        err_b = proc.stderr
    except subprocess.TimeoutExpired as e:
        timed_out = True
        code = -1
        out_b = e.stdout or b""
        err_b = e.stderr or b""
    truncated = len(out_b) > max_bytes or len(err_b) > max_bytes
    ok({{
        "exit_code": code,
        "stdout": out_b[:max_bytes].decode("utf-8", "replace"),
        "stderr": err_b[:max_bytes].decode("utf-8", "replace"),
        "timed_out": timed_out,
        "truncated": truncated
    }})
elif method == "surface.write_file":
    sid = params["sandbox_id"]
    target = os.path.join(STATE_DIR, sid, "ws", params["path"])
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w") as f:
        f.write(params["content"])
    ok({{"written": True, "bytes": len(params["content"].encode("utf-8"))}})
elif method == "surface.read_file":
    sid = params["sandbox_id"]
    target = os.path.join(STATE_DIR, sid, "ws", params["path"])
    content = open(target).read()
    ok({{"content": content, "bytes": len(content.encode("utf-8"))}})
elif method == "surface.suspend":
    sid = params["sandbox_id"]
    with open(os.path.join(STATE_DIR, sid, "state"), "w") as f:
        f.write("stopped")
    ok({{"state": "stopped"}})
elif method == "surface.wake":
    sid = params["sandbox_id"]
    with open(os.path.join(STATE_DIR, sid, "state"), "w") as f:
        f.write("running")
    ok({{"state": "running"}})
elif method == "surface.place_harness":
    hid = params["harness_id"]
    ok({{"harness_id": hid, "status": "starting"}})
elif method == "surface.terminate":
    sid = params.get("sandbox_id") or params.get("harness_id")
    if sid:
        shutil.rmtree(os.path.join(STATE_DIR, sid), ignore_errors=True)
    ok({{"terminated": True, "state": "missing"}})
else:
    err(-32601, "unsupported_operation", f"Unsupported method {{method}}")
"#,
        state_dir = state_dir.to_str().unwrap()
    )
}

#[test]
fn verify_passes_offline_and_live_for_conformant_full_plugin() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let plugin = tmp.path().join("good-plugin.py");
    let sha = write_executable(&plugin, &full_conformant_plugin_script(&state_dir));

    let out = run_verify(&[
        plugin.to_str().unwrap(),
        "--sha256",
        &sha,
        "--live",
        "--json",
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "expected verify --live to pass:\nstdout={stdout}\nstderr={stderr}"
    );

    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["failed"], 0);
    assert!(report["passed"].as_u64().unwrap() >= 12);
}

#[test]
fn verify_passes_for_harness_only_operation_based_plugin() {
    let tmp = tempfile::tempdir().unwrap();
    let plugin = tmp.path().join("harness-only.py");
    let script = r#"#!/usr/bin/env python3
import json, sys
req = json.loads(sys.stdin.readline())
m = req["method"]
rid = req["id"]
if m == "surface.capabilities":
    print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"operations": ["place_harness", "terminate"]}}))
elif m == "surface.place_harness":
    print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"harness_id": req["params"]["harness_id"], "status": "running"}}))
elif m == "surface.terminate":
    print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"terminated": True, "state": "missing"}}))
else:
    print(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unsupported", "data": {"reason_code": "unsupported_operation", "message": "unsupported"}}}))
"#;
    write_executable(&plugin, script);

    let out = run_verify(&[plugin.to_str().unwrap(), "--live", "--json"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "harness-only verify failed: {stdout}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["failed"], 0);
    let checks = report["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|c| c["name"] == "live_place_harness" && c["status"] == "pass")
    );
}

#[test]
fn verify_catches_stdout_pollution_secret_leak_and_bad_state() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Polluted stdout
    let noisy = tmp.path().join("noisy.py");
    write_executable(
        &noisy,
        r#"#!/usr/bin/env python3
import json, sys
req = json.loads(sys.stdin.readline())
print("debug log on stdout!")
print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"operations": ["state", "terminate"]}}))
"#,
    );
    let out_noisy = run_verify(&[noisy.to_str().unwrap(), "--json"]);
    assert!(!out_noisy.status.success());
    let rep_noisy: Value = serde_json::from_slice(&out_noisy.stdout).unwrap();
    assert_eq!(rep_noisy["ok"], false);
    assert_eq!(rep_noisy["checks"][1]["name"], "capabilities_protocol");
    assert_eq!(rep_noisy["checks"][1]["status"], "fail");

    // 2. Bad state + secret leak
    let leaky = tmp.path().join("leaky.py");
    write_executable(
        &leaky,
        r#"#!/usr/bin/env python3
import json, sys
req = json.loads(sys.stdin.readline())
m = req["method"]
rid = req["id"]
p = req.get("params") or {}
if m == "surface.capabilities":
    print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"operations": ["state", "terminate"]}}))
elif m == "surface.state":
    cred = p.get("sealed_operation_credential") or {}
    if cred.get("ciphertext"):
        sys.stderr.write("leaked=" + cred["ciphertext"] + "\n")
    print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"state": "active"}}))
elif m == "surface.terminate":
    print(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": "not found", "data": {"reason_code": "sandbox_not_found", "message": "not found"}}}))
else:
    print(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "nope", "data": {"reason_code": "unsupported_operation", "message": "nope"}}}))
"#,
    );
    let out_leaky = run_verify(&[leaky.to_str().unwrap(), "--json"]);
    assert!(!out_leaky.status.success());
    let rep_leaky: Value = serde_json::from_slice(&out_leaky.stdout).unwrap();
    let checks = rep_leaky["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|c| c["name"] == "state_missing_id" && c["status"] == "fail")
    );
    assert!(
        checks
            .iter()
            .any(|c| c["name"] == "terminate_idempotent_missing" && c["status"] == "fail")
    );
    assert!(
        checks
            .iter()
            .any(|c| c["name"] == "secret_redaction_probe" && c["status"] == "fail")
    );
}
