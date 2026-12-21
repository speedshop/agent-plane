use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

use crate::surface::{ALL_OPERATIONS, MANDATORY_OPERATIONS, OPTIONAL_OPERATIONS, SAFE_PLUGIN_PATH};

const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 16 * 1024;
const CANARY_SECRET: &str = "ap-verify-canary-secret-9988776655";

pub struct VerifyOptions {
    pub plugin: PathBuf,
    pub surface_id: String,
    pub sha256: Option<String>,
    pub live: bool,
    pub json: bool,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
struct CheckResult {
    name: String,
    status: String,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stderr: Option<String>,
}

#[derive(Debug, Serialize)]
struct VerifyReport {
    plugin: String,
    surface_id: String,
    live: bool,
    operations: Vec<String>,
    passed: usize,
    failed: usize,
    skipped: usize,
    ok: bool,
    checks: Vec<CheckResult>,
}

struct RpcOutput {
    status_code: Option<i32>,
    stdout: String,
    stderr: String,
    timed_out: bool,
}

enum RpcOutcome {
    Result {
        value: Value,
        raw_stdout: String,
        stderr: String,
        extra_stdout_lines: usize,
    },
    Error {
        error: Value,
        raw_stdout: String,
        stderr: String,
    },
    ProtocolFailure {
        message: String,
        hint: String,
        stderr: String,
    },
}

struct CapabilitiesError {
    detail: String,
    hint: String,
    stderr: Option<String>,
}

pub fn run_verify(opts: VerifyOptions) -> Result<ExitCode> {
    ensure!(
        opts.timeout_secs >= 1 && opts.timeout_secs <= 600,
        "--timeout-secs must be between 1 and 600"
    );
    let timeout = Duration::from_secs(opts.timeout_secs);
    let mut checks: Vec<CheckResult> = Vec::new();
    let mut advertised_ops: Vec<String> = Vec::new();

    // 1. Binary & optional SHA-256 check
    match check_binary(&opts.plugin, opts.sha256.as_deref()) {
        Ok(detail) => checks.push(pass("binary_executable", detail)),
        Err((detail, hint)) => {
            checks.push(fail("binary_executable", detail, Some(hint), None));
            return emit_report(&opts, advertised_ops, checks);
        }
    }

    // 2. surface.capabilities (clean env + JSON-RPC 2.0 framing)
    match check_capabilities(&opts.plugin, &opts.surface_id, timeout) {
        Ok((ops, detail)) => {
            advertised_ops = ops;
            checks.push(pass("capabilities_protocol", detail));
        }
        Err(err) => {
            checks.push(fail(
                "capabilities_protocol",
                err.detail,
                Some(err.hint),
                err.stderr,
            ));
            return emit_report(&opts, advertised_ops, checks);
        }
    }

    // 3. Unknown method returns structured JSON-RPC error
    checks.push(check_unknown_method(&opts.plugin, &opts.surface_id, timeout));

    // 4. state on nonexistent sandbox returns "missing"
    if has_op(&advertised_ops, "state") {
        checks.push(check_state_missing(&opts.plugin, &opts.surface_id, timeout));
    } else {
        checks.push(skip("state_missing_id", "operation 'state' not advertised"));
    }

    // 5. terminate on nonexistent sandbox succeeds idempotently
    if has_op(&advertised_ops, "terminate") {
        checks.push(check_terminate_missing(
            &opts.plugin,
            &opts.surface_id,
            timeout,
        ));
    } else {
        checks.push(skip(
            "terminate_idempotent_missing",
            "operation 'terminate' not advertised",
        ));
    }

    // 6. Secret redaction probe
    if has_op(&advertised_ops, "state") || has_op(&advertised_ops, "terminate") {
        let op = if has_op(&advertised_ops, "state") {
            "state"
        } else {
            "terminate"
        };
        checks.push(check_secret_redaction(
            &opts.plugin,
            &opts.surface_id,
            op,
            timeout,
        ));
    } else {
        checks.push(skip(
            "secret_redaction_probe",
            "neither 'state' nor 'terminate' advertised",
        ));
    }

    // 7. Optional live lifecycle suite
    if opts.live {
        run_live_sandbox_suite(&opts.plugin, &opts.surface_id, &advertised_ops, timeout, &mut checks);
        run_live_harness_suite(&opts.plugin, &opts.surface_id, &advertised_ops, timeout, &mut checks);
    }

    emit_report(&opts, advertised_ops, checks)
}

fn check_binary(plugin: &Path, expected_sha256: Option<&str>) -> std::result::Result<String, (String, String)> {
    let meta = fs::metadata(plugin).map_err(|e| {
        (
            format!("plugin path '{}' is not readable: {e}", plugin.display()),
            "Ensure the plugin path exists and is readable.".to_owned(),
        )
    })?;
    if !meta.is_file() {
        return Err((
            format!("plugin path '{}' is not a regular file", plugin.display()),
            "Pass the path to the plugin executable binary or script.".to_owned(),
        ));
    }
    if meta.permissions().mode() & 0o111 == 0 {
        return Err((
            format!("plugin '{}' is not executable", plugin.display()),
            format!("Run `chmod +x {}` and retry.", plugin.display()),
        ));
    }

    let bytes = fs::read(plugin).map_err(|e| {
        (
            format!("failed reading plugin '{}': {e}", plugin.display()),
            "Check file permissions on the plugin binary.".to_owned(),
        )
    })?;
    let actual = format!("{:x}", Sha256::digest(&bytes));
    if let Some(expected) = expected_sha256 {
        let exp = expected.trim().to_ascii_lowercase();
        if exp.len() != 64 || !exp.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err((
                format!("invalid --sha256 '{expected}' (expected 64 hex chars)"),
                "Compute digest with `shasum -a 256 <plugin>`.".to_owned(),
            ));
        }
        if actual != exp {
            return Err((
                format!("SHA-256 mismatch: expected {exp}, got {actual}"),
                "Update --sha256 to match the current plugin binary.".to_owned(),
            ));
        }
    }
    Ok(format!("executable verified (sha256={actual})"))
}

fn check_capabilities(
    plugin: &Path,
    surface_id: &str,
    timeout: Duration,
) -> std::result::Result<(Vec<String>, String), CapabilitiesError> {
    let cap_err = |detail: String, hint: String, stderr: Option<String>| CapabilitiesError {
        detail,
        hint,
        stderr,
    };
    match invoke_rpc(
        plugin,
        surface_id,
        "surface.capabilities",
        json!({ "surface_id": surface_id }),
        timeout,
    ) {
        RpcOutcome::Result {
            value,
            stderr,
            extra_stdout_lines,
            ..
        } => {
            if extra_stdout_lines > 0 {
                return Err(cap_err(
                    format!(
                        "stdout contained {extra_stdout_lines} extra line(s) after JSON-RPC response"
                    ),
                    "Write only one JSON-RPC 2.0 response line to stdout; route all logs to stderr."
                        .to_owned(),
                    non_empty(stderr),
                ));
            }
            let Some(obj) = value.as_object() else {
                return Err(cap_err(
                    "surface.capabilities result must be a JSON object".to_owned(),
                    "Return {\"operations\": [...]} in the JSON-RPC result object.".to_owned(),
                    non_empty(stderr),
                ));
            };

            let ops = if let Some(arr) = obj.get("operations").and_then(Value::as_array) {
                let mut parsed = Vec::new();
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return Err(cap_err(
                            "capabilities.operations contains a non-string entry".to_owned(),
                            "Advertise operation names as lowercase strings.".to_owned(),
                            non_empty(stderr),
                        ));
                    };
                    let norm = s.trim().to_ascii_lowercase();
                    if !ALL_OPERATIONS.contains(&norm.as_str()) {
                        return Err(cap_err(
                            format!("unknown operation '{norm}' in capabilities.operations"),
                            format!("Allowed operations: {}", ALL_OPERATIONS.join(", ")),
                            non_empty(stderr),
                        ));
                    }
                    if !parsed.contains(&norm) {
                        parsed.push(norm);
                    }
                }
                if parsed.is_empty() {
                    return Err(cap_err(
                        "capabilities.operations must advertise at least one operation".to_owned(),
                        "Advertise supported operations such as [\"create\", \"state\", \"exec_bounded\", \"terminate\"] or [\"place_harness\", \"terminate\"]."
                            .to_owned(),
                        non_empty(stderr),
                    ));
                }
                parsed
            } else if let Some(mandatory_arr) = obj.get("mandatory").and_then(Value::as_array) {
                let mandatory: Vec<String> = mandatory_arr
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.trim().to_ascii_lowercase()))
                    .collect();
                for req in MANDATORY_OPERATIONS {
                    if !mandatory.iter().any(|m| m == req) {
                        return Err(cap_err(
                            format!("legacy capabilities.mandatory missing '{req}'"),
                            "Use operation-based {\"operations\": [...]} or implement all 6 legacy mandatory ops."
                                .to_owned(),
                            non_empty(stderr),
                        ));
                    }
                }
                let mut ops: Vec<String> = MANDATORY_OPERATIONS
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect();
                if let Some(opt_arr) = obj.get("optional").and_then(Value::as_array) {
                    for item in opt_arr {
                        if let Some(s) = item.as_str() {
                            let norm = s.trim().to_ascii_lowercase();
                            if !OPTIONAL_OPERATIONS.contains(&norm.as_str()) {
                                return Err(cap_err(
                                    format!("unknown optional operation '{norm}'"),
                                    format!(
                                        "Allowed optional operations: {}",
                                        OPTIONAL_OPERATIONS.join(", ")
                                    ),
                                    non_empty(stderr),
                                ));
                            }
                            if !ops.contains(&norm) {
                                ops.push(norm);
                            }
                        }
                    }
                }
                ops
            } else {
                return Err(cap_err(
                    "surface.capabilities result missing 'operations' (or legacy 'mandatory') array"
                        .to_owned(),
                    "Return {\"operations\": [\"create\", \"state\", \"exec_bounded\", \"terminate\", ...]}."
                        .to_owned(),
                    non_empty(stderr),
                ));
            };

            let summary = format!("advertised operations: {}", ops.join(", "));
            Ok((ops, summary))
        }
        RpcOutcome::Error { error, stderr, .. } => Err(cap_err(
            format!("surface.capabilities returned JSON-RPC error: {error}"),
            "Implement surface.capabilities returning a JSON-RPC result object.".to_owned(),
            non_empty(stderr),
        )),
        RpcOutcome::ProtocolFailure {
            message,
            hint,
            stderr,
        } => Err(cap_err(message, hint, non_empty(stderr))),
    }
}

fn check_unknown_method(plugin: &Path, surface_id: &str, timeout: Duration) -> CheckResult {
    match invoke_rpc(
        plugin,
        surface_id,
        "surface.nonexistent_verify_probe",
        json!({ "surface_id": surface_id, "operation": "nonexistent_verify_probe" }),
        timeout,
    ) {
        RpcOutcome::Error { error, stderr, .. } => {
            let data = error.get("data").and_then(Value::as_object);
            let reason = data
                .and_then(|d| d.get("reason_code"))
                .or_else(|| error.get("reason_code"))
                .and_then(Value::as_str);
            let message = data
                .and_then(|d| d.get("message"))
                .or_else(|| error.get("message"))
                .and_then(Value::as_str);
            if let (Some(code), Some(msg)) = (reason, message)
                && is_valid_reason_code(code)
                && !msg.trim().is_empty()
            {
                return pass(
                    "unknown_method_structured_error",
                    format!("returned structured error reason_code={code}"),
                );
            }
            fail(
                "unknown_method_structured_error",
                format!("JSON-RPC error missing valid snake_case reason_code or message: {error}"),
                Some(
                    "Return error.data = {\"reason_code\": \"unsupported_operation\", \"message\": \"...\", \"corrective_action\": \"...\"}."
                        .to_owned(),
                ),
                non_empty(stderr),
            )
        }
        RpcOutcome::Result { stderr, .. } => fail(
            "unknown_method_structured_error",
            "plugin returned a success result for an unknown method".to_owned(),
            Some("Return a JSON-RPC error with reason_code='unsupported_operation' for unknown methods.".to_owned()),
            non_empty(stderr),
        ),
        RpcOutcome::ProtocolFailure {
            message,
            hint,
            stderr,
        } => fail("unknown_method_structured_error", message, Some(hint), non_empty(stderr)),
    }
}

fn check_state_missing(plugin: &Path, surface_id: &str, timeout: Duration) -> CheckResult {
    let missing_id = format!("ap-verify-missing-{}", Uuid::new_v4().simple());
    match invoke_rpc(
        plugin,
        surface_id,
        "surface.state",
        json!({
            "surface_id": surface_id,
            "operation": "state",
            "sandbox_id": missing_id
        }),
        timeout,
    ) {
        RpcOutcome::Result { value, stderr, .. } => {
            let state = value.get("state").and_then(Value::as_str).unwrap_or("");
            if state == "missing" {
                pass("state_missing_id", "unknown sandbox_id reported state='missing'")
            } else {
                fail(
                    "state_missing_id",
                    format!("expected state='missing' for nonexistent sandbox, got '{state}'"),
                    Some("Return {\"state\": \"missing\"} (not an error or other state) when sandbox_id does not exist.".to_owned()),
                    non_empty(stderr),
                )
            }
        }
        RpcOutcome::Error { error, stderr, .. } => fail(
            "state_missing_id",
            format!("surface.state returned error instead of state='missing': {error}"),
            Some("Return {\"result\": {\"state\": \"missing\"}} for absent sandboxes so Provisioner reconciliation works.".to_owned()),
            non_empty(stderr),
        ),
        RpcOutcome::ProtocolFailure {
            message,
            hint,
            stderr,
        } => fail("state_missing_id", message, Some(hint), non_empty(stderr)),
    }
}

fn check_terminate_missing(plugin: &Path, surface_id: &str, timeout: Duration) -> CheckResult {
    let missing_id = format!("ap-verify-missing-{}", Uuid::new_v4().simple());
    match invoke_rpc(
        plugin,
        surface_id,
        "surface.terminate",
        json!({
            "surface_id": surface_id,
            "operation": "terminate",
            "sandbox_id": missing_id
        }),
        timeout,
    ) {
        RpcOutcome::Result { .. } => pass(
            "terminate_idempotent_missing",
            "terminate on nonexistent sandbox_id succeeded idempotently",
        ),
        RpcOutcome::Error { error, stderr, .. } => fail(
            "terminate_idempotent_missing",
            format!("surface.terminate failed for nonexistent sandbox_id: {error}"),
            Some("Make surface.terminate idempotent: succeed with a result object when the resource is already absent.".to_owned()),
            non_empty(stderr),
        ),
        RpcOutcome::ProtocolFailure {
            message,
            hint,
            stderr,
        } => fail("terminate_idempotent_missing", message, Some(hint), non_empty(stderr)),
    }
}

fn check_secret_redaction(
    plugin: &Path,
    surface_id: &str,
    op: &str,
    timeout: Duration,
) -> CheckResult {
    let missing_id = format!("ap-verify-secret-{}", Uuid::new_v4().simple());
    let params = json!({
        "surface_id": surface_id,
        "operation": op,
        "sandbox_id": missing_id,
        "sealed_operation_credential": {
            "v": 1,
            "alg": "AES-256-GCM",
            "surface": surface_id,
            "operation": op,
            "operation_id": "verify-op-1",
            "sandbox_id": missing_id,
            "jti": "verify-jti-1",
            "iat": now_unix(),
            "exp": now_unix() + 30,
            "iv": "AAAAAAAAAAAAAAAA",
            "tag": "AAAAAAAAAAAAAAAAAAAAAA==",
            "ciphertext": CANARY_SECRET
        }
    });
    match invoke_rpc(plugin, surface_id, &format!("surface.{op}"), params, timeout) {
        RpcOutcome::Result {
            raw_stdout, stderr, ..
        }
        | RpcOutcome::Error {
            raw_stdout, stderr, ..
        } => {
            if raw_stdout.contains(CANARY_SECRET) || stderr.contains(CANARY_SECRET) {
                fail(
                    "secret_redaction_probe",
                    "plugin echoed sealed_operation_credential ciphertext in stdout or stderr"
                        .to_owned(),
                    Some("Never log or echo params.sealed_operation_credential or raw credentials in responses or stderr.".to_owned()),
                    non_empty(stderr),
                )
            } else {
                pass(
                    "secret_redaction_probe",
                    "canary sealed_operation_credential was not echoed in stdout or stderr",
                )
            }
        }
        RpcOutcome::ProtocolFailure {
            message,
            hint,
            stderr,
        } => fail("secret_redaction_probe", message, Some(hint), non_empty(stderr)),
    }
}

fn run_live_sandbox_suite(
    plugin: &Path,
    surface_id: &str,
    ops: &[String],
    timeout: Duration,
    checks: &mut Vec<CheckResult>,
) {
    let core = ["create", "state", "exec_bounded", "terminate"];
    if !core.iter().all(|op| has_op(ops, op)) {
        checks.push(skip(
            "live_sandbox_lifecycle",
            "sandbox core ops (create, state, exec_bounded, terminate) not all advertised",
        ));
        return;
    }

    let sandbox_id = format!("ap-verify-sbx-{}", Uuid::new_v4().simple());
    let expires_at = now_unix() + 300;

    // create
    let created = match invoke_rpc(
        plugin,
        surface_id,
        "surface.create",
        json!({
            "surface_id": surface_id,
            "operation": "create",
            "sandbox_id": sandbox_id,
            "identity": sandbox_id,
            "runtime": "cloud",
            "resources": { "cpus": 1, "memory_mib": 512 },
            "expires_at": expires_at
        }),
        timeout,
    ) {
        RpcOutcome::Result { .. } => {
            checks.push(pass("live_sandbox_create", format!("created {sandbox_id}")));
            true
        }
        RpcOutcome::Error { error, stderr, .. } => {
            checks.push(fail(
                "live_sandbox_create",
                format!("surface.create failed: {error}"),
                Some("Ensure surface.create succeeds with resources and expires_at.".to_owned()),
                non_empty(stderr),
            ));
            false
        }
        RpcOutcome::ProtocolFailure {
            message,
            hint,
            stderr,
        } => {
            checks.push(fail(
                "live_sandbox_create",
                message,
                Some(hint),
                non_empty(stderr),
            ));
            false
        }
    };

    if !created {
        return;
    }

    // state == running
    match invoke_rpc(
        plugin,
        surface_id,
        "surface.state",
        json!({
            "surface_id": surface_id,
            "operation": "state",
            "sandbox_id": sandbox_id
        }),
        timeout,
    ) {
        RpcOutcome::Result { value, stderr, .. } => {
            let st = value.get("state").and_then(Value::as_str).unwrap_or("");
            if st == "running" {
                checks.push(pass("live_sandbox_state_running", "state reported 'running'"));
            } else {
                checks.push(fail(
                    "live_sandbox_state_running",
                    format!("expected state='running' after create, got '{st}'"),
                    Some("Return {\"state\": \"running\"} once the sandbox is active.".to_owned()),
                    non_empty(stderr),
                ));
            }
        }
        RpcOutcome::Error { error, stderr, .. } => checks.push(fail(
            "live_sandbox_state_running",
            format!("surface.state failed: {error}"),
            None,
            non_empty(stderr),
        )),
        RpcOutcome::ProtocolFailure {
            message,
            hint,
            stderr,
        } => checks.push(fail(
            "live_sandbox_state_running",
            message,
            Some(hint),
            non_empty(stderr),
        )),
    }

    // exec_bounded basic
    match invoke_rpc(
        plugin,
        surface_id,
        "surface.exec_bounded",
        json!({
            "surface_id": surface_id,
            "operation": "exec_bounded",
            "sandbox_id": sandbox_id,
            "command": ["/bin/sh", "-c", "printf 'ap-verify-ok\\n'"],
            "timeout_ms": 10000,
            "max_output_bytes": 4096,
            "expires_at": expires_at
        }),
        timeout,
    ) {
        RpcOutcome::Result { value, stderr, .. } => {
            let exit_code = value.get("exit_code").and_then(Value::as_i64);
            let timed_out = value.get("timed_out").and_then(Value::as_bool);
            let truncated = value.get("truncated").and_then(Value::as_bool);
            let stdout = value.get("stdout").and_then(Value::as_str).unwrap_or("");
            if exit_code == Some(0)
                && timed_out == Some(false)
                && truncated == Some(false)
                && stdout.contains("ap-verify-ok")
            {
                checks.push(pass("live_exec_bounded_basic", "exit_code=0 timed_out=false truncated=false"));
            } else {
                checks.push(fail(
                    "live_exec_bounded_basic",
                    format!("unexpected exec_bounded result: {value}"),
                    Some("Return exit_code (int), stdout (string), stderr (string), timed_out (bool), truncated (bool).".to_owned()),
                    non_empty(stderr),
                ));
            }
        }
        RpcOutcome::Error { error, stderr, .. } => checks.push(fail(
            "live_exec_bounded_basic",
            format!("surface.exec_bounded failed: {error}"),
            None,
            non_empty(stderr),
        )),
        RpcOutcome::ProtocolFailure {
            message,
            hint,
            stderr,
        } => checks.push(fail(
            "live_exec_bounded_basic",
            message,
            Some(hint),
            non_empty(stderr),
        )),
    }

    // exec_bounded truncation
    match invoke_rpc(
        plugin,
        surface_id,
        "surface.exec_bounded",
        json!({
            "surface_id": surface_id,
            "operation": "exec_bounded",
            "sandbox_id": sandbox_id,
            "command": ["/bin/sh", "-c", "head -c 1024 /dev/zero | tr '\\0' 'A'"],
            "timeout_ms": 10000,
            "max_output_bytes": 256,
            "expires_at": expires_at
        }),
        timeout,
    ) {
        RpcOutcome::Result { value, stderr, .. } => {
            let truncated = value.get("truncated").and_then(Value::as_bool);
            let stdout_len = value
                .get("stdout")
                .and_then(Value::as_str)
                .map(str::len)
                .unwrap_or(0);
            if truncated == Some(true) && stdout_len <= 256 {
                checks.push(pass(
                    "live_exec_bounded_truncation",
                    format!("truncated=true stdout_bytes={stdout_len}<=256"),
                ));
            } else {
                checks.push(fail(
                    "live_exec_bounded_truncation",
                    format!("expected truncated=true and stdout<=256 bytes, got truncated={truncated:?} stdout_bytes={stdout_len}"),
                    Some("Enforce params.max_output_bytes and set truncated=true when output exceeds the cap.".to_owned()),
                    non_empty(stderr),
                ));
            }
        }
        RpcOutcome::Error { error, stderr, .. } => checks.push(fail(
            "live_exec_bounded_truncation",
            format!("surface.exec_bounded truncation probe failed: {error}"),
            None,
            non_empty(stderr),
        )),
        RpcOutcome::ProtocolFailure {
            message,
            hint,
            stderr,
        } => checks.push(fail(
            "live_exec_bounded_truncation",
            message,
            Some(hint),
            non_empty(stderr),
        )),
    }

    // exec_bounded timeout
    match invoke_rpc(
        plugin,
        surface_id,
        "surface.exec_bounded",
        json!({
            "surface_id": surface_id,
            "operation": "exec_bounded",
            "sandbox_id": sandbox_id,
            "command": ["/bin/sh", "-c", "sleep 5"],
            "timeout_ms": 400,
            "max_output_bytes": 4096,
            "expires_at": expires_at
        }),
        timeout,
    ) {
        RpcOutcome::Result { value, stderr, .. } => {
            if value.get("timed_out").and_then(Value::as_bool) == Some(true) {
                checks.push(pass("live_exec_bounded_timeout", "timed_out=true enforced"));
            } else {
                checks.push(fail(
                    "live_exec_bounded_timeout",
                    format!("expected timed_out=true for sleep 5 with timeout_ms=400, got: {value}"),
                    Some("Enforce params.timeout_ms, kill the command, and return timed_out=true.".to_owned()),
                    non_empty(stderr),
                ));
            }
        }
        RpcOutcome::Error { error, stderr, .. } => checks.push(fail(
            "live_exec_bounded_timeout",
            format!("surface.exec_bounded timeout probe failed: {error}"),
            None,
            non_empty(stderr),
        )),
        RpcOutcome::ProtocolFailure {
            message,
            hint,
            stderr,
        } => checks.push(fail(
            "live_exec_bounded_timeout",
            message,
            Some(hint),
            non_empty(stderr),
        )),
    }

    // read_file / write_file
    if has_op(ops, "read_file") && has_op(ops, "write_file") {
        let probe_content = "ap-verify-workspace-roundtrip\n";
        let write_res = invoke_rpc(
            plugin,
            surface_id,
            "surface.write_file",
            json!({
                "surface_id": surface_id,
                "operation": "write_file",
                "sandbox_id": sandbox_id,
                "path": "ap-verify-probe.txt",
                "content": probe_content
            }),
            timeout,
        );
        match write_res {
            RpcOutcome::Result { .. } => {
                match invoke_rpc(
                    plugin,
                    surface_id,
                    "surface.read_file",
                    json!({
                        "surface_id": surface_id,
                        "operation": "read_file",
                        "sandbox_id": sandbox_id,
                        "path": "ap-verify-probe.txt"
                    }),
                    timeout,
                ) {
                    RpcOutcome::Result { value, stderr, .. } => {
                        let content = value.get("content").and_then(Value::as_str).unwrap_or("");
                        if content == probe_content {
                            checks.push(pass(
                                "live_workspace_read_write",
                                "write_file -> read_file round-trip matched",
                            ));
                        } else {
                            checks.push(fail(
                                "live_workspace_read_write",
                                format!("read_file content mismatch: expected {probe_content:?}, got {content:?}"),
                                Some("Return {\"content\": \"...\"} from surface.read_file.".to_owned()),
                                non_empty(stderr),
                            ));
                        }
                    }
                    RpcOutcome::Error { error, stderr, .. } => checks.push(fail(
                        "live_workspace_read_write",
                        format!("surface.read_file failed: {error}"),
                        None,
                        non_empty(stderr),
                    )),
                    RpcOutcome::ProtocolFailure {
                        message,
                        hint,
                        stderr,
                    } => checks.push(fail(
                        "live_workspace_read_write",
                        message,
                        Some(hint),
                        non_empty(stderr),
                    )),
                }
            }
            RpcOutcome::Error { error, stderr, .. } => checks.push(fail(
                "live_workspace_read_write",
                format!("surface.write_file failed: {error}"),
                None,
                non_empty(stderr),
            )),
            RpcOutcome::ProtocolFailure {
                message,
                hint,
                stderr,
            } => checks.push(fail(
                "live_workspace_read_write",
                message,
                Some(hint),
                non_empty(stderr),
            )),
        }
    }

    // suspend / wake
    if has_op(ops, "suspend") && has_op(ops, "wake") {
        let mut ok = true;
        if let RpcOutcome::Error { error, stderr, .. } = invoke_rpc(
            plugin,
            surface_id,
            "surface.suspend",
            json!({
                "surface_id": surface_id,
                "operation": "suspend",
                "sandbox_id": sandbox_id
            }),
            timeout,
        ) {
            checks.push(fail(
                "live_suspend_wake",
                format!("surface.suspend failed: {error}"),
                None,
                non_empty(stderr),
            ));
            ok = false;
        }
        if ok {
            if let RpcOutcome::Result { value, stderr, .. } = invoke_rpc(
                plugin,
                surface_id,
                "surface.state",
                json!({
                    "surface_id": surface_id,
                    "operation": "state",
                    "sandbox_id": sandbox_id
                }),
                timeout,
            ) {
                let st = value.get("state").and_then(Value::as_str).unwrap_or("");
                if st != "stopped" {
                    checks.push(fail(
                        "live_suspend_wake",
                        format!("expected state='stopped' after suspend, got '{st}'"),
                        Some("Report state='stopped' for suspended sandboxes.".to_owned()),
                        non_empty(stderr),
                    ));
                    ok = false;
                }
            } else {
                ok = false;
            }
        }
        if ok {
            match invoke_rpc(
                plugin,
                surface_id,
                "surface.wake",
                json!({
                    "surface_id": surface_id,
                    "operation": "wake",
                    "sandbox_id": sandbox_id,
                    "identity": sandbox_id,
                    "expires_at": expires_at
                }),
                timeout,
            ) {
                RpcOutcome::Result { .. } => {
                    checks.push(pass("live_suspend_wake", "suspend -> stopped -> wake succeeded"));
                }
                RpcOutcome::Error { error, stderr, .. } => checks.push(fail(
                    "live_suspend_wake",
                    format!("surface.wake failed: {error}"),
                    None,
                    non_empty(stderr),
                )),
                RpcOutcome::ProtocolFailure {
                    message,
                    hint,
                    stderr,
                } => checks.push(fail(
                    "live_suspend_wake",
                    message,
                    Some(hint),
                    non_empty(stderr),
                )),
            }
        }
    }

    // Always clean up with terminate -> state == missing -> second terminate
    let term1 = invoke_rpc(
        plugin,
        surface_id,
        "surface.terminate",
        json!({
            "surface_id": surface_id,
            "operation": "terminate",
            "sandbox_id": sandbox_id
        }),
        timeout,
    );
    match term1 {
        RpcOutcome::Result { .. } => {
            let post_state = invoke_rpc(
                plugin,
                surface_id,
                "surface.state",
                json!({
                    "surface_id": surface_id,
                    "operation": "state",
                    "sandbox_id": sandbox_id
                }),
                timeout,
            );
            let state_ok = matches!(
                &post_state,
                RpcOutcome::Result { value, .. } if value.get("state").and_then(Value::as_str) == Some("missing")
            );
            let term2 = invoke_rpc(
                plugin,
                surface_id,
                "surface.terminate",
                json!({
                    "surface_id": surface_id,
                    "operation": "terminate",
                    "sandbox_id": sandbox_id
                }),
                timeout,
            );
            if state_ok && matches!(term2, RpcOutcome::Result { .. }) {
                checks.push(pass(
                    "live_terminate_and_idempotency",
                    "terminate -> state='missing' -> second terminate succeeded",
                ));
            } else {
                checks.push(fail(
                    "live_terminate_and_idempotency",
                    "post-terminate state was not 'missing' or second terminate failed".to_owned(),
                    Some("Ensure terminate removes the resource so state reports 'missing' and repeat terminate calls succeed.".to_owned()),
                    None,
                ));
            }
        }
        RpcOutcome::Error { error, stderr, .. } => checks.push(fail(
            "live_terminate_and_idempotency",
            format!("surface.terminate failed: {error}"),
            None,
            non_empty(stderr),
        )),
        RpcOutcome::ProtocolFailure {
            message,
            hint,
            stderr,
        } => checks.push(fail(
            "live_terminate_and_idempotency",
            message,
            Some(hint),
            non_empty(stderr),
        )),
    }
}

fn run_live_harness_suite(
    plugin: &Path,
    surface_id: &str,
    ops: &[String],
    timeout: Duration,
    checks: &mut Vec<CheckResult>,
) {
    if !has_op(ops, "place_harness") {
        return;
    }

    let harness_id = format!("ap-verify-hrn-{}", Uuid::new_v4().simple());
    let session_id = format!("ap-verify-ses-{}", Uuid::new_v4().simple());
    let guest_auth = format!("ap-verify-guest-auth-{}", Uuid::new_v4().simple());
    let expires_at = now_unix() + 300;

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            checks.push(fail(
                "live_place_harness",
                format!("failed to bind local loopback control server: {e}"),
                None,
                None,
            ));
            return;
        }
    };
    let port = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(e) => {
            checks.push(fail(
                "live_place_harness",
                format!("failed reading loopback address: {e}"),
                None,
                None,
            ));
            return;
        }
    };
    let _ = listener.set_nonblocking(true);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_flag);
    let server_handle = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                let _ = stream.write_all(resp.as_bytes());
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let control_url = format!("http://127.0.0.1:{port}/v1/harnesses/{harness_id}/guest");
    let res = invoke_rpc(
        plugin,
        surface_id,
        "surface.place_harness",
        json!({
            "surface_id": surface_id,
            "operation": "place_harness",
            "harness_id": harness_id,
            "session_id": session_id,
            "harness": "pi",
            "interface": "interactive",
            "model_id": "verify/model",
            "resources": { "cpus": 1, "memory_mib": 512 },
            "expires_at": expires_at,
            "guest_bootstrap": {
                "command": ["ap-harness-guest", "remote", "pi", "interactive", expires_at.to_string()],
                "control_url": control_url,
                "guest_auth": guest_auth
            }
        }),
        timeout,
    );

    match res {
        RpcOutcome::Result {
            value,
            raw_stdout,
            stderr,
            ..
        } => {
            let status = value.get("status").and_then(Value::as_str).unwrap_or("");
            if raw_stdout.contains(&guest_auth) || stderr.contains(&guest_auth) {
                checks.push(fail(
                    "live_place_harness",
                    "place_harness leaked guest_bootstrap.guest_auth in stdout or stderr".to_owned(),
                    Some("Never log or echo guest_bootstrap.guest_auth.".to_owned()),
                    non_empty(stderr),
                ));
            } else if status == "starting" || status == "running" {
                checks.push(pass(
                    "live_place_harness",
                    format!("place_harness accepted guest_bootstrap (status={status})"),
                ));
            } else {
                checks.push(fail(
                    "live_place_harness",
                    format!("expected status 'starting' or 'running' from place_harness, got '{status}'"),
                    Some("Return {\"status\": \"starting\"} or {\"status\": \"running\"} from surface.place_harness.".to_owned()),
                    non_empty(stderr),
                ));
            }
            if has_op(ops, "terminate") {
                let _ = invoke_rpc(
                    plugin,
                    surface_id,
                    "surface.terminate",
                    json!({
                        "surface_id": surface_id,
                        "operation": "terminate",
                        "sandbox_id": harness_id,
                        "harness_id": harness_id
                    }),
                    timeout,
                );
            }
        }
        RpcOutcome::Error { error, stderr, .. } => checks.push(fail(
            "live_place_harness",
            format!("surface.place_harness failed: {error}"),
            Some("Boot the harness host with params.guest_bootstrap and return {\"status\": \"starting\"}.".to_owned()),
            non_empty(stderr),
        )),
        RpcOutcome::ProtocolFailure {
            message,
            hint,
            stderr,
        } => checks.push(fail(
            "live_place_harness",
            message,
            Some(hint),
            non_empty(stderr),
        )),
    }

    stop_flag.store(true, Ordering::Relaxed);
    let _ = server_handle.join();
}

fn invoke_rpc(
    plugin: &Path,
    surface_id: &str,
    method: &str,
    params: Value,
    timeout: Duration,
) -> RpcOutcome {
    let req_id = format!("verify-{}", Uuid::new_v4().simple());
    let req = json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "method": method,
        "params": params
    });

    let output = match exec_plugin_clean_env(plugin, surface_id, &req.to_string(), timeout) {
        Ok(o) => o,
        Err(e) => {
            return RpcOutcome::ProtocolFailure {
                message: format!("failed spawning plugin: {e}"),
                hint: "Check executable permissions, shebang interpreter in SAFE_PATH, and binary format.".to_owned(),
                stderr: String::new(),
            };
        }
    };

    if output.timed_out {
        return RpcOutcome::ProtocolFailure {
            message: format!("plugin timed out after {}s during {method}", timeout.as_secs()),
            hint: "Ensure the plugin reads stdin to EOF and exits after writing one JSON-RPC line to stdout.".to_owned(),
            stderr: output.stderr,
        };
    }

    if output.stdout.trim().is_empty() {
        return RpcOutcome::ProtocolFailure {
            message: format!(
                "plugin produced empty stdout during {method} (exit={:?})",
                output.status_code
            ),
            hint: "Write one JSON-RPC 2.0 response line to stdout even on error.".to_owned(),
            stderr: output.stderr,
        };
    }

    let lines: Vec<&str> = output
        .stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    let extra_stdout_lines = lines.len().saturating_sub(1);
    let first_line = lines.first().copied().unwrap_or("");
    let resp: Value = match serde_json::from_str(first_line) {
        Ok(v) => v,
        Err(e) => {
            return RpcOutcome::ProtocolFailure {
                message: format!("plugin emitted malformed JSON on stdout during {method}: {e}"),
                hint: "Keep stdout strictly reserved for JSON-RPC 2.0 responses; send debug logs to stderr.".to_owned(),
                stderr: output.stderr,
            };
        }
    };

    if resp.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || resp.get("id").and_then(Value::as_str) != Some(req_id.as_str())
    {
        return RpcOutcome::ProtocolFailure {
            message: format!(
                "invalid JSON-RPC 2.0 envelope during {method} (expected jsonrpc='2.0' and id='{req_id}')"
            ),
            hint: "Echo back \"jsonrpc\": \"2.0\" and the request's exact \"id\".".to_owned(),
            stderr: output.stderr,
        };
    }

    if let Some(error) = resp.get("error") {
        if error.is_object() {
            return RpcOutcome::Error {
                error: error.clone(),
                raw_stdout: output.stdout,
                stderr: output.stderr,
            };
        }
        return RpcOutcome::ProtocolFailure {
            message: format!("JSON-RPC 'error' field must be an object during {method}"),
            hint: "Format errors as {\"code\": -32000, \"message\": \"...\", \"data\": {\"reason_code\": \"...\"}}.".to_owned(),
            stderr: output.stderr,
        };
    }

    if let Some(result) = resp.get("result") {
        if result.is_object() {
            return RpcOutcome::Result {
                value: result.clone(),
                raw_stdout: output.stdout,
                stderr: output.stderr,
                extra_stdout_lines,
            };
        }
        return RpcOutcome::ProtocolFailure {
            message: format!("JSON-RPC 'result' field must be a JSON object during {method}"),
            hint: "Return a JSON object in \"result\".".to_owned(),
            stderr: output.stderr,
        };
    }

    RpcOutcome::ProtocolFailure {
        message: format!("JSON-RPC response missing both 'result' and 'error' during {method}"),
        hint: "Return either a 'result' object or an 'error' object.".to_owned(),
        stderr: output.stderr,
    }
}

fn exec_plugin_clean_env(
    plugin: &Path,
    surface_id: &str,
    request_line: &str,
    timeout: Duration,
) -> Result<RpcOutput> {
    let plugin_tmp = tempfile::tempdir().context("creating temporary plugin workdir")?;
    let mut child = Command::new(plugin)
        .env_clear()
        .env("PATH", SAFE_PLUGIN_PATH)
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C")
        .env("HOME", plugin_tmp.path())
        .env("TMPDIR", plugin_tmp.path())
        .env("AP_SURFACE_ID", surface_id)
        .env("AP_PLUGIN_BOUNDARY", "untrusted-provisioner")
        .current_dir(plugin_tmp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {}", plugin.display()))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "{request_line}");
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_thread = thread::spawn(move || read_bounded(stdout_pipe, MAX_RESPONSE_BYTES));
    let stderr_thread = thread::spawn(move || read_bounded(stderr_pipe, MAX_STDERR_BYTES));

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => bail!("waiting for plugin process: {e}"),
        }
    };

    let stdout = stdout_thread.join().unwrap_or_default();
    let stderr = stderr_thread.join().unwrap_or_default();

    Ok(RpcOutput {
        status_code,
        stdout,
        stderr,
        timed_out,
    })
}

fn read_bounded<R: Read>(pipe: Option<R>, max_bytes: usize) -> String {
    let Some(pipe) = pipe else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = pipe.take(max_bytes as u64).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn emit_report(
    opts: &VerifyOptions,
    operations: Vec<String>,
    checks: Vec<CheckResult>,
) -> Result<ExitCode> {
    let passed = checks.iter().filter(|c| c.status == "pass").count();
    let failed = checks.iter().filter(|c| c.status == "fail").count();
    let skipped = checks.iter().filter(|c| c.status == "skip").count();
    let ok = failed == 0;

    let report = VerifyReport {
        plugin: opts.plugin.display().to_string(),
        surface_id: opts.surface_id.clone(),
        live: opts.live,
        operations,
        passed,
        failed,
        skipped,
        ok,
        checks,
    };

    if opts.json {
        let out = serde_json::to_string_pretty(&report)?;
        writeln!(io::stdout(), "{out}")?;
    } else {
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "Surface plugin verification: {} (surface_id={}, mode={})",
            report.plugin,
            report.surface_id,
            if report.live { "offline+live" } else { "offline" }
        )?;
        if !report.operations.is_empty() {
            writeln!(out, "Operations: {}", report.operations.join(", "))?;
        }
        for check in &report.checks {
            let tag = match check.status.as_str() {
                "pass" => "PASS",
                "fail" => "FAIL",
                _ => "SKIP",
            };
            writeln!(out, "  [{tag}] {}: {}", check.name, check.detail)?;
            if let Some(hint) = &check.hint {
                writeln!(out, "         hint: {hint}")?;
            }
            if let Some(stderr) = &check.stderr {
                writeln!(out, "         stderr: {}", stderr.replace('\n', " | "))?;
            }
        }
        writeln!(
            out,
            "Summary: {} passed, {} failed, {} skipped",
            report.passed, report.failed, report.skipped
        )?;
    }

    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn has_op(ops: &[String], target: &str) -> bool {
    ops.iter().any(|op| op == target)
}

fn is_valid_reason_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    if bytes.len() < 2 || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn non_empty(s: String) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn pass(name: &str, detail: impl Into<String>) -> CheckResult {
    CheckResult {
        name: name.to_owned(),
        status: "pass".to_owned(),
        detail: detail.into(),
        hint: None,
        stderr: None,
    }
}

fn skip(name: &str, detail: impl Into<String>) -> CheckResult {
    CheckResult {
        name: name.to_owned(),
        status: "skip".to_owned(),
        detail: detail.into(),
        hint: None,
        stderr: None,
    }
}

fn fail(
    name: &str,
    detail: impl Into<String>,
    hint: Option<String>,
    stderr: Option<String>,
) -> CheckResult {
    CheckResult {
        name: name.to_owned(),
        status: "fail".to_owned(),
        detail: detail.into(),
        hint,
        stderr,
    }
}
