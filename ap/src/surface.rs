use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
};

use crate::client::{ClientHome, Dispatcher, REQUEST_LIMIT, read_response, write_output};

const SURFACES_PATH: &str = "/v1/surfaces";
const PLUGINS_DIR: &str = "plugins";
const SURFACES_REGISTRY_FILE: &str = "surfaces.json";
const MAX_CREDENTIAL_BYTES: u64 = 64 * 1024;
pub(crate) const MANDATORY_OPERATIONS: &[&str] = &[
    "create",
    "state",
    "exec_bounded",
    "read_file",
    "write_file",
    "terminate",
];
pub(crate) const OPTIONAL_OPERATIONS: &[&str] = &[
    "prepare_image",
    "suspend",
    "wake",
    "snapshot",
    "place_harness",
    "egress_policy",
    "preview_tunnel",
];
pub(crate) const ALL_OPERATIONS: &[&str] = &[
    "create",
    "state",
    "exec_bounded",
    "read_file",
    "write_file",
    "terminate",
    "prepare_image",
    "suspend",
    "wake",
    "snapshot",
    "place_harness",
    "egress_policy",
    "preview_tunnel",
];
pub(crate) const SAFE_PLUGIN_PATH: &str =
    "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin:/run/current-system/sw/bin";

pub struct AddSurfaceOptions {
    pub name: String,
    pub stdin: bool,
    pub kind: Option<String>,
    pub provider: Option<String>,
    pub tier: Option<String>,
    pub os: Option<String>,
    pub arch: Option<String>,
    pub runtimes: Vec<String>,
    pub features: Vec<String>,
    pub optional_operations: Vec<String>,
    pub plugin_source: Option<PathBuf>,
    pub plugin_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PluginDescriptor {
    protocol: String,
    path: String,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalSurfaceDescriptor {
    id: String,
    kind: String,
    provider: String,
    tier: String,
    os: String,
    arch: String,
    runtimes: Vec<String>,
    features: Vec<String>,
    workloads: Vec<String>,
    optional_operations: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    plugin: Option<PluginDescriptor>,
}

#[derive(Debug, Deserialize)]
struct BrokerSurfaceRecord {
    name: String,
    kind: String,
    provider: String,
    tier: String,
    #[serde(default)]
    runtimes: Vec<String>,
    #[serde(default)]
    features: Vec<String>,
    #[serde(default)]
    optional_operations: Vec<String>,
    #[serde(default)]
    credential_configured: bool,
    #[serde(default)]
    status: String,
}

#[derive(Debug, Deserialize)]
struct BrokerSurfaceListResponse {
    surfaces: Vec<BrokerSurfaceRecord>,
}

pub fn run_add(home: &Path, uid: u32, opts: AddSurfaceOptions) -> Result<ExitCode> {
    ensure!(
        valid_surface_id(&opts.name),
        "surface name must match [a-z0-9][a-z0-9._-]{{0,63}}"
    );
    ensure!(
        opts.stdin,
        "surface host/provider credentials must be supplied on stdin via --stdin, never as command-line arguments"
    );

    let provider = opts
        .provider
        .as_deref()
        .unwrap_or(opts.name.as_str())
        .trim()
        .to_ascii_lowercase();
    ensure!(
        valid_surface_id(&provider),
        "provider must match [a-z0-9][a-z0-9._-]{{0,63}}"
    );

    let kind = infer_kind(opts.kind.as_deref(), &provider, opts.plugin_source.is_some())?;
    let tier = infer_tier(opts.tier.as_deref(), &kind)?;
    let os = opts.os.unwrap_or_else(|| "linux".to_owned()).to_ascii_lowercase();
    let arch = opts.arch.unwrap_or_else(|| "amd64".to_owned()).to_ascii_lowercase();

    let runtimes = if opts.runtimes.is_empty() {
        default_runtimes_for(&kind)
    } else {
        normalize_csv_list(&opts.runtimes)
    };
    let features = normalize_csv_list(&opts.features);
    let mut optional_operations = normalize_csv_list(&opts.optional_operations);
    validate_optional_operations(&optional_operations)?;

    let raw_credential = read_credential_from_stdin()?;

    let client_home = ClientHome::open(home, uid)?;
    let config = client_home.config()?;
    let api = Dispatcher::open_broker(&client_home, &config)?;

    let mut workloads = vec!["sandbox".to_owned(), "harness".to_owned()];

    let plugin_descriptor = if let Some(source_path) = opts.plugin_source.as_deref() {
        let expected_sha = opts
            .plugin_sha256
            .as_deref()
            .context("--plugin-sha256 is required when installing an external plugin via --plugin-source")?;
        let installed = install_and_verify_plugin(home, uid, &opts.name, source_path, expected_sha)?;
        let (probed_ops, probed_optional) = probe_plugin_capabilities(&installed.path, &opts.name)?;
        if optional_operations.is_empty() {
            optional_operations = probed_optional;
        }
        workloads = infer_workloads_from_operations(&probed_ops);
        Some(installed)
    } else {
        ensure!(
            opts.plugin_sha256.is_none(),
            "--plugin-sha256 requires --plugin-source"
        );
        None
    };

    let mut broker_payload = json!({
        "name": opts.name,
        "compartment": config.compartment,
        "kind": kind,
        "provider": provider,
        "tier": tier,
        "os": os,
        "arch": arch,
        "runtimes": runtimes,
        "features": features,
        "workloads": workloads,
        "optional_operations": optional_operations,
        "credential": raw_credential,
    });
    if let Some(plugin) = &plugin_descriptor {
        broker_payload["plugin"] = json!({
            "protocol": plugin.protocol,
            "path": plugin.path,
            "sha256": plugin.sha256,
        });
    }

    let response = api.post(SURFACES_PATH, broker_payload.to_string());
    let created: BrokerSurfaceRecord =
        read_response(response).map_err(|err| err.for_operation("surface add"))?;

    let descriptor = LocalSurfaceDescriptor {
        id: created.name.clone(),
        kind: created.kind.clone(),
        provider: created.provider.clone(),
        tier: created.tier.clone(),
        os,
        arch,
        runtimes: created.runtimes.clone(),
        features: created.features.clone(),
        workloads,
        optional_operations: created.optional_operations.clone(),
        plugin: plugin_descriptor,
    };
    upsert_local_surface_descriptor(home, &descriptor)?;

    let ops_summary = if created.optional_operations.is_empty() {
        "none".to_owned()
    } else {
        created.optional_operations.join(",")
    };
    let output = format!(
        "Surface {} enrolled (kind={} provider={} tier={} optional_ops={} credential={})\n",
        created.name,
        created.kind,
        created.provider,
        created.tier,
        ops_summary,
        if created.credential_configured {
            "broker-stored"
        } else {
            "none"
        }
    );
    write_output(io::stdout().lock(), &output)?;
    Ok(ExitCode::SUCCESS)
}

pub fn run_list(home: &Path, uid: u32) -> Result<ExitCode> {
    let client_home = ClientHome::open(home, uid)?;
    let config = client_home.config()?;
    let api = Dispatcher::open_broker(&client_home, &config)?;

    let response = api.get(SURFACES_PATH, REQUEST_LIMIT);
    let listed: BrokerSurfaceListResponse =
        read_response(response).map_err(|err| err.for_operation("surface list"))?;

    let mut output = String::new();
    if listed.surfaces.is_empty() {
        output.push_str("No enrolled compute surfaces.\n");
    } else {
        for s in listed.surfaces {
            let status = if s.status.is_empty() {
                "active"
            } else {
                s.status.as_str()
            };
            let runtimes = if s.runtimes.is_empty() {
                "-".to_owned()
            } else {
                s.runtimes.join(",")
            };
            let ops = if s.optional_operations.is_empty() {
                "-".to_owned()
            } else {
                s.optional_operations.join(",")
            };
            output.push_str(&format!(
                "{} kind={} provider={} tier={} status={} runtimes={} optional_ops={} credential={}\n",
                s.name,
                s.kind,
                s.provider,
                s.tier,
                status,
                runtimes,
                ops,
                if s.credential_configured {
                    "configured"
                } else {
                    "none"
                }
            ));
        }
    }
    write_output(io::stdout().lock(), &output)?;
    Ok(ExitCode::SUCCESS)
}

fn install_and_verify_plugin(
    home: &Path,
    uid: u32,
    surface_name: &str,
    source_path: &Path,
    expected_sha256: &str,
) -> Result<PluginDescriptor> {
    let expected = expected_sha256.trim().to_ascii_lowercase();
    ensure!(
        expected.len() == 64 && expected.bytes().all(|b| b.is_ascii_hexdigit()),
        "--plugin-sha256 must be a 64-character hex SHA-256 digest"
    );
    ensure!(
        source_path.is_file(),
        "plugin source file not found: {}",
        source_path.display()
    );

    let bytes = fs::read(source_path)
        .with_context(|| format!("reading plugin binary {}", source_path.display()))?;
    let actual = format!("{:x}", Sha256::digest(&bytes));
    ensure!(
        actual == expected,
        "plugin SHA-256 verification failed for {}: expected {}, got {}",
        source_path.display(),
        expected,
        actual
    );

    let plugins_dir = crate::ensure_private_dir(&home.join(PLUGINS_DIR), uid)?;
    let dest = plugins_dir.join(surface_name);
    crate::write_atomic_file(&dest, &bytes, 0o700)?;

    let canonical = dest.canonicalize().unwrap_or(dest);
    Ok(PluginDescriptor {
        protocol: "jsonrpc-2.0".to_owned(),
        path: canonical.to_string_lossy().into_owned(),
        sha256: actual,
    })
}

fn probe_plugin_capabilities(
    plugin_path: &str,
    surface_name: &str,
) -> Result<(Vec<String>, Vec<String>)> {
    let req = json!({
        "jsonrpc": "2.0",
        "id": "cap-probe-1",
        "method": "surface.capabilities",
        "params": { "surface_id": surface_name }
    });
    let plugin_tmp =
        tempfile::tempdir().context("creating temporary directory for plugin capability probe")?;
    let mut child = Command::new(plugin_path)
        .env_clear()
        .env("PATH", SAFE_PLUGIN_PATH)
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C")
        .env("HOME", plugin_tmp.path())
        .env("TMPDIR", plugin_tmp.path())
        .env("AP_SURFACE_ID", surface_name)
        .env("AP_PLUGIN_BOUNDARY", "untrusted-provisioner")
        .current_dir(plugin_tmp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning plugin {plugin_path} for capability probe"))?;

    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{}", req)?;
    }
    let output = child
        .wait_with_output()
        .with_context(|| format!("waiting for plugin {plugin_path} capability probe"))?;
    let stderr_snippet = String::from_utf8_lossy(&output.stderr);
    let stderr_trimmed = stderr_snippet.trim();
    ensure!(
        output.status.success(),
        "plugin capability probe failed with exit status {:?}{}",
        output.status.code(),
        if stderr_trimmed.is_empty() {
            String::new()
        } else {
            format!(" (stderr: {stderr_trimmed})")
        }
    );

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let first_line = stdout_str
        .lines()
        .next()
        .context("plugin returned empty output during surface.capabilities probe")?;
    let resp: Value = serde_json::from_str(first_line)
        .context("plugin returned invalid JSON during surface.capabilities probe")?;
    ensure!(
        resp.get("jsonrpc").and_then(Value::as_str) == Some("2.0"),
        "plugin capability probe must return a JSON-RPC 2.0 envelope"
    );
    ensure!(
        resp.get("id").and_then(Value::as_str) == Some("cap-probe-1"),
        "plugin capability probe response id mismatch"
    );
    let result = resp
        .get("result")
        .and_then(Value::as_object)
        .context("plugin capability probe missing result object")?;

    if let Some(ops_arr) = result.get("operations").and_then(Value::as_array) {
        let mut operations: Vec<String> = Vec::new();
        for item in ops_arr {
            let op = item
                .as_str()
                .context("plugin capabilities.operations entries must be strings")?
                .trim()
                .to_ascii_lowercase();
            if !op.is_empty() && !operations.contains(&op) {
                operations.push(op);
            }
        }
        ensure!(
            !operations.is_empty(),
            "plugin capabilities.operations must advertise at least one operation"
        );
        validate_all_operations(&operations)?;
        let optional = operations
            .iter()
            .filter(|op| OPTIONAL_OPERATIONS.contains(&op.as_str()))
            .cloned()
            .collect();
        return Ok((operations, optional));
    }

    let mandatory: Vec<String> = result
        .get("mandatory")
        .and_then(Value::as_array)
        .context(
            "plugin capabilities must include either an 'operations' array or legacy 'mandatory' array",
        )?
        .iter()
        .filter_map(|v| v.as_str().map(|s| s.trim().to_ascii_lowercase()))
        .collect();
    for op in MANDATORY_OPERATIONS {
        ensure!(
            mandatory.iter().any(|m| m == op),
            "plugin does not advertise mandatory operation '{op}'"
        );
    }

    let optional: Vec<String> = result
        .get("optional")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_ascii_lowercase()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    validate_optional_operations(&optional)?;

    let mut operations: Vec<String> = MANDATORY_OPERATIONS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    for op in &optional {
        if !operations.contains(op) {
            operations.push(op.clone());
        }
    }
    Ok((operations, optional))
}

fn infer_workloads_from_operations(operations: &[String]) -> Vec<String> {
    let mut workloads = Vec::new();
    let has_sandbox = operations.iter().any(|op| op == "create");
    let has_harness = operations.iter().any(|op| op == "place_harness");
    if has_sandbox {
        workloads.push("sandbox".to_owned());
    }
    if has_harness {
        workloads.push("harness".to_owned());
    }
    if workloads.is_empty() {
        workloads.push("sandbox".to_owned());
    }
    workloads
}

fn validate_all_operations(ops: &[String]) -> Result<()> {
    for op in ops {
        ensure!(
            ALL_OPERATIONS.contains(&op.as_str()),
            "unknown compute surface operation {op:?}; allowed: {}",
            ALL_OPERATIONS.join(", ")
        );
    }
    Ok(())
}

fn upsert_local_surface_descriptor(home: &Path, descriptor: &LocalSurfaceDescriptor) -> Result<()> {
    let path = home.join(SURFACES_REGISTRY_FILE);
    let mut existing: Vec<LocalSurfaceDescriptor> = if path.try_exists()? {
        let bytes = fs::read(&path)?;
        serde_json::from_slice(&bytes).unwrap_or_default()
    } else {
        Vec::new()
    };

    if let Some(pos) = existing.iter().position(|s| s.id == descriptor.id) {
        existing[pos] = descriptor.clone();
    } else {
        existing.push(descriptor.clone());
    }

    let data = serde_json::to_vec_pretty(&existing)?;
    crate::write_atomic_file(&path, &data, 0o600)
}

fn read_credential_from_stdin() -> Result<String> {
    let mut buf = Vec::new();
    io::stdin()
        .take(MAX_CREDENTIAL_BYTES + 1)
        .read_to_end(&mut buf)
        .context("reading surface credential from stdin")?;
    ensure!(
        buf.len() as u64 <= MAX_CREDENTIAL_BYTES,
        "surface credential on stdin exceeds {} bytes",
        MAX_CREDENTIAL_BYTES
    );
    let raw = String::from_utf8(buf).context("surface credential must be valid UTF-8")?;
    let trimmed = raw.trim();
    ensure!(
        !trimmed.is_empty(),
        "surface credential on stdin must not be empty"
    );

    if trimmed.starts_with('{')
        && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed)
        && let Some(cred) = map.get("credential").and_then(Value::as_str)
    {
        let c = cred.trim();
        ensure!(
            !c.is_empty(),
            "credential field in stdin JSON must not be empty"
        );
        return Ok(c.to_owned());
    }
    Ok(trimmed.to_owned())
}

fn valid_surface_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-')
}

fn infer_kind(explicit: Option<&str>, provider: &str, has_plugin: bool) -> Result<String> {
    let kind = if let Some(k) = explicit {
        k.trim().to_ascii_lowercase()
    } else if provider.contains("nomad") {
        "nomad".to_owned()
    } else if provider.contains("k8s") || provider.contains("kube") {
        "kubernetes".to_owned()
    } else if provider.contains("kvm") || provider.contains("local") {
        "local".to_owned()
    } else if provider.contains("modal")
        || provider.contains("fly")
        || provider.contains("daytona")
        || has_plugin
    {
        "elastic".to_owned()
    } else {
        "local".to_owned()
    };

    ensure!(
        matches!(
            kind.as_str(),
            "local" | "nomad" | "kubernetes" | "elastic" | "plugin"
        ),
        "invalid --kind {kind:?}; expected one of: local, nomad, kubernetes, elastic, plugin"
    );
    Ok(kind)
}

fn infer_tier(explicit: Option<&str>, kind: &str) -> Result<String> {
    let tier = match explicit {
        Some(t) => t.trim().to_ascii_lowercase(),
        None => {
            if kind == "elastic" || kind == "plugin" {
                "elastic".to_owned()
            } else {
                "owned".to_owned()
            }
        }
    };
    ensure!(
        tier == "owned" || tier == "elastic",
        "invalid --tier {tier:?}; expected 'owned' or 'elastic'"
    );
    Ok(tier)
}

fn default_runtimes_for(kind: &str) -> Vec<String> {
    match kind {
        "local" => vec!["smolvm".to_owned()],
        "nomad" => vec!["smolvm".to_owned(), "docker".to_owned()],
        "kubernetes" => vec!["kata".to_owned()],
        _ => vec!["cloud".to_owned()],
    }
}

fn normalize_csv_list(items: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        for part in item.split(',') {
            let trimmed = part.trim().to_ascii_lowercase();
            if !trimmed.is_empty() && !out.contains(&trimmed) {
                out.push(trimmed);
            }
        }
    }
    out
}

fn validate_optional_operations(ops: &[String]) -> Result<()> {
    for op in ops {
        ensure!(
            OPTIONAL_OPERATIONS.contains(&op.as_str()),
            "unknown optional operation {op:?}; allowed: {}",
            OPTIONAL_OPERATIONS.join(", ")
        );
    }
    Ok(())
}
