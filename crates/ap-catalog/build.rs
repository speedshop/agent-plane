use serde::Deserialize;
use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
struct AdapterManifest {
    harness: String,
    display_name: String,
    #[serde(default)]
    order: Option<u32>,
    adapter_protocol: String,
    runs_outside_sandbox: bool,
    local_execution_disabled: bool,
    sandbox_optional: bool,
    dockerfile: String,
    launcher: String,
    guest_entrypoint: String,
    supported_interfaces: Vec<String>,
    default_model_path: String,
}

fn find_harnesses_dir(manifest_dir: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let candidate = manifest_dir.join("../../harnesses");
    if candidate.is_dir() {
        return Ok(candidate);
    }
    Err(format!(
        "Could not locate harnesses directory at {}",
        candidate.display()
    )
    .into())
}

fn validate_manifest(dir_name: &str, m: &AdapterManifest) -> Result<(), Box<dyn Error>> {
    if m.harness != dir_name {
        return Err(format!(
            "Manifest harness mismatch in harnesses/{dir_name}/adapter.json: got {:?}",
            m.harness
        )
        .into());
    }
    if m.display_name.trim().is_empty() {
        return Err(format!("Harness {} missing display_name", m.harness).into());
    }
    if m.adapter_protocol.trim().is_empty() {
        return Err(format!("Harness {} missing adapter_protocol", m.harness).into());
    }
    if !m.runs_outside_sandbox {
        return Err(format!(
            "Harness {} must declare runs_outside_sandbox: true",
            m.harness
        )
        .into());
    }
    if !m.local_execution_disabled {
        return Err(format!(
            "Harness {} must declare local_execution_disabled: true",
            m.harness
        )
        .into());
    }
    if !m.sandbox_optional {
        return Err(format!("Harness {} must declare sandbox_optional: true", m.harness).into());
    }
    if m.dockerfile.trim().is_empty()
        || m.launcher.trim().is_empty()
        || m.guest_entrypoint.trim().is_empty()
    {
        return Err(format!(
            "Harness {} must declare dockerfile, launcher, and guest_entrypoint",
            m.harness
        )
        .into());
    }
    if m.supported_interfaces.is_empty() {
        return Err(format!(
            "Harness {} must declare non-empty supported_interfaces",
            m.harness
        )
        .into());
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let harnesses_dir = find_harnesses_dir(&manifest_dir)?;
    println!("cargo:rerun-if-changed={}", harnesses_dir.display());

    let mut manifests: Vec<AdapterManifest> = Vec::new();
    for entry_res in fs::read_dir(&harnesses_dir)? {
        let entry = entry_res?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let adapter_path = path.join("adapter.json");
        if !adapter_path.is_file() {
            continue;
        }
        println!("cargo:rerun-if-changed={}", adapter_path.display());
        let dir_name = entry.file_name().to_string_lossy().into_owned();
        let raw = fs::read_to_string(&adapter_path)?;
        let manifest: AdapterManifest = serde_json::from_str(&raw)?;
        validate_manifest(&dir_name, &manifest)?;
        manifests.push(manifest);
    }

    if manifests.is_empty() {
        return Err(format!(
            "No harnesses/*/adapter.json manifests found under {}",
            harnesses_dir.display()
        )
        .into());
    }

    manifests.sort_by(|a, b| {
        a.order
            .unwrap_or(u32::MAX)
            .cmp(&b.order.unwrap_or(u32::MAX))
            .then_with(|| a.harness.cmp(&b.harness))
    });

    #[derive(Deserialize)]
    struct Profile {
        cpus: u8,
        memory_mib: u32,
    }
    let profile: Profile = serde_json::from_slice(&fs::read(harnesses_dir.join("profile.json"))?)?;
    if profile.cpus == 0 || profile.memory_mib == 0 {
        return Err("invalid harness profile".into());
    }
    let mut out = String::new();
    writeln!(out, "pub const CPUS: u8 = {};", profile.cpus)?;
    writeln!(out, "pub const MEMORY_MIB: u32 = {};", profile.memory_mib)?;
    writeln!(
        out,
        "pub const HARNESS_DESCRIPTORS: &[HarnessDescriptor] = &["
    )?;
    for m in &manifests {
        let ifaces: Vec<String> = m
            .supported_interfaces
            .iter()
            .map(|s| format!("{s:?}"))
            .collect();
        let default_model_url = format!("http://127.0.0.1:18267{}", m.default_model_path);
        writeln!(out, "    HarnessDescriptor {{")?;
        writeln!(out, "        harness: {:?},", m.harness)?;
        writeln!(out, "        display_name: {:?},", m.display_name)?;
        writeln!(out, "        adapter_protocol: {:?},", m.adapter_protocol)?;
        writeln!(
            out,
            "        runs_outside_sandbox: {},",
            m.runs_outside_sandbox
        )?;
        writeln!(
            out,
            "        local_execution_disabled: {},",
            m.local_execution_disabled
        )?;
        writeln!(out, "        sandbox_optional: {},", m.sandbox_optional)?;
        writeln!(out, "        dockerfile: {:?},", m.dockerfile)?;
        writeln!(out, "        launcher: {:?},", m.launcher)?;
        writeln!(out, "        guest_entrypoint: {:?},", m.guest_entrypoint)?;
        writeln!(
            out,
            "        supported_interfaces: &[{}],",
            ifaces.join(", ")
        )?;
        writeln!(
            out,
            "        default_model_path: {:?},",
            m.default_model_path
        )?;
        writeln!(out, "        default_model_url: {:?},", default_model_url)?;
        writeln!(out, "    }},")?;
    }
    writeln!(out, "];")?;

    let names: Vec<String> = manifests
        .iter()
        .map(|m| format!("{:?}", m.harness))
        .collect();
    writeln!(
        out,
        "pub const SUPPORTED_HARNESSES: &[&str] = &[{}];",
        names.join(", ")
    )?;

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    fs::write(out_dir.join("harnesses_generated.rs"), out)?;
    Ok(())
}
