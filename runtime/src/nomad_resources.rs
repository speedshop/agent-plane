use crate::lease::Lease;
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Nomad expresses CPU allocation in MHz; map each requested vCPU to 1000 MHz.
pub const MHZ_PER_CPU: u32 = 1000;

/// Compute dynamic Nomad dispatch metadata parameters for a requested CPU/memory profile.
pub fn dispatch_meta_for_resources(cpus: u32, memory_mib: u32) -> BTreeMap<String, String> {
    let mut meta = BTreeMap::new();
    meta.insert(
        "cpu_mhz".to_string(),
        cpus.saturating_mul(MHZ_PER_CPU).to_string(),
    );
    meta.insert("cpus".to_string(), cpus.to_string());
    meta.insert("memory_mb".to_string(), memory_mib.to_string());
    meta.insert("memory_mib".to_string(), memory_mib.to_string());
    meta
}

/// Merge dynamic resource parameters from a verified Broker lease into Nomad dispatch metadata,
/// preserving any existing metadata keys (such as `placement` or job-specific fields).
pub fn dispatch_meta_for_lease(
    lease: &Lease,
    existing_meta: Option<&BTreeMap<String, String>>,
) -> BTreeMap<String, String> {
    let mut meta = existing_meta.cloned().unwrap_or_default();
    meta.entry("placement".to_string())
        .or_insert_with(|| lease.sub.clone());
    meta.extend(dispatch_meta_for_resources(
        u32::from(lease.cpus),
        lease.memory_mib,
    ));
    meta
}

/// Build the JSON payload (`{"Meta": ...}`) for a Nomad parameterized job dispatch request
/// with dynamic CPU and memory metadata while keeping existing keys intact.
pub fn build_dispatch_payload(
    placement: &str,
    cpus: u32,
    memory_mib: u32,
    extra_meta: Option<&BTreeMap<String, String>>,
) -> Value {
    let mut meta = extra_meta.cloned().unwrap_or_default();
    meta.insert("placement".to_string(), placement.to_string());
    meta.extend(dispatch_meta_for_resources(cpus, memory_mib));
    json!({ "Meta": meta })
}
