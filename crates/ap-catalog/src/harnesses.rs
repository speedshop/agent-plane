use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HarnessDescriptor {
    pub harness: &'static str,
    pub display_name: &'static str,
    pub adapter_protocol: &'static str,
    pub runs_outside_sandbox: bool,
    pub local_execution_disabled: bool,
    pub sandbox_optional: bool,
    pub dockerfile: &'static str,
    pub launcher: &'static str,
    pub guest_entrypoint: &'static str,
    pub supported_interfaces: &'static [&'static str],
    pub default_model_path: &'static str,
    pub default_model_url: &'static str,
}

include!(concat!(env!("OUT_DIR"), "/harnesses_generated.rs"));

pub fn find_harness(name: &str) -> Option<&'static HarnessDescriptor> {
    HARNESS_DESCRIPTORS.iter().find(|d| d.harness == name)
}

pub fn is_supported_harness(name: &str) -> bool {
    find_harness(name).is_some()
}

pub fn supports_interface(harness: &str, interface: &str) -> bool {
    find_harness(harness)
        .is_some_and(|d| d.supported_interfaces.contains(&interface))
}

pub fn default_model_url(harness: &str) -> &'static str {
    find_harness(harness)
        .map(|d| d.default_model_url)
        .unwrap_or("http://127.0.0.1:18267")
}
