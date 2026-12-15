use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[allow(dead_code)]
pub const SUPPORTED_HARNESSES: &[&str] = &["pi", "claude", "codex", "agy"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessAdapterSpec {
    pub harness: String,
    pub interface: String,
    pub session_id: String,
    pub model_id: String,
    pub model_url: String,
    pub sandbox: bool,
    pub sandbox_endpoint: Option<String>,
    pub mcp_url: Option<String>,
    pub mcp_servers: Vec<String>,
    pub project: Option<String>,
    pub repository: Option<String>,
    pub thinking_level: Option<String>,
    pub runs_outside_sandbox: bool,
}

#[allow(dead_code)]
pub fn is_supported_harness(harness: &str) -> bool {
    SUPPORTED_HARNESSES.contains(&harness)
}

pub fn validate_harness_interface(harness: &str, interface: &str) -> Result<()> {
    ensure!(
        matches!(
            (harness, interface),
            ("pi", "tui" | "rpc")
                | ("claude", "tui" | "stream-json")
                | ("codex", "tui" | "rpc" | "stream-json")
                | ("agy", "tui" | "rpc" | "stream-json")
        ),
        "unsupported harness/interface combination: ({harness}, {interface})"
    );
    Ok(())
}

pub fn default_model_url(harness: &str) -> &'static str {
    match harness {
        "pi" | "codex" | "agy" => "http://127.0.0.1:18267/v1",
        _ => "http://127.0.0.1:18267",
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_adapter_launch_spec(
    harness: &str,
    interface: &str,
    session_id: &str,
    model_id: &str,
    model_url: Option<&str>,
    sandbox_endpoint: Option<&str>,
    mcp_url: Option<&str>,
    mcp_servers: &[String],
) -> Result<HarnessAdapterSpec> {
    validate_harness_interface(harness, interface)?;
    ensure!(!session_id.trim().is_empty(), "session_id must not be empty");
    ensure!(
        (1..=200).contains(&model_id.len()) && model_id.bytes().all(|b| b.is_ascii_graphic()),
        "invalid model_id"
    );

    let resolved_model_url = model_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default_model_url(harness))
        .to_owned();
    let sandbox_ep = sandbox_endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let resolved_mcp_url = mcp_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let resolved_servers: Vec<String> = if resolved_mcp_url.is_some() {
        mcp_servers
            .iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        Vec::new()
    };

    Ok(HarnessAdapterSpec {
        harness: harness.to_owned(),
        interface: interface.to_owned(),
        session_id: session_id.to_owned(),
        model_id: model_id.to_owned(),
        model_url: resolved_model_url,
        sandbox: sandbox_ep.is_some(),
        sandbox_endpoint: sandbox_ep,
        mcp_url: resolved_mcp_url,
        mcp_servers: resolved_servers,
        project: None,
        repository: None,
        thinking_level: None,
        runs_outside_sandbox: true,
    })
}

impl HarnessAdapterSpec {
    pub fn with_context(
        mut self,
        project: Option<&str>,
        repository: Option<&str>,
        thinking_level: Option<&str>,
    ) -> Self {
        self.project = project
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        self.repository = repository
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        self.thinking_level = thinking_level
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        self
    }

    pub fn session_config_json(&self) -> serde_json::Value {
        let mut session = serde_json::json!({
            "session_id": self.session_id,
            "sandbox": self.sandbox,
            "model_id": self.model_id,
            "model_url": self.model_url,
        });
        if let Some(obj) = session.as_object_mut() {
            if let Some(mcp_url) = self.mcp_url.as_deref() {
                obj.insert("mcp_url".into(), serde_json::json!(mcp_url));
                if !self.mcp_servers.is_empty() {
                    obj.insert("mcp_servers".into(), serde_json::json!(self.mcp_servers));
                }
            }
            if let Some(project) = self.project.as_deref() {
                obj.insert("project".into(), serde_json::json!(project));
            }
            if let Some(repository) = self.repository.as_deref() {
                obj.insert("repository".into(), serde_json::json!(repository));
            }
            if let Some(thinking_level) = self.thinking_level.as_deref() {
                obj.insert("thinking_level".into(), serde_json::json!(thinking_level));
            }
        }
        session
    }
}
