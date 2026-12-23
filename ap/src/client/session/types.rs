use crate::client::{
    ClientConfig, ClientHome, Dispatcher, DispatcherError, REQUEST_LIMIT, pane, read_response,
    valid_id, valid_repository, workspace::required_option,
};
use crate::hosted::Harness;
use anyhow::{Context, Result, bail, ensure};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use std::io::{self, Write};

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Interface {
    Tui,
    Rpc,
    StreamJson,
}

impl Interface {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Tui => "tui",
            Self::Rpc => "rpc",
            Self::StreamJson => "stream-json",
        }
    }

    pub(super) fn parse(value: &str) -> Result<Self> {
        match value {
            "tui" => Ok(Self::Tui),
            "rpc" => Ok(Self::Rpc),
            "stream-json" => Ok(Self::StreamJson),
            _ => bail!("--interface must be tui, rpc or stream-json"),
        }
    }

    pub(super) fn structured(self) -> Result<Self> {
        ensure!(self != Self::Tui, "--interface must be rpc or stream-json");
        Ok(self)
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(super) struct Selection {
    pub(super) harness: Harness,
    pub(super) interface: Interface,
    pub(super) model_id: String,
}

impl Selection {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            ap_catalog::harnesses::supports_interface(self.harness.name(), self.interface.name()),
            "--interface must be {} for {}",
            ap_catalog::harnesses::find_harness(self.harness.name())
                .context("unsupported harness")?
                .supported_interfaces
                .join(" or "),
            self.harness.name()
        );
        ensure!(
            crate::hosted::valid_model_id(&self.model_id),
            "invalid hosted model ID"
        );
        Ok(())
    }

    fn require_configured(&self, config: &ClientConfig) -> Result<()> {
        ensure!(
            configured_model(config, self.harness)? == self.model_id,
            "client.json model for {} does not match the session model",
            self.harness.name()
        );
        Ok(())
    }

    pub(super) fn require_configured_for_stage(
        &self,
        config: &ClientConfig,
        catalog_resolved: bool,
    ) -> Result<()> {
        if !catalog_resolved {
            return self.require_configured(config);
        }
        if let Some(configured) = config
            .models
            .as_ref()
            .and_then(|models| models.for_harness(self.harness.name()))
        {
            ensure!(
                configured == self.model_id,
                "client.json model for {} does not match the session model",
                self.harness.name()
            );
        }
        Ok(())
    }

    pub(super) fn require_interface(&self, expected: Option<Interface>) -> Result<()> {
        if let Some(expected) = expected {
            ensure!(
                self.interface == expected,
                "session interface is {}; expected {}",
                self.interface.name(),
                expected.name()
            );
        }
        Ok(())
    }

    pub(super) fn terminal(&self) -> Result<()> {
        if self.interface == Interface::Tui {
            pane::require_terminal()?;
        }
        Ok(())
    }
}

fn configured_model(config: &ClientConfig, harness: Harness) -> Result<&str> {
    config
        .models
        .as_ref()
        .and_then(|models| models.for_harness(harness.name()))
        .with_context(|| format!("client.json models must configure {}", harness.name()))
}

pub(super) fn resolve_model_id(
    home: &ClientHome,
    config: &ClientConfig,
    dispatcher: &mut Option<Dispatcher>,
    harness: Harness,
    repository: &str,
    project: &str,
    template: Option<&str>,
) -> Result<(String, bool)> {
    if let Some(model) = config
        .models
        .as_ref()
        .and_then(|models| models.for_harness(harness.name()))
    {
        return Ok((model.to_owned(), false));
    }

    let api = match dispatcher {
        Some(existing) => existing,
        None => dispatcher.insert(Dispatcher::open(home, config)?),
    };
    let scope_param = if valid_repository(repository) {
        format!("repository={}", crate::models::url_encode(repository))
    } else {
        format!("project={}", crate::models::url_encode(project))
    };
    let mut path = format!("/v1/models?{scope_param}&harness={}", harness.name());
    if let Some(name) = template {
        path.push_str("&template=");
        path.push_str(&crate::models::url_encode(name));
    }

    #[derive(Deserialize)]
    struct DefaultModel {
        model: Option<String>,
    }
    #[derive(Deserialize)]
    struct ModelEntry {
        id: String,
    }
    #[derive(Deserialize)]
    struct ModelsResponse {
        #[serde(default)]
        default: Option<DefaultModel>,
        #[serde(default)]
        models: Vec<ModelEntry>,
    }

    let payload: ModelsResponse = match read_response(api.get(&path, REQUEST_LIMIT)) {
        Ok(payload) => payload,
        Err(DispatcherError::Status(StatusCode::SERVICE_UNAVAILABLE, _)) => {
            bail!("client.json models must configure {}", harness.name());
        }
        Err(error) => return Err(error.for_operation("model resolution")),
    };
    let model_id = payload
        .default
        .and_then(|d| d.model)
        .filter(|m| !m.trim().is_empty())
        .or_else(|| {
            payload
                .models
                .into_iter()
                .map(|m| m.id)
                .find(|m| !m.trim().is_empty())
        })
        .with_context(|| {
            format!(
                "Dispatcher returned no default model for harness {}",
                harness.name()
            )
        })?;
    ensure!(
        crate::hosted::valid_model_id(&model_id),
        "Dispatcher returned an invalid model ID"
    );
    Ok((model_id, true))
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
pub(super) struct Placement {
    pub(super) session_id: String,
    #[serde(flatten)]
    pub(super) selection: Selection,
    #[serde(deserialize_with = "required_option")]
    pub(super) sandbox_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) workspace_seconds: Option<u64>,
    #[serde(deserialize_with = "required_option")]
    pub(super) resume_from: Option<String>,
}

impl Placement {
    pub(super) fn launch_sandbox_id(&self) -> Option<&str> {
        self.sandbox_id
            .as_deref()
            .filter(|_| self.workspace_seconds.is_none())
    }

    pub(super) fn same_launch(&self, other: &Self) -> bool {
        self.session_id == other.session_id
            && self.selection == other.selection
            && self.launch_sandbox_id() == other.launch_sandbox_id()
            && self.workspace_seconds == other.workspace_seconds
            && self.resume_from == other.resume_from
    }

    pub(super) fn validate(&self, session: &str) -> Result<()> {
        ensure!(
            self.session_id == session
                && valid_id(session)
                && self.sandbox_id.as_deref().is_none_or(valid_id)
                && self
                    .workspace_seconds
                    .is_none_or(|seconds| (1..=3600).contains(&seconds))
                && self.resume_from.as_deref().is_none_or(valid_id),
            "invalid hosted session lineage"
        );
        ensure!(
            crate::hosted::valid_model_id(&self.selection.model_id),
            "invalid hosted model ID"
        );
        Ok(())
    }

    pub(super) fn validate_launch(&self, session: &str) -> Result<()> {
        self.validate(session)?;
        self.selection.validate()?;
        ensure!(
            self.workspace_seconds.is_none() || self.sandbox_id.is_none(),
            "invalid hosted session lineage"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Status {
    Starting,
    Running,
    Stopping,
    Suspended,
    Archived,
    Exited,
    Expired,
}

impl Status {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Suspended => "suspended",
            Self::Archived => "archived",
            Self::Exited => "exited",
            Self::Expired => "expired",
        }
    }
}

#[derive(Deserialize)]
pub(super) struct HostedSession {
    #[serde(flatten)]
    pub(super) placement: Placement,
    pub(super) harness_id: String,
    pub(super) status: Status,
    #[serde(default)]
    pub(super) project: Option<String>,
    #[serde(default)]
    pub(super) compartment: Option<String>,
    #[serde(default)]
    pub(super) repositories: Option<Vec<String>>,
    pub(super) repository: Option<String>,
    pub(super) template: Option<String>,
    pub(super) policy_revision: Option<String>,
}

impl HostedSession {
    pub(super) fn launch_config(&self, config: &ClientConfig) -> ClientConfig {
        let mut bindings = config.launch_bindings();
        if let Some(project) = &self.project {
            bindings.project.clone_from(project);
        }
        if let Some(compartment) = &self.compartment {
            bindings.compartment.clone_from(compartment);
        }
        if let Some(repo) = self.launch_repository() {
            bindings.repository = repo.to_owned();
        }
        if let Some(revision) = &self.policy_revision {
            bindings.policy_revision.clone_from(revision);
        }
        config.with_launch_bindings(&bindings)
    }

    pub(super) fn launch_repository(&self) -> Option<&str> {
        self.repository.as_deref()
            .or_else(|| self.repositories.as_ref()?.first().map(String::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    pub(super) fn validate(&self, session: &str) -> Result<()> {
        self.placement.validate(session)?;
        ensure!(
            valid_id(&self.harness_id)
                && self.placement.resume_from.as_deref() != Some(&self.harness_id),
            "Dispatcher returned an invalid harness ID"
        );
        Ok(())
    }

    pub(super) fn same_harness(&self, prior: &Self) -> Result<()> {
        ensure!(
            self.harness_id == prior.harness_id && self.placement.same_launch(&prior.placement),
            "Dispatcher returned a different harness placement; run ap resume {} again",
            prior.placement.session_id
        );
        Ok(())
    }

    pub(super) fn report(&self) -> Result<()> {
        let mut stderr = io::stderr().lock();
        if let Some(id) = &self.placement.sandbox_id {
            writeln!(stderr, "Sandbox: {id}")?;
        }
        writeln!(stderr, "Harness: {}", self.harness_id)?;
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Attachment {
    Fresh,
    Recovered,
    Live,
}
