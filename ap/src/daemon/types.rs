use super::health::validate_health_http_url;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub stop_timeout: Duration,
    pub default_upgrade_timeout: Duration,
    pub poll_interval: Duration,
    pub startup_grace: Duration,
    pub healthy_reset_after: Duration,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_millis(250),
            max_backoff: Duration::from_secs(30),
            stop_timeout: Duration::from_secs(5),
            default_upgrade_timeout: Duration::from_secs(30),
            poll_interval: Duration::from_millis(50),
            startup_grace: Duration::from_millis(100),
            healthy_reset_after: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
}

impl Manifest {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = fs::read(path)
            .with_context(|| format!("reading daemon manifest {}", path.display()))?;
        let manifest: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing daemon manifest {}", path.display()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<()> {
        let mut names = HashSet::new();
        for service in &self.services {
            service.validate()?;
            ensure!(
                names.insert(service.name.as_str()),
                "duplicate service name in manifest: {}",
                service.name
            );
        }
        Ok(())
    }

    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let data = serde_json::to_vec_pretty(self)?;
        crate::write_atomic_file(path, &data, 0o600)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub working_dir: Option<PathBuf>,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub health: Option<HealthCheck>,
}

impl ServiceSpec {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.name.is_empty()
                && self
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "invalid service name {:?}",
            self.name
        );
        ensure!(
            !self.command.is_empty() && !self.command.chars().any(char::is_control),
            "invalid command for service {}",
            self.name
        );
        if let Some(health) = &self.health {
            health.validate()?;
        }
        Ok(())
    }
}

fn default_health_path() -> String {
    "/health".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HealthCheck {
    UnixHttp {
        socket: PathBuf,
        #[serde(default = "default_health_path")]
        path: String,
        #[serde(default)]
        expected_status: Option<u16>,
    },
    Http {
        url: String,
        #[serde(default)]
        expected_status: Option<u16>,
    },
    UnixSocket {
        socket: PathBuf,
    },
    Tcp {
        addr: String,
    },
}

impl HealthCheck {
    fn validate(&self) -> Result<()> {
        match self {
            HealthCheck::UnixHttp { socket, path, .. } => {
                ensure!(
                    socket.is_absolute(),
                    "unix_http health socket must be an absolute path"
                );
                ensure!(
                    path.starts_with('/') && !path.chars().any(|c| c.is_control() || c == ' '),
                    "invalid unix_http health path {:?}",
                    path
                );
            }
            HealthCheck::Http { url, .. } => {
                validate_health_http_url(url)?;
            }
            HealthCheck::UnixSocket { socket } => {
                ensure!(
                    socket.is_absolute(),
                    "unix_socket health path must be an absolute path"
                );
            }
            HealthCheck::Tcp { addr } => {
                ensure!(
                    !addr.is_empty() && !addr.chars().any(char::is_control),
                    "invalid tcp health address"
                );
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Starting,
    Running,
    Restarting,
    Upgrading,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Healthy,
    Unhealthy,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceStatus {
    pub name: String,
    pub pid: Option<u32>,
    pub state: ServiceState,
    pub version: String,
    pub restart_count: u64,
    pub health: HealthStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonStatus {
    pub daemon_pid: u32,
    pub state: String,
    pub services: Vec<ServiceStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeRequest {
    pub name: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Option<Vec<String>>,
    #[serde(default)]
    pub env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub working_dir: Option<PathBuf>,
    pub version: String,
    #[serde(default)]
    pub health: Option<HealthCheck>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeResponse {
    pub status: String,
    pub service: String,
    pub version: String,
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StopResponse {
    pub status: String,
    pub stopped_services: Vec<String>,
}
