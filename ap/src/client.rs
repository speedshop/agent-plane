use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey, pkcs8::DecodePrivateKey};
use http::{
    StatusCode, Uri,
    header::{AUTHORIZATION, HeaderValue},
};
use reqwest::blocking::{Client, Response};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, MapAccess, Visitor, value::MapAccessDeserializer},
};
use serde_json::{Value, json};
use std::{
    error::Error as _,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    net::Ipv6Addr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

mod pane;
mod preview;
mod session;
mod workspace;
pub use preview::{Preview, preview, validate_preview_origin};
pub use session::{SessionCommand, launch_ergonomic, session};
pub use workspace::{Workspace, workspace};

const SANDBOXES: &str = "/v1/sandboxes";
const PROJECTS_RESOLVE: &str = "/v1/projects/resolve";
const LEASE_SECONDS: u64 = 300;
const WAIT_LIMIT: Duration = Duration::from_secs(LEASE_SECONDS + 10);
pub(crate) const REQUEST_LIMIT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_secs(1);
const MAX_POLL_RETRIES: u8 = 5;
const MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
const SMALL_OBJECT_BYTES: u64 = 4 * 1024;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClientConfig {
    pub(crate) dispatcher_url: String,
    pub(crate) broker_url: Option<String>,
    models: Option<crate::hosted::Models>,
    preview_origin: Option<String>,
    broker_id: String,
    project: String,
    pub(crate) compartment: String,
    policy_revision: String,
    repository: String,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
struct LaunchBindings {
    #[serde(rename = "aud")]
    broker_id: String,
    project: String,
    compartment: String,
    policy_revision: String,
    repository: String,
}

impl LaunchBindings {
    fn require_configured(&self, config: &ClientConfig) -> Result<()> {
        ensure!(
            self.broker_id == config.broker_id
                && self.project == config.project
                && self.compartment == config.compartment
                && self.policy_revision == config.policy_revision
                && self.repository == config.repository,
            "client.json launch bindings have changed; restore the original configuration"
        );
        Ok(())
    }

    fn require_broker(&self, config: &ClientConfig) -> Result<()> {
        ensure!(
            self.broker_id == config.broker_id
                && [
                    &self.project,
                    &self.compartment,
                    &self.policy_revision,
                    &self.repository,
                ]
                .into_iter()
                .all(|value| !value.trim().is_empty()),
            "client.json launch bindings have changed; restore the original configuration"
        );
        Ok(())
    }
}

impl ClientConfig {
    fn launch_bindings(&self) -> LaunchBindings {
        LaunchBindings {
            broker_id: self.broker_id.clone(),
            project: self.project.clone(),
            compartment: self.compartment.clone(),
            policy_revision: self.policy_revision.clone(),
            repository: self.repository.clone(),
        }
    }

    fn with_launch_bindings(&self, bindings: &LaunchBindings) -> Self {
        let mut cloned = self.clone();
        cloned.broker_id = bindings.broker_id.clone();
        cloned.project = bindings.project.clone();
        cloned.compartment = bindings.compartment.clone();
        cloned.policy_revision = bindings.policy_revision.clone();
        cloned.repository = bindings.repository.clone();
        cloned
    }

    fn validate_bindings(&self) -> Result<()> {
        ensure!(
            [
                &self.broker_id,
                &self.project,
                &self.compartment,
                &self.policy_revision,
                &self.repository,
            ]
            .into_iter()
            .all(|value| !value.trim().is_empty()),
            "client.json launch bindings cannot be blank"
        );
        Ok(())
    }

    fn bindings(&self, lifetime: u64) -> Result<Value> {
        self.validate_bindings()?;
        let issued_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .saturating_sub(2);
        let mut claims = serde_json::to_value(self.launch_bindings())?;
        claims["iat"] = json!(issued_at);
        claims["exp"] = json!(issued_at + lifetime);
        Ok(claims)
    }

    fn allocation(&self) -> Result<Value> {
        let mut claims = self.bindings(120)?;
        claims["jti"] = json!(Uuid::new_v4().simple().to_string());
        claims["cpus"] = json!(1);
        claims["memory_mib"] = json!(512);
        claims["lease_seconds"] = json!(LEASE_SECONDS);
        Ok(claims)
    }
}

pub(crate) struct ClientHome {
    path: PathBuf,
    uid: u32,
}

impl ClientHome {
    fn signing_key(&self) -> Result<SigningKey> {
        SigningKey::from_pkcs8_pem(self.read("operator-private.pem", true)?.trim()).map_err(|_| {
            anyhow::anyhow!("operator-private.pem must contain a PKCS#8 Ed25519 private key")
        })
    }

    fn sign(&self, claims: Value, kind: &str) -> Result<String> {
        let key = self.signing_key()?;
        let header =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({"alg":"EdDSA","typ":kind}))?);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?);
        let input = format!("{header}.{payload}");
        let signature = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()).to_bytes());
        let launch = format!("{input}.{signature}");
        ensure!(
            launch.len() <= 48 * 1024,
            "launch exceeds Broker size limit"
        );
        Ok(launch)
    }

    pub(crate) fn open(path: &Path, uid: u32) -> Result<Self> {
        ensure!(path.is_absolute(), "client home must be an absolute path");
        let name = path
            .file_name()
            .context("client home requires a directory name")?;
        let path = path.with_file_name(name);
        let meta = fs::symlink_metadata(&path).context("opening client home")?;
        ensure!(
            meta.is_dir() && meta.mode() & 0o777 == 0o700 && meta.uid() == uid,
            "client home must be a directory owned by the current user with mode 0700"
        );
        Ok(Self { path, uid })
    }

    pub(crate) fn read_broker_token(&self) -> Option<String> {
        let token_file = if self.path.join("broker-dispatcher.token").exists() {
            "broker-dispatcher.token"
        } else {
            "operator.token"
        };
        self.read(token_file, true)
            .ok()
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
    }

    fn read(&self, name: &str, secret: bool) -> Result<String> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.path.join(name))
            .with_context(|| format!("opening {name}"))?;
        self.read_file(&file, name, secret, 8 * 1024)
    }

    fn read_file(
        &self,
        file: &fs::File,
        name: &str,
        secret: bool,
        max_bytes: u64,
    ) -> Result<String> {
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.uid() == self.uid,
            "{name} must be a regular file owned by the current user"
        );
        if secret {
            ensure!(
                meta.mode() & 0o077 == 0,
                "{name} must not be accessible to group or others"
            );
        } else {
            ensure!(
                meta.mode() & 0o022 == 0,
                "{name} must not be writable by group or others"
            );
        }
        let mut contents = String::new();
        file.take(max_bytes + 1)
            .read_to_string(&mut contents)
            .with_context(|| format!("reading {name}"))?;
        ensure!(contents.len() as u64 <= max_bytes, "{name} is too large");
        Ok(contents)
    }

    pub(crate) fn config(&self) -> Result<ClientConfig> {
        let config: ClientConfig = serde_json::from_str(&self.read("client.json", false)?)
            .map_err(|_| anyhow::anyhow!("invalid client.json"))?;
        if let Some(models) = &config.models {
            models.validate()?;
        }
        Ok(config)
    }
}

#[derive(Clone)]
pub(crate) struct Dispatcher {
    origin: String,
    authorization: HeaderValue,
    client: Client,
}

#[derive(Deserialize)]
struct LaunchReceipt {
    sandbox_id: String,
}

impl LaunchReceipt {
    fn validated_id(self) -> Result<String> {
        ensure!(
            valid_id(&self.sandbox_id),
            "Dispatcher returned an invalid sandbox ID"
        );
        Ok(self.sandbox_id)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelReceipt {
    sandbox_id: String,
    status: String,
}

#[derive(Deserialize)]
struct Sandbox {
    sandbox_id: String,
    #[serde(default)]
    session_id: Value,
    #[serde(default, deserialize_with = "present_value")]
    resume_from: Option<Value>,
    #[serde(default, deserialize_with = "present_value")]
    recover_from: Option<String>,
    #[serde(flatten)]
    status: SandboxStatus,
}

fn present_value<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy)]
enum WorkspaceExpectation<'a> {
    Session(&'a str),
    Placement(&'a str, Option<&'a str>),
}

impl WorkspaceExpectation<'_> {
    fn validate(self, sandbox: &Sandbox) -> std::result::Result<(), DispatcherError> {
        let session = match self {
            Self::Session(session) | Self::Placement(session, _) => session,
        };
        if sandbox.session_id.as_str() != Some(session) {
            return Err(DispatcherError::MismatchedSession);
        }
        if let Self::Placement(_, prior) = self {
            let matches = match (prior, &sandbox.resume_from) {
                (None, Some(Value::Null)) => true,
                (Some(prior), Some(Value::String(actual))) => prior == actual,
                _ => false,
            };
            if !matches {
                return Err(DispatcherError::MismatchedPredecessor);
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum SandboxStatus {
    Starting,
    Running,
    Suspended,
    Archived,
    Exited {
        exit_code: u8,
        stdout: String,
        stderr: String,
    },
    Expired,
}

impl SandboxStatus {
    fn name(&self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Suspended => "suspended",
            Self::Archived => "archived",
            Self::Exited { .. } => "exited",
            Self::Expired => "expired",
        }
    }
}

impl Dispatcher {
    pub(crate) fn open(home: &ClientHome, config: &ClientConfig) -> Result<Self> {
        Self::open_url_with_token(home, &config.dispatcher_url, "operator.token")
    }

    pub(crate) fn open_broker(home: &ClientHome, config: &ClientConfig) -> Result<Self> {
        if let Some(broker_url) = config.broker_url.as_deref() {
            let token_file = if home.path.join("broker-dispatcher.token").exists() {
                "broker-dispatcher.token"
            } else {
                "operator.token"
            };
            Self::open_url_with_token(home, broker_url, token_file)
        } else {
            Self::open_url_with_token(home, &config.dispatcher_url, "operator.token")
        }
    }

    pub(crate) fn open_url(home: &ClientHome, url: &str) -> Result<Self> {
        Self::open_url_with_token(home, url, "operator.token")
    }

    fn open_url_with_token(home: &ClientHome, url: &str, token_file: &str) -> Result<Self> {
        let (origin, client) = dispatcher_client(url)?;
        let token = home.read(token_file, true)?;
        let token = token
            .strip_suffix("\r\n")
            .or_else(|| token.strip_suffix('\n'))
            .unwrap_or(&token);
        let bare = token.trim_end_matches('=');
        ensure!(
            token.len() >= 32
                && !bare.is_empty()
                && token.len() - bare.len() <= 2
                && bare
                    .bytes()
                    .all(|ch| ch.is_ascii_alphanumeric() || b"._~+/-".contains(&ch)),
            "{token_file} must contain a bearer token of at least 32 characters"
        );
        let mut authorization = HeaderValue::from_str(&format!("Bearer {token}"))?;
        authorization.set_sensitive(true);
        Ok(Self {
            origin,
            authorization,
            client,
        })
    }

    pub(crate) fn origin(&self) -> &str {
        &self.origin
    }

    pub(crate) fn get(&self, path: &str, timeout: Duration) -> reqwest::Result<Response> {
        self.client
            .get(format!("{}{path}", self.origin))
            .header(AUTHORIZATION, self.authorization.clone())
            .timeout(timeout)
            .send()
    }

    pub(crate) fn post(&self, path: &str, body: String) -> reqwest::Result<Response> {
        self.post_with_timeout(path, body, REQUEST_LIMIT)
    }

    fn post_with_timeout(
        &self,
        path: &str,
        body: String,
        timeout: Duration,
    ) -> reqwest::Result<Response> {
        self.client
            .post(format!("{}{path}", self.origin))
            .header(AUTHORIZATION, self.authorization.clone())
            .header(http::header::CONTENT_TYPE, "application/json")
            .timeout(timeout)
            .body(body)
            .send()
    }

    pub(crate) fn post_bytes(
        &self,
        path: &str,
        content_type: &str,
        extra_header: Option<(&str, &str)>,
        body: Vec<u8>,
        timeout: Duration,
    ) -> reqwest::Result<Response> {
        let mut req = self
            .client
            .post(format!("{}{path}", self.origin))
            .header(AUTHORIZATION, self.authorization.clone())
            .header(http::header::CONTENT_TYPE, content_type)
            .timeout(timeout)
            .body(body);
        if let Some((name, value)) = extra_header {
            req = req.header(name, value);
        }
        req.send()
    }

    fn submit(&self, path: &str, launch: &str, operation: &str) -> Result<String> {
        let response = self.post(path, json!({ "launch": launch }).to_string());
        let receipt: LaunchReceipt =
            read_response(response).map_err(|error| error.for_operation(operation))?;
        receipt.validated_id()
    }

    fn inspect(
        &self,
        id: &str,
        timeout: Duration,
        workspace: Option<WorkspaceExpectation<'_>>,
    ) -> std::result::Result<Sandbox, DispatcherError> {
        let response = self.get(&format!("{SANDBOXES}/{id}"), timeout);
        let sandbox: Sandbox = read_response(response)?;
        if sandbox.sandbox_id != id {
            return Err(DispatcherError::MismatchedId);
        }
        if let Some(workspace) = workspace {
            workspace.validate(&sandbox)?;
        }
        if let Some(prior) = &sandbox.recover_from
            && (!matches!(
                sandbox.status,
                SandboxStatus::Exited { .. } | SandboxStatus::Expired
            ) || !sandbox.session_id.as_str().is_some_and(valid_id)
                || !valid_id(prior)
                || prior == id
                || sandbox.resume_from.as_ref().and_then(Value::as_str) != Some(prior))
        {
            return Err(DispatcherError::InvalidWorkspaceRecovery);
        }
        Ok(sandbox)
    }

    fn wait(
        &self,
        id: &str,
        limit: Duration,
        wait_running: bool,
        workspace: Option<WorkspaceExpectation<'_>>,
    ) -> Result<SandboxStatus> {
        Ok(self
            .wait_sandbox(id, limit, wait_running, workspace)?
            .status)
    }

    fn wait_sandbox(
        &self,
        id: &str,
        limit: Duration,
        wait_running: bool,
        workspace: Option<WorkspaceExpectation<'_>>,
    ) -> Result<Sandbox> {
        let deadline = Instant::now() + limit;
        let mut retries = 0;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            ensure!(
                !remaining.is_zero(),
                "timed out waiting for sandbox {id}; use ap sandbox {id} to check again"
            );
            match self.inspect(id, remaining.min(REQUEST_LIMIT), workspace) {
                Ok(sandbox)
                    if matches!(sandbox.status, SandboxStatus::Starting)
                        || (wait_running && matches!(sandbox.status, SandboxStatus::Running)) =>
                {
                    retries = 0
                }
                Ok(sandbox) => return Ok(sandbox),
                Err(error) if retries < MAX_POLL_RETRIES && error.is_retryable() => retries += 1,
                Err(error) => return Err(error.for_operation("status lookup")),
            }
            thread::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
        }
    }
}

fn dispatcher_client(input: &str) -> Result<(String, Client)> {
    let builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never());
    let (origin, builder) = if let Some(path) = input.strip_prefix("unix://") {
        let socket = Path::new(path);
        ensure!(
            socket.is_absolute()
                && socket.file_name().is_some()
                && !path.starts_with("//")
                && !path.contains(['?', '#', '%', '\\'])
                && !path.chars().any(char::is_control),
            "dispatcher_url must use unix:///absolute/path for a Unix socket"
        );
        ("http://localhost".to_owned(), builder.unix_socket(socket))
    } else {
        (dispatcher_origin(input)?, builder)
    };
    let client = builder
        .build()
        .map_err(|_| anyhow::anyhow!("could not initialize Dispatcher HTTP client"))?;
    Ok((origin, client))
}

fn dispatcher_origin(input: &str) -> Result<String> {
    const ERROR: &str = "dispatcher_url must be an HTTPS or literal loopback HTTP origin";
    ensure!(!input.contains(['@', '?', '#', '%', '\\']), "{ERROR}");
    let uri: Uri = input.parse().map_err(|_| anyhow::anyhow!(ERROR))?;
    let authority = uri.authority().context(ERROR)?;
    let host = authority.host();
    ensure!(!host.is_empty() && uri.path() == "/", "{ERROR}");
    let port = &authority.as_str()[host.len()..];
    ensure!(
        port.is_empty() || authority.port_u16().is_some_and(|port| port != 0),
        "{ERROR}"
    );
    if let Some(ipv6) = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        ensure!(ipv6.parse::<Ipv6Addr>().is_ok(), "{ERROR}");
    }
    let scheme = uri.scheme_str().context(ERROR)?;
    ensure!(
        scheme == "https" || (scheme == "http" && matches!(host, "127.0.0.1" | "[::1]")),
        "{ERROR}"
    );
    Ok(format!("{scheme}://{authority}"))
}

pub(crate) enum DispatcherError {
    Request(reqwest::Error),
    Status(StatusCode, Option<&'static str>),
    Body,
    OversizedBody,
    InvalidJson,
    MismatchedId,
    MismatchedSession,
    MismatchedPredecessor,
    InvalidWorkspaceRecovery,
}

impl DispatcherError {
    fn is_retryable(&self) -> bool {
        match self {
            Self::Request(error) if error.is_timeout() => true,
            Self::Request(error) => {
                let mut source = error.source();
                while let Some(cause) = source {
                    if let Some(io) = cause.downcast_ref::<io::Error>() {
                        return matches!(
                            io.kind(),
                            io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::ConnectionRefused
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::BrokenPipe
                                | io::ErrorKind::NetworkDown
                                | io::ErrorKind::NetworkUnreachable
                                | io::ErrorKind::HostUnreachable
                                | io::ErrorKind::NotConnected
                                | io::ErrorKind::NotFound
                                | io::ErrorKind::UnexpectedEof
                        );
                    }
                    source = cause.source();
                }
                error.is_request() && !error.is_connect()
            }
            Self::Status(status, _) => matches!(
                *status,
                StatusCode::REQUEST_TIMEOUT
                    | StatusCode::TOO_MANY_REQUESTS
                    | StatusCode::BAD_GATEWAY
                    | StatusCode::SERVICE_UNAVAILABLE
                    | StatusCode::GATEWAY_TIMEOUT
            ),
            Self::Body => true,
            Self::OversizedBody
            | Self::InvalidJson
            | Self::MismatchedId
            | Self::MismatchedSession
            | Self::MismatchedPredecessor
            | Self::InvalidWorkspaceRecovery => false,
        }
    }

    pub(crate) fn for_operation(self, operation: &str) -> anyhow::Error {
        match self {
            Self::Request(error) if error.is_timeout() => {
                anyhow::anyhow!("Dispatcher {operation} timed out")
            }
            Self::Request(_) => anyhow::anyhow!("Dispatcher {operation} request failed"),
            Self::Status(status, Some(code)) => {
                anyhow::anyhow!(
                    "Dispatcher {operation} returned HTTP {} ({code})",
                    status.as_u16()
                )
            }
            Self::Status(status, None) => {
                anyhow::anyhow!("Dispatcher {operation} returned HTTP {}", status.as_u16())
            }
            Self::Body => anyhow::anyhow!("Dispatcher {operation} response could not be read"),
            Self::OversizedBody => anyhow::anyhow!("Dispatcher {operation} response is too large"),
            Self::InvalidJson => {
                anyhow::anyhow!("Dispatcher {operation} response could not be read as valid JSON")
            }
            Self::MismatchedId => anyhow::anyhow!("Dispatcher returned a mismatched sandbox ID"),
            Self::MismatchedSession => {
                anyhow::anyhow!("Dispatcher returned a mismatched workspace session ID")
            }
            Self::MismatchedPredecessor => {
                anyhow::anyhow!("Dispatcher returned a mismatched workspace resume_from")
            }
            Self::InvalidWorkspaceRecovery => {
                anyhow::anyhow!("Dispatcher returned an invalid workspace recover_from")
            }
        }
    }
}

pub(crate) fn status_error(response: Response) -> DispatcherError {
    let status = response.status();
    DispatcherError::Status(status, known_error_code(response))
}

fn known_error_code(response: Response) -> Option<&'static str> {
    const MAX_ERROR_BYTES: u64 = 4096;

    let mut bytes = Vec::new();
    response.take(MAX_ERROR_BYTES).read_to_end(&mut bytes).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    let code = value.as_object()?.get("error")?.as_str()?;
    match code {
        "template_not_found" => Some("template_not_found"),
        "template_not_allowed" => Some("template_not_allowed"),
        "project_not_allowed" => Some("project_not_allowed"),
        "repository_not_allowed" => Some("repository_not_allowed"),
        "invalid_repository" => Some("invalid_repository"),
        "catalog_not_configured" => Some("catalog_not_configured"),
        "invalid_model_selection" => Some("invalid_model_selection"),
        "unknown_route" => Some("unknown_route"),
        "route_exists" => Some("route_exists"),
        "invalid_route" => Some("invalid_route"),
        "compartment_not_authorized" => Some("compartment_not_authorized"),
        "operation_conflict" => Some("operation_conflict"),
        "launch_not_authorized" => Some("launch_not_authorized"),
        _ => None,
    }
}

pub(crate) fn read_response<T: DeserializeOwned>(
    response: reqwest::Result<Response>,
) -> std::result::Result<T, DispatcherError> {
    let response = response.map_err(DispatcherError::Request)?;
    if !response.status().is_success() {
        return Err(status_error(response));
    }
    read_json(response, MAX_RESPONSE_BYTES)
}

struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(std::marker::PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(std::marker::PhantomData))
    }
}

fn read_ok_object<T: DeserializeOwned>(
    response: reqwest::Result<Response>,
) -> std::result::Result<T, DispatcherError> {
    read_ok_object_with_limit(response, SMALL_OBJECT_BYTES)
}

fn read_ok_object_with_limit<T: DeserializeOwned>(
    response: reqwest::Result<Response>,
    limit: u64,
) -> std::result::Result<T, DispatcherError> {
    let response = response.map_err(DispatcherError::Request)?;
    if response.status() != StatusCode::OK {
        return Err(status_error(response));
    }
    read_json(response, limit).map(|Object(value)| value)
}

fn read_json<T: DeserializeOwned>(
    response: Response,
    limit: u64,
) -> std::result::Result<T, DispatcherError> {
    let mut body = Vec::new();
    response
        .take(limit + 1)
        .read_to_end(&mut body)
        .map_err(|_| DispatcherError::Body)?;
    if body.len() as u64 > limit {
        return Err(DispatcherError::OversizedBody);
    }
    serde_json::from_slice(&body).map_err(|_| DispatcherError::InvalidJson)
}

pub(crate) fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|ch| ch.is_ascii_digit() || (b'a'..=b'f').contains(&ch))
}

pub(crate) fn valid_repository(repository: &str) -> bool {
    let Some((owner, repo)) = repository.split_once('/') else {
        return false;
    };
    owner.len() <= 39
        && owner
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|ch| ch.is_ascii_alphanumeric()))
        && (1..=100).contains(&repo.len())
        && !matches!(repo, "." | "..")
        && repo
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || b"_.-".contains(&ch))
}

pub(crate) fn write_output(mut stream: impl Write, text: &str) -> io::Result<()> {
    let mut remaining = text;
    while let Some(index) = remaining.find(|ch: char| {
        ch != '\n' && (ch.is_control() || matches!(ch, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
    }) {
        stream.write_all(&remaining.as_bytes()[..index])?;
        let Some(ch) = remaining[index..].chars().next() else {
            break;
        };
        write!(stream, "\\u{{{:x}}}", u32::from(ch))?;
        remaining = &remaining[index + ch.len_utf8()..];
    }
    stream.write_all(remaining.as_bytes())?;
    stream.flush()
}

fn report(id: &str, status: SandboxStatus) -> Result<ExitCode> {
    match status {
        SandboxStatus::Starting
        | SandboxStatus::Running
        | SandboxStatus::Suspended
        | SandboxStatus::Archived => {
            writeln!(io::stdout().lock(), "{id} {}", status.name())?;
            Ok(ExitCode::SUCCESS)
        }
        SandboxStatus::Exited {
            exit_code,
            stdout,
            stderr,
        } => {
            write_output(io::stdout().lock(), &stdout)?;
            write_output(io::stderr().lock(), &stderr)?;
            Ok(ExitCode::from(exit_code))
        }
        SandboxStatus::Expired => bail!("sandbox {id} expired without a command result"),
    }
}

pub fn run(home: &Path, uid: u32, repository: &str, command: &str) -> Result<ExitCode> {
    ensure!(
        valid_repository(repository),
        "--github requires a GitHub owner/repo"
    );
    ensure!(
        !command.trim().is_empty() && command.len() <= 4096 && !command.contains('\0'),
        "command must be nonblank and at most 4096 bytes without NUL"
    );
    let home = ClientHome::open(home, uid)?;
    let config = home.config()?;
    launch_standalone(
        &home,
        &config,
        StandaloneLaunch::Command {
            repository,
            command,
        },
    )
}

pub fn snapshot(home: &Path, uid: u32, project: &str) -> Result<ExitCode> {
    ensure!(
        !project.trim().is_empty() && project == project.trim(),
        "PROJECT must be nonblank without leading or trailing whitespace"
    );
    let home = ClientHome::open(home, uid)?;
    let config = home.config()?;
    if project == config.project {
        ensure!(
            valid_repository(&config.repository),
            "client.json repository must be a GitHub owner/repo"
        );
    }
    launch_standalone(&home, &config, StandaloneLaunch::Snapshot { project })
}

#[derive(Deserialize)]
struct ResolvedProjectRecord {
    name: String,
    compartment: String,
    #[serde(default)]
    repositories: Vec<String>,
}

#[derive(Deserialize)]
struct ResolvedProjectPayload {
    project: ResolvedProjectRecord,
    policy_revision: String,
}

enum StandaloneLaunch<'a> {
    Command {
        repository: &'a str,
        command: &'a str,
    },
    Snapshot {
        project: &'a str,
    },
}

enum ProjectSelector<'a> {
    Repository(&'a str),
    Project(&'a str),
}

fn resolve_project(
    dispatcher: &Dispatcher,
    selector: ProjectSelector<'_>,
) -> Result<ResolvedProjectPayload> {
    let (field, value, argument) = match selector {
        ProjectSelector::Repository(repository) => ("repository", repository, "--github"),
        ProjectSelector::Project(project) => ("project", project, "PROJECT"),
    };
    let response = dispatcher.post(PROJECTS_RESOLVE, json!({ (field): value }).to_string());
    let resolved: ResolvedProjectPayload = match read_ok_object_with_limit(
        response,
        MAX_RESPONSE_BYTES,
    ) {
        Ok(payload) => payload,
        Err(DispatcherError::Status(StatusCode::SERVICE_UNAVAILABLE, _)) => {
            bail!(
                "{argument} must match the {field} in client.json (dispatcher has no project catalog configured)"
            );
        }
        Err(DispatcherError::Status(StatusCode::FORBIDDEN, _)) => {
            bail!("{field} {value} is not allowed by the project catalog");
        }
        Err(error) => return Err(error.for_operation("project resolution")),
    };
    ensure!(
        !resolved.project.name.trim().is_empty()
            && !resolved.project.compartment.trim().is_empty()
            && !resolved.policy_revision.trim().is_empty(),
        "Dispatcher project resolution returned blank launch bindings"
    );
    Ok(resolved)
}

fn resolve_repository_bindings(
    dispatcher: &Dispatcher,
    config: &ClientConfig,
    repository: &str,
) -> Result<(LaunchBindings, bool)> {
    if repository == config.repository {
        return Ok((config.launch_bindings(), false));
    }
    let resolved = resolve_project(dispatcher, ProjectSelector::Repository(repository))?;
    Ok((
        LaunchBindings {
            broker_id: config.broker_id.clone(),
            project: resolved.project.name,
            compartment: resolved.project.compartment,
            policy_revision: resolved.policy_revision,
            repository: repository.to_owned(),
        },
        true,
    ))
}

pub(super) fn resolve_repository_claims(
    dispatcher: &Dispatcher,
    config: &ClientConfig,
    repository: &str,
    claims: &mut Value,
) -> Result<()> {
    let (bindings, resolved) = resolve_repository_bindings(dispatcher, config, repository)?;
    if resolved {
        claims["project"] = json!(bindings.project);
        claims["compartment"] = json!(bindings.compartment);
        claims["policy_revision"] = json!(bindings.policy_revision);
        claims["repository"] = json!(bindings.repository);
    }
    Ok(())
}

fn launch_standalone(
    home: &ClientHome,
    config: &ClientConfig,
    launch: StandaloneLaunch<'_>,
) -> Result<ExitCode> {
    let dispatcher = Dispatcher::open(home, config)?;
    let mut claims = config.allocation()?;
    match launch {
        StandaloneLaunch::Command {
            repository,
            command,
        } => {
            resolve_repository_claims(&dispatcher, config, repository, &mut claims)?;
            claims["command"] = json!(command);
        }
        StandaloneLaunch::Snapshot { project } => {
            if project != config.project {
                let resolved = resolve_project(&dispatcher, ProjectSelector::Project(project))?;
                let repo = resolved
                    .project
                    .repositories
                    .first()
                    .filter(|r| valid_repository(r))
                    .with_context(|| {
                        format!(
                            "resolved project '{}' has no valid GitHub owner/repo repository for snapshot build",
                            resolved.project.name
                        )
                    })?;
                claims["project"] = json!(resolved.project.name);
                claims["compartment"] = json!(resolved.project.compartment);
                claims["policy_revision"] = json!(resolved.policy_revision);
                claims["repository"] = json!(repo);
            }
            claims["snapshot"] = json!("build");
        }
    }
    let id = dispatcher.submit(SANDBOXES, &home.sign(claims, "JWT")?, "launch")?;
    match launch {
        StandaloneLaunch::Command { .. } => writeln!(io::stderr().lock(), "Sandbox: {id}")?,
        StandaloneLaunch::Snapshot { .. } => writeln!(
            io::stderr().lock(),
            "Sandbox: {id}; use ap sandbox {id} to check status and output"
        )?,
    }
    let status = dispatcher.wait(&id, WAIT_LIMIT, true, None)?;
    match (&launch, &status) {
        (StandaloneLaunch::Snapshot { .. }, SandboxStatus::Exited { exit_code: 0, .. }) => {
            writeln!(io::stderr().lock(), "Snapshot build succeeded.")?;
        }
        (StandaloneLaunch::Snapshot { .. }, SandboxStatus::Exited { exit_code, .. }) => {
            writeln!(
                io::stderr().lock(),
                "Snapshot build failed (exit code {exit_code})."
            )?;
        }
        (StandaloneLaunch::Snapshot { .. }, SandboxStatus::Expired) => {
            bail!("snapshot build sandbox {id} expired without a result");
        }
        (
            StandaloneLaunch::Command { .. },
            SandboxStatus::Exited { .. } | SandboxStatus::Expired,
        ) => (),
        _ => bail!("unexpected standalone sandbox status"),
    }
    report(&id, status)
}

pub fn cancel(home: &Path, uid: u32, id: &str) -> Result<ExitCode> {
    ensure!(
        valid_id(id),
        "sandbox ID must be 32 lowercase hexadecimal characters"
    );
    let home = ClientHome::open(home, uid)?;
    let config = home.config()?;
    let mut claims = config.bindings(60)?;
    claims["sub"] = json!(id);
    let dispatcher = Dispatcher::open(&home, &config)?;
    let launch = home.sign(claims, "ap-cancel+jwt")?;
    let response = dispatcher.post(
        &format!("{SANDBOXES}/{id}/cancel"),
        json!({ "launch": launch }).to_string(),
    );
    let inspect = format!("Use ap sandbox {id} to check final status and output.");
    let status = read_ok_object(response)
        .and_then(|receipt: CancelReceipt| {
            if receipt.sandbox_id != id {
                return Err(DispatcherError::MismatchedId);
            }
            match receipt.status.as_str() {
                "running" | "exited" => Ok(receipt.status),
                _ => Err(DispatcherError::InvalidJson),
            }
        })
        .map_err(|error| error.for_operation("cancellation"))
        .with_context(|| inspect.clone())?;
    writeln!(
        io::stdout().lock(),
        "Cancellation request for sandbox {id}; reported status: {status}.\n{inspect}"
    )?;
    Ok(ExitCode::SUCCESS)
}

pub fn sandbox(home: &Path, uid: u32, id: &str) -> Result<ExitCode> {
    ensure!(
        valid_id(id),
        "sandbox ID must be 32 lowercase hexadecimal characters"
    );
    let home = ClientHome::open(home, uid)?;
    let config = home.config()?;
    let dispatcher = Dispatcher::open(&home, &config)?;
    let status = dispatcher
        .inspect(id, REQUEST_LIMIT, None)
        .map_err(|error| error.for_operation("status lookup"))?;
    report(id, status.status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn wait_caps_a_stalled_request_at_its_deadline() {
        let stalled = TcpListener::bind("127.0.0.1:0").unwrap();
        let (origin, client) =
            dispatcher_client(&format!("http://{}", stalled.local_addr().unwrap())).unwrap();
        let dispatcher = Dispatcher {
            origin,
            authorization: HeaderValue::from_static("Bearer test"),
            client,
        };
        let start = Instant::now();
        let error = dispatcher
            .wait(
                "4547abb6cb6945be9ab06ddab9cb5775",
                Duration::from_millis(100),
                true,
                None,
            )
            .err()
            .expect("a stalled request should time out");
        assert_eq!(
            error.to_string(),
            "timed out waiting for sandbox 4547abb6cb6945be9ab06ddab9cb5775; use ap sandbox 4547abb6cb6945be9ab06ddab9cb5775 to check again"
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
