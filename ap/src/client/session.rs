use super::{
    ClientConfig, ClientHome, Dispatcher, DispatcherError, LEASE_SECONDS, LaunchBindings,
    MAX_POLL_RETRIES, POLL_INTERVAL, REQUEST_LIMIT, WAIT_LIMIT, pane, read_json, read_response,
    valid_id, valid_repository,
    workspace::{
        clear_pending, definitive_rejection, hosted_workspace, load_pending, lock_pending,
        required_option, save_pending,
    },
};
use crate::{hosted::Harness, ui};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::Signature;
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    io::{self, IsTerminal, Read, Write},
    path::Path,
    process::ExitCode,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const SESSIONS: &str = "/v1/sessions";
const DEFAULT_TRANSCRIPT_VIEWER_URL: &str = "https://transcripts.speedshop.co";
const DEFERRED_LOCK: &str = "session-deferred.lock";
const MAX_RESUME_CHOICES: usize = 100;
const MAX_RESUME_INPUT_BYTES: usize = 32;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Interface {
    Tui,
    Rpc,
    StreamJson,
}

impl Interface {
    fn name(self) -> &'static str {
        match self {
            Self::Tui => "tui",
            Self::Rpc => "rpc",
            Self::StreamJson => "stream-json",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "tui" => Ok(Self::Tui),
            "rpc" => Ok(Self::Rpc),
            "stream-json" => Ok(Self::StreamJson),
            _ => bail!("--interface must be tui, rpc or stream-json"),
        }
    }

    fn structured(self) -> Result<Self> {
        ensure!(self != Self::Tui, "--interface must be rpc or stream-json");
        Ok(self)
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
struct Selection {
    harness: Harness,
    interface: Interface,
    model_id: String,
}

impl Selection {
    fn validate(&self) -> Result<()> {
        ensure!(
            matches!(
                (self.harness, self.interface),
                (_, Interface::Tui)
                    | (Harness::Pi, Interface::Rpc)
                    | (Harness::Claude, Interface::StreamJson | Interface::Rpc)
                    | (Harness::Codex | Harness::Agy, Interface::Rpc)
            ),
            "--interface must be tui or rpc for pi, codex, or agy; or tui, rpc, or stream-json for claude"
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

    fn require_configured_for_stage(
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

    fn require_interface(&self, expected: Option<Interface>) -> Result<()> {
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

    fn terminal(&self) -> Result<()> {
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

fn resolve_model_id(
    home: &ClientHome,
    config: &ClientConfig,
    dispatcher: &mut Option<Dispatcher>,
    harness: Harness,
    repository: &str,
    project: &str,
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
    let path = format!("/v1/models?{scope_param}&harness={}", harness.name());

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
struct Placement {
    session_id: String,
    #[serde(flatten)]
    selection: Selection,
    #[serde(deserialize_with = "required_option")]
    sandbox_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workspace_seconds: Option<u64>,
    #[serde(deserialize_with = "required_option")]
    resume_from: Option<String>,
}

impl Placement {
    fn validate(&self, session: &str) -> Result<()> {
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
        self.selection.validate()
    }

    fn validate_launch(&self, session: &str) -> Result<()> {
        self.validate(session)?;
        ensure!(
            self.workspace_seconds.is_none() || self.sandbox_id.is_none(),
            "invalid hosted session lineage"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Status {
    Starting,
    Running,
    Stopping,
    Suspended,
    Archived,
    Exited,
    Expired,
}

impl Status {
    fn name(self) -> &'static str {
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
struct HostedSession {
    #[serde(flatten)]
    placement: Placement,
    harness_id: String,
    status: Status,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    compartment: Option<String>,
    #[serde(default)]
    repositories: Option<Vec<String>>,
}

impl HostedSession {
    fn validate(&self, session: &str) -> Result<()> {
        self.placement.validate(session)?;
        ensure!(
            valid_id(&self.harness_id)
                && self.placement.resume_from.as_deref() != Some(&self.harness_id),
            "Dispatcher returned an invalid harness ID"
        );
        Ok(())
    }

    fn same_harness(&self, prior: &Self) -> Result<()> {
        ensure!(
            self.harness_id == prior.harness_id && self.placement == prior.placement,
            "Dispatcher returned a different harness placement; run ap resume {} again",
            prior.placement.session_id
        );
        Ok(())
    }

    fn report(&self) -> Result<()> {
        let mut stderr = io::stderr().lock();
        if let Some(id) = &self.placement.sandbox_id {
            writeln!(stderr, "Sandbox: {id}")?;
        }
        writeln!(stderr, "Harness: {}", self.harness_id)?;
        Ok(())
    }
}

pub enum SessionCommand<'a> {
    New {
        repository: &'a str,
        harness: Harness,
        interface: &'a str,
        defer: bool,
    },
    List {
        json: bool,
    },
    Inspect {
        id: &'a str,
        json: bool,
    },
    Transcript {
        id: &'a str,
        json: bool,
    },
    ExportTranscript {
        id: &'a str,
        output: Option<&'a Path>,
    },
    ShareTranscript {
        id: &'a str,
        viewer: Option<&'a str>,
        public: bool,
        json: bool,
    },
    Prompt {
        id: &'a str,
        prompt: Option<&'a str>,
        stdin: bool,
        json: bool,
    },
    End {
        id: &'a str,
        reason: Option<&'a str>,
        json: bool,
    },
    PickResume,
    Resume(&'a str, Option<&'a str>),
    ResumeRpcTail(&'a str),
    Abandon(&'a str),
    Suspend(&'a str),
    Discard(&'a str),
}

#[derive(Deserialize, Serialize)]
struct PendingSession {
    dispatcher_url: String,
    stage: Stage,
}

#[derive(Deserialize, Serialize)]
enum Stage {
    Deferred {
        session_id: String,
        bindings: LaunchBindings,
        #[serde(default)]
        catalog_resolved: bool,
        selection: Selection,
    },
    #[serde(alias = "Workspace")]
    Start {
        bindings: LaunchBindings,
        #[serde(default)]
        catalog_resolved: bool,
        selection: Selection,
        #[serde(default)]
        on_demand: bool,
    },
    Launch {
        placement: Placement,
        body: String,
        #[serde(default)]
        catalog_resolved: bool,
    },
}

#[derive(Deserialize)]
struct SignedSession {
    #[serde(flatten)]
    placement: Placement,
    #[serde(flatten)]
    bindings: LaunchBindings,
    jti: String,
    iat: u64,
    exp: u64,
    lease_seconds: u64,
}

impl SignedSession {
    fn read(body: &str, verify_with: Option<&ClientHome>) -> Result<Self> {
        #[derive(Deserialize)]
        struct LaunchBody<'a> {
            launch: &'a str,
        }

        let invalid = || anyhow::anyhow!("invalid signed pending harness launch");
        let body: LaunchBody<'_> = serde_json::from_str(body).map_err(|_| invalid())?;
        let mut segments = body.launch.rsplitn(2, '.');
        let signature = segments.next().ok_or_else(invalid)?;
        let signed = segments.next().ok_or_else(invalid)?;
        let (header, payload) = signed.split_once('.').ok_or_else(invalid)?;
        let header = URL_SAFE_NO_PAD.decode(header).map_err(|_| invalid())?;
        let header: serde_json::Value = serde_json::from_slice(&header).map_err(|_| invalid())?;
        ensure!(
            header == json!({"alg":"EdDSA","typ":"ap-host+jwt"}),
            "invalid signed pending harness launch header"
        );
        let signature = URL_SAFE_NO_PAD.decode(signature).map_err(|_| invalid())?;
        let signature = Signature::from_slice(&signature).map_err(|_| invalid())?;
        if let Some(home) = verify_with {
            home.signing_key()?
                .verifying_key()
                .verify_strict(signed.as_bytes(), &signature)
                .map_err(|_| invalid())?;
        }
        let payload = URL_SAFE_NO_PAD.decode(payload).map_err(|_| invalid())?;
        let claims: Self = serde_json::from_slice(&payload).map_err(|_| invalid())?;
        ensure!(
            valid_id(&claims.jti)
                && claims
                    .exp
                    .checked_sub(claims.iat)
                    .is_some_and(|seconds| (1..=300).contains(&seconds))
                && (1..=3600).contains(&claims.lease_seconds),
            "invalid pending harness launch window or operation ID"
        );
        Ok(claims)
    }

    fn require_placement(
        &self,
        placement: &Placement,
        id: &str,
        config: &ClientConfig,
        catalog_resolved: bool,
    ) -> Result<()> {
        placement.validate(id)?;
        ensure!(
            self.placement == *placement,
            "pending harness launch does not match its signed placement"
        );
        if catalog_resolved {
            self.bindings.require_broker(config)?;
        } else {
            self.bindings.require_configured(config)?;
        }
        placement
            .selection
            .require_configured_for_stage(config, catalog_resolved)
    }
}

fn pending_name(id: &str) -> String {
    format!("session-{id}-pending.json")
}

fn save_deferred(
    home: &ClientHome,
    config: &ClientConfig,
    id: &str,
    bindings: LaunchBindings,
    catalog_resolved: bool,
    selection: Selection,
) -> Result<()> {
    let lock = lock_pending(home, DEFERRED_LOCK, "deferred session transition")?;
    let output = json!({
        "session_id": id,
        "model_id": selection.model_id,
        "harness": selection.harness,
        "interface": selection.interface,
    });
    save_pending(
        home,
        &pending_name(id),
        &PendingSession {
            dispatcher_url: config.dispatcher_url.clone(),
            stage: Stage::Deferred {
                session_id: id.to_owned(),
                bindings,
                catalog_resolved,
                selection,
            },
        },
        false,
    )?;
    drop(lock);
    writeln!(io::stdout().lock(), "{output}")?;
    Ok(())
}

fn load_deferred(
    home: &ClientHome,
    config: &ClientConfig,
    id: &str,
    file: &str,
) -> Result<(LaunchBindings, bool, Selection)> {
    let pending: PendingSession =
        load_pending(home, file)?.context("no deferred session intent")?;
    let Stage::Deferred {
        session_id,
        bindings,
        catalog_resolved,
        selection,
    } = pending.stage
    else {
        bail!("session is not a never-started deferred intent");
    };
    ensure!(session_id == id, "invalid deferred session ID");
    ensure!(
        pending.dispatcher_url == config.dispatcher_url,
        "client.json Dispatcher URL has changed"
    );
    if catalog_resolved {
        bindings.require_broker(config)?;
    } else {
        bindings.require_configured(config)?;
    }
    selection.validate()?;
    selection.interface.structured()?;
    selection.require_configured_for_stage(config, catalog_resolved)?;
    Ok((bindings, catalog_resolved, selection))
}

fn discard(home: &ClientHome, config: &ClientConfig, id: &str) -> Result<()> {
    let _lock = lock_pending(home, DEFERRED_LOCK, "deferred session transition")?;
    let file = pending_name(id);
    load_deferred(home, config, id, &file)?;
    clear_pending(home, &file)
}

fn get_session(
    dispatcher: &Dispatcher,
    id: &str,
    timeout: Duration,
) -> std::result::Result<HostedSession, DispatcherError> {
    read_response(dispatcher.get(&format!("{SESSIONS}/{id}"), timeout))
}

enum PendingLookup {
    Reconcile,
    Abandon,
}

fn lookup_pending_session(
    dispatcher: &Dispatcher,
    placement: &Placement,
    purpose: PendingLookup,
) -> Result<Option<HostedSession>> {
    let id = &placement.session_id;
    let response = dispatcher
        .get(&format!("{SESSIONS}/{id}"), REQUEST_LIMIT)
        .map_err(|error| DispatcherError::Request(error).for_operation("pending session lookup"))?;
    if response.status() == StatusCode::NOT_FOUND {
        #[derive(Deserialize)]
        struct Rejection {
            error: String,
        }
        let rejection: Rejection = read_json(response, 1024)
            .map_err(|error| error.for_operation("pending session lookup"))?;
        ensure!(
            rejection.error == "unknown_session",
            "pending session lookup did not confirm session absence"
        );
        return Ok(None);
    }
    let current: HostedSession = read_response(Ok(response))
        .map_err(|error| error.for_operation("pending session lookup"))?;
    current.validate(id)?;
    ensure!(
        current.placement.selection.harness == placement.selection.harness
            && current.placement.selection.model_id == placement.selection.model_id
            && current.placement.sandbox_id.is_some() == placement.sandbox_id.is_some()
            && current.placement.workspace_seconds == placement.workspace_seconds
            && (matches!(purpose, PendingLookup::Abandon)
                || current.placement.selection.interface == placement.selection.interface),
        "scoped current session does not match the pending harness selection or workspace type"
    );
    Ok(Some(current))
}

fn abandon(
    home: &ClientHome,
    config: &ClientConfig,
    dispatcher: &Dispatcher,
    id: &str,
) -> Result<()> {
    let file = pending_name(id);
    let pending: PendingSession =
        load_pending(home, &file)?.context("no pending harness launch")?;
    ensure!(
        pending.dispatcher_url == config.dispatcher_url,
        "client.json Dispatcher URL has changed"
    );
    let Stage::Launch {
        placement,
        body,
        catalog_resolved,
    } = pending.stage
    else {
        bail!("no pending harness launch");
    };
    let claims = SignedSession::read(&body, Some(home))?;
    claims.require_placement(&placement, id, config, catalog_resolved)?;
    let until = claims
        .exp
        .checked_add(claims.lease_seconds)
        .context("invalid pending harness launch expiration")?;
    ensure!(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() >= until,
        "cannot abandon pending harness launch before Unix time {until}"
    );
    let current = lookup_pending_session(dispatcher, &placement, PendingLookup::Abandon)?;
    if let Some(current) = current {
        current.report()?;
    }
    clear_pending(home, &file)?;
    writeln!(
        io::stderr().lock(),
        "Forgot the expired local harness submission; this does not end a remote session"
    )?;
    Ok(())
}

fn wait_harness(
    dispatcher: &Dispatcher,
    prior: HostedSession,
    while_status: impl Fn(Status) -> bool,
    limit: Duration,
) -> Result<HostedSession> {
    let id = &prior.placement.session_id;
    let deadline = Instant::now() + limit;
    let mut retries = 0;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(
            !remaining.is_zero(),
            "timed out waiting for harness {}; check session {id} again",
            prior.harness_id
        );
        match get_session(dispatcher, id, remaining.min(REQUEST_LIMIT)) {
            Ok(current) => {
                current.validate(id)?;
                current.same_harness(&prior)?;
                if !while_status(current.status) {
                    return Ok(current);
                }
                retries = 0;
            }
            Err(error) if error.is_retryable() && retries < MAX_POLL_RETRIES => retries += 1,
            Err(error) => return Err(error.for_operation("session lookup")),
        }
        thread::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    }
}

fn visit_sessions(
    dispatcher: &Dispatcher,
    mut visit: impl FnMut(HostedSession) -> Result<()>,
) -> Result<()> {
    #[derive(Deserialize)]
    struct Page {
        sessions: Vec<HostedSession>,
        #[serde(deserialize_with = "required_option")]
        next_after: Option<u64>,
    }

    let mut after = 0;
    loop {
        let page: Page =
            read_response(dispatcher.get(&format!("{SESSIONS}?after={after}"), REQUEST_LIMIT))
                .map_err(|error| error.for_operation("session list"))?;
        ensure!(
            page.next_after.is_none_or(|next| next > after),
            "invalid session list cursor"
        );
        for record in &page.sessions {
            record.validate(&record.placement.session_id)?;
        }
        for record in page.sessions {
            visit(record)?;
        }
        match page.next_after {
            Some(next) => after = next,
            None => return Ok(()),
        }
    }
}

fn list(dispatcher: &Dispatcher, as_json: bool) -> Result<()> {
    let mut stdout = io::stdout().lock();
    if as_json {
        let mut sessions = Vec::new();
        visit_sessions(dispatcher, |record| {
            let choice = record.placement.selection;
            sessions.push(json!({
                "session_id": record.placement.session_id,
                "harness_id": record.harness_id,
                "status": record.status.name(),
                "harness": choice.harness.name(),
                "interface": choice.interface.name(),
                "model_id": choice.model_id,
                "sandbox_id": record.placement.sandbox_id,
            }));
            Ok(())
        })?;
        writeln!(
            stdout,
            "{}",
            serde_json::to_string_pretty(&json!({ "sessions": sessions }))?
        )?;
        return Ok(());
    }
    if ui::stdout_is_pretty() {
        let color = ui::stdout_color();
        let mut records = Vec::new();
        visit_sessions(dispatcher, |record| {
            records.push(record);
            Ok(())
        })?;
        records.reverse();
        if records.is_empty() {
            writeln!(
                stdout,
                "{}",
                ui::paint("No active sessions.", ui::style_dim(), color)
            )?;
            return Ok(());
        }
        let mut table = ui::Table::new(&[
            "SESSION",
            "PROJECT",
            "STATUS",
            "HARNESS",
            "INTERFACE",
            "MODEL",
            "SANDBOX",
        ]);
        for record in records {
            let choice = record.placement.selection;
            table.push(vec![
                ui::Cell::styled(record.placement.session_id, ui::style_bold()),
                ui::Cell::plain(record.project.as_deref().unwrap_or("-")),
                ui::Cell::status(record.status.name()),
                ui::Cell::plain(choice.harness.name()),
                ui::Cell::dim(choice.interface.name()),
                ui::Cell::plain(choice.model_id),
                ui::Cell::dim(record.placement.sandbox_id.as_deref().unwrap_or("-")),
            ]);
        }
        write!(stdout, "{}", table.render(color))?;
        return Ok(());
    }
    visit_sessions(dispatcher, |record| {
        let choice = record.placement.selection;
        writeln!(
            stdout,
            "{} {} {} {} {} {} {}",
            record.placement.session_id,
            record.harness_id,
            record.status.name(),
            choice.harness.name(),
            choice.interface.name(),
            choice.model_id,
            record.placement.sandbox_id.as_deref().unwrap_or("-")
        )?;
        Ok(())
    })
}

fn build_prompt_resume_launch(
    home: &ClientHome,
    config: &ClientConfig,
    id: &str,
    current: &HostedSession,
) -> Result<String> {
    let placement = Placement {
        session_id: id.to_owned(),
        selection: current.placement.selection.clone(),
        sandbox_id: current.placement.sandbox_id.clone(),
        workspace_seconds: if current.placement.sandbox_id.is_some() {
            None
        } else {
            current.placement.workspace_seconds.or(Some(LEASE_SECONDS))
        },
        resume_from: Some(current.harness_id.clone()),
    };
    let extras = LaunchExtras {
        project: current
            .project
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty()),
        compartment: current
            .compartment
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty()),
        repository: current
            .repositories
            .as_deref()
            .and_then(|repos| repos.first())
            .map(|s| s.trim())
            .filter(|v| !v.is_empty()),
        ..LaunchExtras::default()
    };
    sign_hosted_launch_jws(home, config, &placement, &extras)
}

fn prompt_needs_resume(current: &HostedSession) -> bool {
    current.placement.selection.interface != Interface::Tui
        && matches!(
            current.status,
            Status::Suspended
                | Status::Exited
                | Status::Expired
                | Status::Archived
                | Status::Stopping
        )
}

fn prompt_session(
    home: &ClientHome,
    config: &ClientConfig,
    dispatcher: &Dispatcher,
    id: &str,
    prompt_arg: Option<&str>,
    from_stdin: bool,
    as_json: bool,
) -> Result<()> {
    const MAX_PROMPT_BYTES: u64 = 256 * 1024;
    let text = if from_stdin {
        let mut buf = String::new();
        io::stdin()
            .take(MAX_PROMPT_BYTES + 1)
            .read_to_string(&mut buf)
            .context("reading prompt from stdin")?;
        ensure!(
            buf.len() as u64 <= MAX_PROMPT_BYTES,
            "prompt exceeds maximum size ({MAX_PROMPT_BYTES} bytes)"
        );
        buf
    } else {
        prompt_arg.unwrap_or_default().to_owned()
    };
    ensure!(!text.trim().is_empty(), "prompt cannot be empty");

    let current = get_session(dispatcher, id, REQUEST_LIMIT)
        .map_err(|error| error.for_operation("session lookup"))?;
    current.validate(id)?;

    let mut body = json!({ "prompt": text });
    let mut sent_resume = false;
    if prompt_needs_resume(&current) {
        let token = build_prompt_resume_launch(home, config, id, &current)?;
        body["resume_launch"] = json!(token);
        sent_resume = true;
    }

    let first_attempt: std::result::Result<serde_json::Value, DispatcherError> =
        read_response(dispatcher.post(&format!("{SESSIONS}/{id}/invocations"), body.to_string()));
    let receipt = match first_attempt {
        Ok(receipt) => receipt,
        Err(DispatcherError::Status(StatusCode::CONFLICT, _)) if !sent_resume => {
            let refreshed = get_session(dispatcher, id, REQUEST_LIMIT)
                .map_err(|error| error.for_operation("session lookup"))?;
            refreshed.validate(id)?;
            if prompt_needs_resume(&refreshed) {
                let token = build_prompt_resume_launch(home, config, id, &refreshed)?;
                body["resume_launch"] = json!(token);
                read_response(
                    dispatcher.post(&format!("{SESSIONS}/{id}/invocations"), body.to_string()),
                )
                .map_err(|error| error.for_operation("session prompt"))?
            } else {
                return Err(DispatcherError::Status(StatusCode::CONFLICT, None)
                    .for_operation("session prompt"));
            }
        }
        Err(error) => return Err(error.for_operation("session prompt")),
    };

    let mut stdout = io::stdout().lock();
    if as_json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&receipt)?)?;
    } else {
        let inv_id = receipt
            .get("invocation_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("-");
        let status = receipt
            .get("status")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("submitted");
        writeln!(stdout, "Invocation: {inv_id} ({status})")?;
    }
    Ok(())
}

fn inspect_session(dispatcher: &Dispatcher, id: &str, as_json: bool) -> Result<()> {
    let raw: serde_json::Value =
        read_response(dispatcher.get(&format!("{SESSIONS}/{id}"), REQUEST_LIMIT))
            .map_err(|error| error.for_operation("session inspect"))?;
    ensure!(
        raw.get("session_id").and_then(serde_json::Value::as_str) == Some(id),
        "Dispatcher returned a mismatched session ID"
    );
    let mut stdout = io::stdout().lock();
    if as_json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&raw)?)?;
        return Ok(());
    }
    let field = |key: &str| {
        raw.get(key)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("-")
    };
    if ui::stdout_is_pretty() {
        let color = ui::stdout_color();
        let row = |label: &str, value: &str| {
            format!(
                "  {}  {}\n",
                ui::paint(&format!("{label:<11}"), ui::style_dim(), color),
                value
            )
        };
        let status_cell = ui::Cell::status(field("status"));
        let status_str = match status_cell.style {
            Some(s) => ui::paint(&status_cell.text, s, color),
            None => status_cell.text,
        };
        writeln!(
            stdout,
            "{}",
            ui::paint(field("session_id"), ui::style_cyan_bold(), color)
        )?;
        write!(stdout, "{}", row("Status", &status_str))?;
        write!(stdout, "{}", row("Harness", field("harness")))?;
        write!(stdout, "{}", row("Harness ID", field("harness_id")))?;
        write!(stdout, "{}", row("Interface", field("interface")))?;
        write!(stdout, "{}", row("Model", field("model_id")))?;
        write!(stdout, "{}", row("Sandbox", field("sandbox_id")))?;
        if let Some(project) = raw.get("project").and_then(serde_json::Value::as_str) {
            write!(stdout, "{}", row("Project", project))?;
        }
        if let Some(state) = raw.get("state").and_then(serde_json::Value::as_str) {
            write!(stdout, "{}", row("State", state))?;
        }
        return Ok(());
    }
    writeln!(stdout, "Session: {}", field("session_id"))?;
    writeln!(stdout, "Harness ID: {}", field("harness_id"))?;
    writeln!(stdout, "Status: {}", field("status"))?;
    writeln!(stdout, "Harness: {}", field("harness"))?;
    writeln!(stdout, "Interface: {}", field("interface"))?;
    writeln!(stdout, "Model: {}", field("model_id"))?;
    writeln!(stdout, "Sandbox: {}", field("sandbox_id"))?;
    if let Some(project) = raw.get("project").and_then(serde_json::Value::as_str) {
        writeln!(stdout, "Project: {project}")?;
    }
    if let Some(state) = raw.get("state").and_then(serde_json::Value::as_str) {
        writeln!(stdout, "State: {state}")?;
    }
    Ok(())
}

fn read_transcript(dispatcher: &Dispatcher, id: &str, as_json: bool) -> Result<()> {
    #[derive(Deserialize)]
    struct TranscriptPage {
        session_id: String,
        entries: Vec<serde_json::Value>,
        #[serde(default)]
        next_after: Option<u64>,
    }

    let mut all_entries = Vec::new();
    let mut after: Option<u64> = None;
    loop {
        let path = match after {
            Some(cursor) => format!("{SESSIONS}/{id}/transcript?after={cursor}"),
            None => format!("{SESSIONS}/{id}/transcript"),
        };
        let page: TranscriptPage = read_response(dispatcher.get(&path, REQUEST_LIMIT))
            .map_err(|error| error.for_operation("transcript read"))?;
        ensure!(
            page.session_id == id,
            "Dispatcher returned a mismatched transcript session ID"
        );
        if let (Some(prev), Some(next)) = (after, page.next_after) {
            ensure!(next > prev, "invalid transcript cursor");
        }
        all_entries.extend(page.entries);
        match page.next_after {
            Some(next) => after = Some(next),
            None => break,
        }
    }

    let mut stdout = io::stdout().lock();
    if as_json {
        let output = json!({
            "session_id": id,
            "entries": all_entries,
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&output)?)?;
        return Ok(());
    }
    if all_entries.is_empty() {
        writeln!(stdout, "No transcript entries for session {id}.")?;
        return Ok(());
    }
    for entry in &all_entries {
        let seq = entry
            .get("sequence")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        if let (Some(role), Some(content)) = (
            entry.get("role").and_then(serde_json::Value::as_str),
            entry.get("content").and_then(serde_json::Value::as_str),
        ) {
            let line = format!("[#{seq}] {role}: {content}\n");
            super::write_output(&mut stdout, &line)?;
        } else {
            let kind = entry
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("entry");
            let body = match entry.get("payload") {
                Some(serde_json::Value::String(s)) => s.clone(),
                Some(val) => serde_json::to_string(val)?,
                None => String::new(),
            };
            let line = format!("[#{seq}] {kind}: {body}\n");
            super::write_output(&mut stdout, &line)?;
        }
    }
    Ok(())
}

fn fetch_transcript_export(dispatcher: &Dispatcher, id: &str) -> Result<serde_json::Value> {
    let path = format!("{SESSIONS}/{id}/transcript/export");
    let doc: serde_json::Value = read_response(dispatcher.get(&path, WAIT_LIMIT))
        .map_err(|error| error.for_operation("transcript export"))?;
    let schema = doc
        .get("schema")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    ensure!(
        schema == "agent-plane.transcript.v1",
        "Dispatcher returned unexpected transcript schema: {schema}"
    );
    Ok(doc)
}

fn export_transcript(dispatcher: &Dispatcher, id: &str, output: Option<&Path>) -> Result<()> {
    let doc = fetch_transcript_export(dispatcher, id)?;
    let serialized = format!("{}\n", serde_json::to_string_pretty(&doc)?);
    if let Some(dest) = output {
        std::fs::write(dest, serialized.as_bytes())
            .with_context(|| format!("failed to write transcript to {}", dest.display()))?;
    } else {
        let mut stdout = io::stdout().lock();
        super::write_output(&mut stdout, &serialized)?;
    }
    Ok(())
}

fn share_transcript(
    dispatcher: &Dispatcher,
    id: &str,
    viewer: Option<&str>,
    public: bool,
    as_json: bool,
) -> Result<()> {
    let doc = fetch_transcript_export(dispatcher, id)?;
    let serialized = format!("{}\n", serde_json::to_string_pretty(&doc)?);
    let title = doc
        .pointer("/session/title")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let desc = match title {
        Some(t) => format!("Agent Plane transcript: {t}"),
        None => format!("Agent Plane transcript {id}"),
    };

    let gh_bin = std::env::var("AP_GH_BIN").unwrap_or_else(|_| "gh".to_string());
    let mut cmd = std::process::Command::new(&gh_bin);
    cmd.args([
        "gist",
        "create",
        "--filename",
        "transcript.json",
        "--desc",
        &desc,
    ]);
    if public {
        cmd.arg("--public");
    }
    cmd.arg("-");
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn `{gh_bin}` to publish GitHub Gist"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(serialized.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("gh gist create failed: {stderr}");
    }
    let gist_url = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let gist_id = gist_url
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("unexpected gh gist create output: {gist_url}"))?
        .to_string();

    let env_viewer = std::env::var("AP_TRANSCRIPT_VIEWER_URL").ok();
    let base = viewer
        .or(env_viewer.as_deref())
        .unwrap_or(DEFAULT_TRANSCRIPT_VIEWER_URL)
        .trim_end_matches('/');
    let viewer_url = format!("{base}#gist={gist_id}");

    let mut stdout = io::stdout().lock();
    if as_json {
        let payload = json!({
            "session_id": id,
            "gist_id": gist_id,
            "gist_url": gist_url,
            "viewer_url": viewer_url,
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        writeln!(stdout, "{viewer_url}")?;
    }
    Ok(())
}

fn end_session(
    dispatcher: &Dispatcher,
    id: &str,
    reason: Option<&str>,
    as_json: bool,
) -> Result<()> {
    let body = json!({
        "ended_by": "client",
        "reason": reason.unwrap_or("session_ended"),
    });
    let receipt: serde_json::Value =
        read_response(dispatcher.post(&format!("{SESSIONS}/{id}/end"), body.to_string()))
            .map_err(|error| error.for_operation("session end"))?;
    let mut stdout = io::stdout().lock();
    if as_json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&receipt)?)?;
    } else {
        writeln!(stdout, "Session {id} ended.")?;
    }
    Ok(())
}

fn pick_resume(dispatcher: &Dispatcher) -> Result<Option<HostedSession>> {
    let mut choices = Vec::new();
    visit_sessions(dispatcher, |record| {
        ensure!(
            choices.len() < MAX_RESUME_CHOICES,
            "too many sessions to display; run ap sessions and pass a session ID to ap resume"
        );
        choices.push(record);
        Ok(())
    })?;
    let mut stdout = io::stdout().lock();
    if choices.is_empty() {
        writeln!(stdout, "No sessions to resume.")?;
        return Ok(None);
    }
    writeln!(
        stdout,
        "Last known status shown. Resuming may start a harness or sandbox."
    )?;
    for (index, record) in choices.iter().enumerate() {
        let choice = &record.placement.selection;
        writeln!(
            stdout,
            "{}) {} {} {} {}",
            index + 1,
            record.placement.session_id,
            record.status.name(),
            choice.harness.name(),
            choice.model_id
        )?;
    }
    write!(stdout, "Select a session by number (Enter to cancel): ")?;
    stdout.flush()?;

    let mut input = [0; MAX_RESUME_INPUT_BYTES];
    let count = io::stdin().lock().read(&mut input)?;
    if count == 0 {
        return Ok(None);
    }
    let input = input[..count]
        .strip_suffix(b"\n")
        .context("incomplete or too long session selection")?
        .trim_ascii();
    if input.is_empty() {
        return Ok(None);
    }
    let invalid = || anyhow::anyhow!("select a session number between 1 and {}", choices.len());
    ensure!(input.iter().all(u8::is_ascii_digit), invalid());
    let index = std::str::from_utf8(input)?
        .parse::<usize>()
        .map_err(|_| invalid())?;
    ensure!((1..=choices.len()).contains(&index), invalid());
    Ok(choices.into_iter().nth(index - 1))
}

fn submit_pending(
    home: &ClientHome,
    config: &ClientConfig,
    dispatcher: &Dispatcher,
    pending: PendingSession,
    replay: bool,
) -> Result<HostedSession> {
    let Stage::Launch {
        placement,
        body,
        catalog_resolved,
    } = pending.stage
    else {
        unreachable!()
    };
    let id = &placement.session_id;
    let file = pending_name(id);
    let hint =
        || format!("harness launch not confirmed; run ap resume {id} to retry the exact request");
    let response = dispatcher
        .post(SESSIONS, body)
        .map_err(|error| DispatcherError::Request(error).for_operation("harness launch"))
        .with_context(hint)?;
    let status = response.status();
    if !status.is_success() {
        let rejection = definitive_rejection(response);
        let error = DispatcherError::Status(status, rejection).for_operation("harness launch");
        if replay
            && matches!(
                rejection,
                Some("operation_conflict" | "launch_not_authorized")
            )
        {
            let abandon = || {
                format!(
                    "run ap resume {id} --abandon after the signed launch window and lease have expired to forget the local submission"
                )
            };
            let current = lookup_pending_session(dispatcher, &placement, PendingLookup::Reconcile)
                .with_context(abandon)?;
            if let Some(current) = current
                && Some(current.harness_id.as_str()) != placement.resume_from.as_deref()
            {
                if current.placement == placement {
                    clear_pending(home, &file)?;
                } else {
                    writeln!(
                        io::stderr().lock(),
                        "Using the current scoped harness; the pending submission was retained; {}",
                        abandon()
                    )?;
                }
                return Ok(current);
            }
            return Err(error).with_context(abandon);
        }
        if !replay && rejection.is_some() {
            if placement.resume_from.is_none() {
                save_pending(
                    home,
                    &file,
                    &PendingSession {
                        dispatcher_url: pending.dispatcher_url,
                        stage: Stage::Start {
                            on_demand: placement.workspace_seconds.is_some(),
                            bindings: config.launch_bindings(),
                            catalog_resolved,
                            selection: placement.selection,
                        },
                    },
                    true,
                )?;
            } else {
                clear_pending(home, &file)?;
            }
        }
        let error = match rejection {
            Some("operation_conflict") if placement.resume_from.is_some() => error.context(format!(
                "cannot replace the prior harness yet: its authorization may still be charged until the original lease expires, or the placement may have changed; retry ap resume {id}")),
            Some("capacity_exhausted") => error.context("Broker has no capacity for this harness"),
            _ => error,
        };
        return Err(if replay || rejection.is_none() {
            error.context(hint())
        } else {
            error
        });
    }
    let receipt = (|| {
        let receipt: HostedSession =
            read_response(Ok(response)).map_err(|error| error.for_operation("harness launch"))?;
        receipt.validate(id)?;
        ensure!(
            receipt.placement == placement,
            "Dispatcher returned mismatched signed harness placement"
        );
        Ok::<_, anyhow::Error>(receipt)
    })()
    .with_context(hint)?;
    clear_pending(home, &file)?;
    Ok(receipt)
}

#[derive(Default)]
struct LaunchExtras<'a> {
    template: Option<&'a str>,
    args: &'a [String],
    git_ref: Option<&'a str>,
    project: Option<&'a str>,
    compartment: Option<&'a str>,
    repository: Option<&'a str>,
    catalog_resolved: bool,
}

fn sign_hosted_launch_jws(
    home: &ClientHome,
    config: &ClientConfig,
    placement: &Placement,
    extras: &LaunchExtras<'_>,
) -> Result<String> {
    let id = &placement.session_id;
    placement.validate_launch(id)?;
    let mut claims = config.bindings(120)?;
    if let Some(project) = extras.project {
        claims["project"] = json!(project);
    }
    if let Some(compartment) = extras.compartment {
        claims["compartment"] = json!(compartment);
    }
    if let Some(repository) = extras.repository {
        claims["repository"] = json!(repository);
    }
    claims["session_id"] = json!(placement.session_id);
    claims["sandbox_id"] = json!(placement.sandbox_id);
    if let Some(seconds) = placement.workspace_seconds {
        claims["workspace_seconds"] = json!(seconds);
    }
    claims["resume_from"] = json!(placement.resume_from);
    claims["harness"] = json!(placement.selection.harness);
    claims["interface"] = json!(placement.selection.interface);
    claims["model_id"] = json!(placement.selection.model_id);
    if let Some(template) = extras.template {
        claims["template"] = json!(template);
    }
    match (placement.selection.harness, extras.args) {
        (Harness::Pi, [flag, level]) if flag == "--thinking" => {
            claims["thinking_level"] = json!(level);
        }
        (_, []) => {}
        (_, args) => claims["args"] = json!(args),
    }
    if let Some(git_ref) = extras.git_ref {
        claims["git_ref"] = json!(git_ref);
    }
    claims["jti"] = json!(Uuid::new_v4().simple().to_string());
    claims["lease_seconds"] = json!(LEASE_SECONDS);
    home.sign(claims, "ap-host+jwt")
}

fn launch_with_extras(
    home: &ClientHome,
    config: &ClientConfig,
    dispatcher: &Dispatcher,
    placement: Placement,
    extras: LaunchExtras<'_>,
) -> Result<HostedSession> {
    let id = &placement.session_id;
    let token = sign_hosted_launch_jws(home, config, &placement, &extras)?;
    let file = pending_name(id);
    let replace = placement.resume_from.is_none();
    let pending = PendingSession {
        dispatcher_url: config.dispatcher_url.clone(),
        stage: Stage::Launch {
            placement,
            body: json!({ "launch": token }).to_string(),
            catalog_resolved: extras.catalog_resolved,
        },
    };
    save_pending(home, &file, &pending, replace)?;
    submit_pending(home, config, dispatcher, pending, false)
}

fn suspend(
    home: &ClientHome,
    config: &ClientConfig,
    dispatcher: &Dispatcher,
    current: HostedSession,
) -> Result<()> {
    if current.status == Status::Suspended {
        return Ok(());
    }
    ensure!(
        matches!(
            current.status,
            Status::Starting | Status::Running | Status::Stopping
        ),
        "harness is {}; cannot suspend it",
        current.status.name()
    );
    let id = &current.placement.session_id;
    let mut claims = config.bindings(60)?;
    if let Some(project) = current
        .project
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        claims["project"] = json!(project);
    }
    if let Some(compartment) = current
        .compartment
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        claims["compartment"] = json!(compartment);
    }
    if let Some(repo) = current
        .repositories
        .as_deref()
        .and_then(|repos| repos.first())
        .map(|s| s.trim())
        .filter(|value| !value.is_empty())
    {
        claims["repository"] = json!(repo);
    }
    claims["session_id"] = json!(id);
    claims["sub"] = json!(current.harness_id);
    let token = home.sign(claims, "ap-host-suspend+jwt")?;
    let response = dispatcher.post(
        &format!("{SESSIONS}/{id}/suspend"),
        json!({ "launch": token }).to_string(),
    );
    let receipt: HostedSession =
        read_response(response).map_err(|error| error.for_operation("harness suspend"))?;
    receipt.validate(id)?;
    receipt.same_harness(&current)?;
    let receipt = if receipt.status == Status::Suspended {
        receipt
    } else {
        wait_harness(
            dispatcher,
            receipt,
            |status| {
                matches!(
                    status,
                    Status::Starting | Status::Running | Status::Stopping
                )
            },
            REQUEST_LIMIT,
        )?
    };
    ensure!(
        receipt.status == Status::Suspended,
        "harness is {}, not suspended",
        receipt.status.name()
    );
    writeln!(
        io::stderr().lock(),
        "Harness suspended; workspace unchanged"
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn initial_placement(
    home: &ClientHome,
    config: &ClientConfig,
    dispatcher: &Dispatcher,
    id: &str,
    bindings: &LaunchBindings,
    catalog_resolved: bool,
    selection: Selection,
    on_demand: bool,
) -> Result<HostedSession> {
    selection.validate()?;
    selection.terminal()?;
    selection.require_configured_for_stage(config, catalog_resolved)?;
    let launch_config = config.with_launch_bindings(bindings);
    let sandbox_id = if on_demand {
        None
    } else {
        Some(hosted_workspace(home, &launch_config, dispatcher, id, None)?)
    };
    launch_with_extras(
        home,
        &launch_config,
        dispatcher,
        Placement {
            session_id: id.to_owned(),
            selection,
            sandbox_id,
            workspace_seconds: on_demand.then_some(LEASE_SECONDS),
            resume_from: None,
        },
        LaunchExtras {
            catalog_resolved,
            ..LaunchExtras::default()
        },
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Attachment {
    Fresh,
    Recovered,
    Live,
}

fn resume(
    home: &ClientHome,
    config: &ClientConfig,
    dispatcher: &Dispatcher,
    id: &str,
    expected: Option<Interface>,
    picked: Option<&HostedSession>,
) -> Result<(HostedSession, Attachment)> {
    let file = pending_name(id);
    if let Some(pending) = load_pending::<PendingSession>(home, &file)? {
        ensure!(
            picked.is_none(),
            "session has a pending local operation; run ap resume {id} to recover it"
        );
        ensure!(
            pending.dispatcher_url == config.dispatcher_url,
            "client.json Dispatcher URL has changed"
        );
        return match pending.stage {
            Stage::Deferred { .. } => {
                let lock = lock_pending(home, DEFERRED_LOCK, "deferred session transition")?;
                let (bindings, catalog_resolved, selection) = load_deferred(home, config, id, &file)?;
                selection.require_interface(expected)?;
                save_pending(
                    home,
                    &file,
                    &PendingSession {
                        dispatcher_url: pending.dispatcher_url,
                        stage: Stage::Start {
                            on_demand: true,
                            bindings: bindings.clone(),
                            catalog_resolved,
                            selection: selection.clone(),
                        },
                    },
                    true,
                )?;
                drop(lock);
                let receipt = initial_placement(
                    home,
                    config,
                    dispatcher,
                    id,
                    &bindings,
                    catalog_resolved,
                    selection,
                    true,
                )?;
                Ok((receipt, Attachment::Fresh))
            }
            Stage::Start {
                on_demand,
                bindings,
                catalog_resolved,
                selection,
            } => {
                selection.require_interface(expected)?;
                if catalog_resolved {
                    bindings.require_broker(config)?;
                } else {
                    bindings.require_configured(config)?;
                }
                let receipt = initial_placement(
                    home,
                    config,
                    dispatcher,
                    id,
                    &bindings,
                    catalog_resolved,
                    selection,
                    on_demand,
                )?;
                Ok((receipt, Attachment::Fresh))
            }
            Stage::Launch {
                ref placement,
                ref body,
                catalog_resolved,
            } => {
                placement.selection.require_interface(expected)?;
                SignedSession::read(body, None)?.require_placement(
                    placement,
                    id,
                    config,
                    catalog_resolved,
                )?;
                placement.selection.terminal()?;
                let receipt = submit_pending(home, config, dispatcher, pending, true)?;
                Ok((receipt, Attachment::Recovered))
            }
        };
    }
    let mut current = get_session(dispatcher, id, REQUEST_LIMIT)
        .map_err(|error| error.for_operation("session lookup"))?;
    current.validate(id)?;
    let target_interface = match expected {
        Some(Interface::Tui) => Some(Interface::Tui),
        Some(structured) => {
            current
                .placement
                .selection
                .require_interface(Some(structured))?;
            Some(structured)
        }
        None if io::stdin().is_terminal() && io::stdout().is_terminal() => Some(Interface::Tui),
        None => None,
    };
    if let Some(picked) = picked {
        current
            .same_harness(picked)
            .context("session changed since selection")?;
    }
    if target_interface == Some(Interface::Tui) {
        pane::require_terminal()?;
    } else {
        current.placement.selection.terminal()?;
    }
    if matches!(current.status, Status::Starting | Status::Stopping) {
        current = wait_harness(
            dispatcher,
            current,
            |status| matches!(status, Status::Starting | Status::Stopping),
            WAIT_LIMIT,
        )?;
    }
    if current.status == Status::Running {
        if target_interface.is_none_or(|iface| current.placement.selection.interface == iface) {
            return Ok((current, Attachment::Live));
        }
        suspend(home, config, dispatcher, current)?;
        current = get_session(dispatcher, id, REQUEST_LIMIT)
            .map_err(|error| error.for_operation("session lookup"))?;
        current.validate(id)?;
    }
    let mut selection = current.placement.selection;
    if let Some(iface) = target_interface {
        selection.interface = iface;
    }
    selection.validate()?;
    let sandbox_id = if current.placement.workspace_seconds.is_some() {
        None
    } else {
        match current.placement.sandbox_id.as_deref() {
            Some(prior) => Some(hosted_workspace(home, config, dispatcher, id, Some(prior))?),
            None => None,
        }
    };
    let extras = LaunchExtras {
        project: current
            .project
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty()),
        compartment: current
            .compartment
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty()),
        repository: current
            .repositories
            .as_deref()
            .and_then(|repos| repos.first())
            .map(|s| s.trim())
            .filter(|v| !v.is_empty()),
        ..LaunchExtras::default()
    };
    let receipt = launch_with_extras(
        home,
        config,
        dispatcher,
        Placement {
            session_id: id.to_owned(),
            selection,
            sandbox_id,
            workspace_seconds: current.placement.workspace_seconds,
            resume_from: Some(current.harness_id),
        },
        extras,
    )?;
    Ok((receipt, Attachment::Fresh))
}

pub fn session(home: &Path, uid: u32, command: SessionCommand<'_>) -> Result<ExitCode> {
    if matches!(command, SessionCommand::PickResume) {
        ensure!(
            io::stdin().is_terminal() && io::stdout().is_terminal(),
            "ap resume without a session ID requires terminal stdin and stdout; use ap resume SESSION_ID instead"
        );
    }
    let home = ClientHome::open(home, uid)?;
    let config = home.config()?;
    let mut picker = None;
    let mut resolved_dispatcher = None;
    let (id, new_launch, expected) = match command {
        SessionCommand::List { json } => {
            list(&Dispatcher::open(&home, &config)?, json)?;
            return Ok(ExitCode::SUCCESS);
        }
        SessionCommand::Prompt {
            id,
            prompt,
            stdin,
            json,
        } => {
            prompt_session(
                &home,
                &config,
                &Dispatcher::open(&home, &config)?,
                id,
                prompt,
                stdin,
                json,
            )?;
            return Ok(ExitCode::SUCCESS);
        }
        SessionCommand::Inspect { id, json } => {
            inspect_session(&Dispatcher::open(&home, &config)?, id, json)?;
            return Ok(ExitCode::SUCCESS);
        }
        SessionCommand::Transcript { id, json } => {
            read_transcript(&Dispatcher::open(&home, &config)?, id, json)?;
            return Ok(ExitCode::SUCCESS);
        }
        SessionCommand::ExportTranscript { id, output } => {
            export_transcript(&Dispatcher::open(&home, &config)?, id, output)?;
            return Ok(ExitCode::SUCCESS);
        }
        SessionCommand::ShareTranscript {
            id,
            viewer,
            public,
            json,
        } => {
            share_transcript(&Dispatcher::open(&home, &config)?, id, viewer, public, json)?;
            return Ok(ExitCode::SUCCESS);
        }
        SessionCommand::End { id, reason, json } => {
            end_session(&Dispatcher::open(&home, &config)?, id, reason, json)?;
            return Ok(ExitCode::SUCCESS);
        }
        SessionCommand::Discard(id) => {
            discard(&home, &config, id)?;
            return Ok(ExitCode::SUCCESS);
        }
        SessionCommand::PickResume => {
            let dispatcher = Dispatcher::open(&home, &config)?;
            let Some(picked) = pick_resume(&dispatcher)? else {
                return Ok(ExitCode::SUCCESS);
            };
            let id = picked.placement.session_id.clone();
            picker = Some((dispatcher, picked));
            (id, None, Some(Interface::Tui))
        }
        SessionCommand::Resume(id, expected) => (
            id.to_owned(),
            None,
            expected
                .map(|value| Interface::parse(value)?.structured())
                .transpose()?,
        ),
        SessionCommand::ResumeRpcTail(id) => (id.to_owned(), None, Some(Interface::Rpc)),
        SessionCommand::Abandon(id) | SessionCommand::Suspend(id) => (id.to_owned(), None, None),
        SessionCommand::New {
            repository,
            harness,
            interface,
            defer,
        } => {
            ensure!(
                valid_repository(repository),
                "--github requires a GitHub owner/repo"
            );
            let interface = Interface::parse(interface)?;
            if defer {
                interface.structured()?;
            }
            config.validate_bindings()?;
            let (resolved_bindings, mut catalog_resolved) = if repository == config.repository {
                (config.launch_bindings(), false)
            } else {
                let dispatcher = Dispatcher::open(&home, &config)?;
                let resolved =
                    super::resolve_repository_bindings(&dispatcher, &config, repository)?;
                resolved_dispatcher = Some(dispatcher);
                resolved
            };
            let (model_id, model_from_catalog) = resolve_model_id(
                &home,
                &config,
                &mut resolved_dispatcher,
                harness,
                &resolved_bindings.repository,
                &resolved_bindings.project,
            )?;
            catalog_resolved |= model_from_catalog;
            let selection = Selection {
                harness,
                interface,
                model_id,
            };
            selection.validate()?;
            let id = Uuid::new_v4().simple().to_string();
            if defer {
                super::dispatcher_client(&config.dispatcher_url)?;
                save_deferred(
                    &home,
                    &config,
                    &id,
                    resolved_bindings,
                    catalog_resolved,
                    selection,
                )?;
                return Ok(ExitCode::SUCCESS);
            }
            selection.terminal()?;
            (
                id,
                Some((resolved_bindings, catalog_resolved, selection)),
                None,
            )
        }
    };
    let (dispatcher, picked) = match picker {
        Some((dispatcher, picked)) => (dispatcher, Some(picked)),
        None => match resolved_dispatcher {
            Some(dispatcher) => (dispatcher, None),
            None => (Dispatcher::open(&home, &config)?, None),
        },
    };
    writeln!(io::stderr().lock(), "Session: {id}")?;
    let lock = lock_pending(
        &home,
        &format!("session-{id}.lock"),
        "hosted session operation",
    )?;
    if matches!(command, SessionCommand::Abandon(_)) {
        abandon(&home, &config, &dispatcher, &id)?;
        return Ok(ExitCode::SUCCESS);
    }
    if matches!(command, SessionCommand::Suspend(_)) {
        let current = get_session(&dispatcher, &id, REQUEST_LIMIT)
            .map_err(|error| error.for_operation("session lookup"))?;
        current.validate(&id)?;
        current.report()?;
        suspend(&home, &config, &dispatcher, current)?;
        return Ok(ExitCode::SUCCESS);
    }
    let (receipt, attachment) = if let Some((bindings, catalog_resolved, selection)) = new_launch {
        save_pending(
            &home,
            &pending_name(&id),
            &PendingSession {
                dispatcher_url: config.dispatcher_url.clone(),
                stage: Stage::Start {
                    on_demand: true,
                    bindings: bindings.clone(),
                    catalog_resolved,
                    selection: selection.clone(),
                },
            },
            false,
        )?;
        (
            initial_placement(
                &home,
                &config,
                &dispatcher,
                &id,
                &bindings,
                catalog_resolved,
                selection,
                true,
            )?,
            Attachment::Fresh,
        )
    } else {
        resume(&home, &config, &dispatcher, &id, expected, picked.as_ref())?
    };
    let mode = if matches!(command, SessionCommand::ResumeRpcTail(_)) {
        pane::Mode::RpcTail
    } else if receipt.placement.selection.interface == Interface::Tui {
        pane::Mode::Tui
    } else {
        pane::Mode::Structured
    };
    wait_and_attach(
        &home, &config, dispatcher, &id, receipt, attachment, expected, mode, lock,
    )
}

#[allow(clippy::too_many_arguments)]
fn wait_and_attach(
    home: &ClientHome,
    config: &ClientConfig,
    dispatcher: Dispatcher,
    id: &str,
    mut receipt: HostedSession,
    attachment: Attachment,
    expected: Option<Interface>,
    mode: pane::Mode,
    lock: std::fs::File,
) -> Result<ExitCode> {
    receipt.placement.selection.require_interface(expected)?;
    receipt.report()?;
    if attachment != Attachment::Live {
        receipt = wait_harness(
            &dispatcher,
            receipt,
            |status| status == Status::Starting,
            WAIT_LIMIT,
        )?;
    }
    ensure!(
        receipt.status == Status::Running,
        "harness {} is {}; use ap resume {id} to reconnect or wake it",
        receipt.harness_id,
        receipt.status.name()
    );
    if attachment != Attachment::Fresh
        && let Some(prior) = receipt.placement.sandbox_id.as_deref()
    {
        hosted_workspace(home, config, &dispatcher, id, Some(prior))?;
    }
    drop(lock);
    pane::attach(
        dispatcher,
        format!("{SESSIONS}/{id}/pane"),
        receipt.harness_id,
        mode,
        attachment == Attachment::Fresh,
    )?;
    Ok(ExitCode::SUCCESS)
}

fn upload_scratch_snapshot(
    dispatcher: &Dispatcher,
    session_id: &str,
    snapshot: &crate::ergonomics::LocalSnapshot,
) -> Result<String> {
    #[derive(Deserialize)]
    struct ScratchReceipt {
        session_id: String,
        #[serde(rename = "ref")]
        git_ref: String,
    }

    let extra_header = snapshot
        .branch
        .as_deref()
        .map(|branch| ("X-Agent-Plane-Scratch-Branch", branch));
    let response = dispatcher.post_bytes(
        &format!("{SESSIONS}/{session_id}/scratch_snapshot"),
        "application/octet-stream",
        extra_header,
        snapshot.bundle.clone(),
        WAIT_LIMIT,
    );
    let receipt: ScratchReceipt =
        read_response(response).map_err(|error| error.for_operation("scratch snapshot upload"))?;
    ensure!(
        receipt.session_id == session_id && receipt.git_ref.starts_with("refs/scratch/"),
        "Dispatcher returned an invalid scratch snapshot receipt"
    );
    Ok(receipt.git_ref)
}

fn find_last_session(
    dispatcher: &Dispatcher,
    harness: Harness,
    project: &str,
) -> Result<Option<HostedSession>> {
    let mut last = None;
    visit_sessions(dispatcher, |record| {
        if record.placement.selection.harness == harness
            && record.project.as_deref().is_none_or(|p| p == project)
        {
            last = Some(record);
        }
        Ok(())
    })?;
    Ok(last)
}

pub fn launch_ergonomic(
    home: &Path,
    uid: u32,
    request: crate::ergonomics::ResolvedLaunch,
) -> Result<ExitCode> {
    let plane_home = crate::ergonomics::resolve_plane_home(home, uid, request.plane.as_deref())?;
    let home = ClientHome::open(&plane_home, uid)?;
    let mut config = home.config()?;
    let harness = Harness::parse(&request.harness)?;
    let dispatcher = Dispatcher::open(&home, &config)?;
    let catalog_resolved = request.repository != config.repository;
    if request.repository == crate::ergonomics::SCRATCH_PROJECT {
        config.project = crate::ergonomics::SCRATCH_PROJECT.to_owned();
        config.repository = crate::ergonomics::SCRATCH_PROJECT.to_owned();
    } else if catalog_resolved {
        if valid_repository(&request.repository) {
            let (bindings, _) =
                super::resolve_repository_bindings(&dispatcher, &config, &request.repository)?;
            config = config.with_launch_bindings(&bindings);
        } else {
            config.project = request.repository.clone();
        }
    }

    if request.continue_session {
        let Some(last) = find_last_session(&dispatcher, harness, &config.project)? else {
            bail!(
                "no previous {} session found to continue for {}; omit --continue to start a new session",
                harness.name(),
                request.repository
            );
        };
        let id = last.placement.session_id.clone();
        writeln!(io::stderr().lock(), "Session: {id}")?;
        let lock = lock_pending(
            &home,
            &format!("session-{id}.lock"),
            "hosted session operation",
        )?;
        let (receipt, attachment) = resume(
            &home,
            &config,
            &dispatcher,
            &id,
            Some(Interface::Tui),
            Some(&last),
        )?;
        return wait_and_attach(
            &home,
            &config,
            dispatcher,
            &id,
            receipt,
            attachment,
            Some(Interface::Tui),
            pane::Mode::Tui,
            lock,
        );
    }

    let (model_id, model_from_catalog) = match request.model {
        Some(model) => (model, false),
        None => {
            let mut opt_dispatcher = Some(dispatcher.clone());
            resolve_model_id(
                &home,
                &config,
                &mut opt_dispatcher,
                harness,
                &config.repository,
                &config.project,
            )?
        }
    };
    let catalog_resolved = catalog_resolved || model_from_catalog;
    let selection = Selection {
        harness,
        interface: Interface::Tui,
        model_id,
    };
    selection.validate()?;
    config.validate_bindings()?;
    selection.terminal()?;

    let id = Uuid::new_v4().simple().to_string();
    writeln!(io::stderr().lock(), "Session: {id}")?;
    let scratch_ref = if let Some(ref local_dir) = request.local_checkout {
        if let Some(snapshot) = crate::ergonomics::detect_and_snapshot_local_repo(local_dir)? {
            let git_ref = upload_scratch_snapshot(&dispatcher, &id, &snapshot)?;
            let reason = match (snapshot.has_uncommitted, snapshot.has_unpushed) {
                (true, true) => "uncommitted changes and unpushed commits",
                (true, false) => "uncommitted changes",
                (false, true) => "unpushed branch",
                (false, false) => "local state",
            };
            writeln!(
                io::stderr().lock(),
                "Snapshotted local working tree ({reason}) -> {git_ref}"
            )?;
            Some(git_ref)
        } else {
            None
        }
    } else {
        None
    };
    let lock = lock_pending(
        &home,
        &format!("session-{id}.lock"),
        "hosted session operation",
    )?;
    save_pending(
        &home,
        &pending_name(&id),
        &PendingSession {
            dispatcher_url: config.dispatcher_url.clone(),
            stage: Stage::Start {
                on_demand: true,
                bindings: config.launch_bindings(),
                catalog_resolved,
                selection: selection.clone(),
            },
        },
        false,
    )?;
    let receipt = launch_with_extras(
        &home,
        &config,
        &dispatcher,
        Placement {
            session_id: id.clone(),
            selection,
            sandbox_id: None,
            workspace_seconds: Some(LEASE_SECONDS),
            resume_from: None,
        },
        LaunchExtras {
            template: request.template.as_deref(),
            args: &request.extra_args,
            git_ref: scratch_ref.as_deref(),
            catalog_resolved,
            ..LaunchExtras::default()
        },
    )?;
    wait_and_attach(
        &home,
        &config,
        dispatcher,
        &id,
        receipt,
        Attachment::Fresh,
        None,
        pane::Mode::Tui,
        lock,
    )
}
