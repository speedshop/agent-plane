use super::{
    ClientConfig, ClientHome, Dispatcher, DispatcherError, LEASE_SECONDS, LaunchBindings,
    MAX_POLL_RETRIES, POLL_INTERVAL, REQUEST_LIMIT, WAIT_LIMIT, pane, read_json, read_response,
    valid_id, valid_repository,
    workspace::{
        clear_pending, definitive_rejection, hosted_workspace, load_pending, lock_pending,
        required_option, save_pending,
    },
};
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
const DEFERRED_LOCK: &str = "session-deferred.lock";
const MAX_RESUME_CHOICES: usize = 100;
const MAX_RESUME_INPUT_BYTES: usize = 32;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Harness {
    Pi,
    Claude,
    Codex,
    Agy,
}

impl Harness {
    fn name(self) -> &'static str {
        match self {
            Self::Pi => "pi",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Agy => "agy",
        }
    }

    fn parse_ergonomic(value: &str) -> Result<Self> {
        match value {
            "pi" => Ok(Self::Pi),
            "claude" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "agy" => Ok(Self::Agy),
            _ => bail!("unsupported harness '{value}'"),
        }
    }
}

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
            "--interface must be tui or rpc for pi, or tui or stream-json for claude"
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
                    .is_none_or(|seconds| self.sandbox_id.is_none()
                        && (1..=LEASE_SECONDS).contains(&seconds))
                && self.resume_from.as_deref().is_none_or(valid_id),
            "invalid hosted session lineage"
        );
        self.selection.validate()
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
        harness: &'a str,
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

impl<'a> SessionCommand<'a> {
    pub fn parse(args: &'a [String]) -> Option<Self> {
        match args {
            [verb] if verb == "sessions" => Some(Self::List { json: false }),
            [verb, flag] if verb == "sessions" && flag == "--json" => Some(Self::List { json: true }),
            [verb, id, rest @ ..] if verb == "prompt" && valid_id(id) => {
                parse_prompt_flags(id, rest)
            }
            [verb, sub, id, rest @ ..]
                if verb == "sessions" && sub == "prompt" && valid_id(id) =>
            {
                parse_prompt_flags(id, rest)
            }
            [verb, id] if matches!(verb.as_str(), "inspect" | "session") && valid_id(id) => {
                Some(Self::Inspect { id, json: false })
            }
            [verb, id, flag]
                if matches!(verb.as_str(), "inspect" | "session")
                    && valid_id(id)
                    && flag == "--json" =>
            {
                Some(Self::Inspect { id, json: true })
            }
            [verb, sub, id] if verb == "sessions" && sub == "inspect" && valid_id(id) => {
                Some(Self::Inspect { id, json: false })
            }
            [verb, sub, id, flag]
                if verb == "sessions" && sub == "inspect" && valid_id(id) && flag == "--json" =>
            {
                Some(Self::Inspect { id, json: true })
            }
            [verb, id] if verb == "transcript" && valid_id(id) => {
                Some(Self::Transcript { id, json: false })
            }
            [verb, id, flag] if verb == "transcript" && valid_id(id) && flag == "--json" => {
                Some(Self::Transcript { id, json: true })
            }
            [verb, sub, id] if verb == "sessions" && sub == "transcript" && valid_id(id) => {
                Some(Self::Transcript { id, json: false })
            }
            [verb, sub, id, flag]
                if verb == "sessions"
                    && sub == "transcript"
                    && valid_id(id)
                    && flag == "--json" =>
            {
                Some(Self::Transcript { id, json: true })
            }
            [verb, id, rest @ ..] if verb == "end" && valid_id(id) => parse_end_flags(id, rest),
            [verb, sub, id, rest @ ..] if verb == "sessions" && sub == "end" && valid_id(id) => {
                parse_end_flags(id, rest)
            }
            [verb] if verb == "resume" => Some(Self::PickResume),
            [verb, id] if verb == "resume" && valid_id(id) => Some(Self::Resume(id, None)),
            [verb, id, flag, interface]
                if verb == "resume" && valid_id(id) && flag == "--interface" =>
            {
                Some(Self::Resume(id, Some(interface)))
            }
            [verb, id, flag, interface, tail]
                if verb == "resume"
                    && valid_id(id)
                    && flag == "--interface"
                    && interface == "rpc"
                    && tail == "--tail" =>
            {
                Some(Self::ResumeRpcTail(id))
            }
            [verb, id, flag] if verb == "resume" && valid_id(id) && flag == "--abandon" => {
                Some(Self::Abandon(id))
            }
            [verb, id] if verb == "suspend" && valid_id(id) => Some(Self::Suspend(id)),
            [verb, id] if verb == "discard" && valid_id(id) => Some(Self::Discard(id)),
            [verb, rest @ ..] if verb == "new" => {
                let mut options = rest.iter();
                let (mut repository, mut harness, mut interface) = (None, None, None);
                let mut defer = false;
                while let Some(flag) = options.next() {
                    let slot = match flag.as_str() {
                        "--github" => &mut repository,
                        "--harness" => &mut harness,
                        "--interface" => &mut interface,
                        "--defer" if !defer => {
                            defer = true;
                            continue;
                        }
                        _ => return None,
                    };
                    if slot.replace(options.next()?.as_str()).is_some() {
                        return None;
                    }
                }
                Some(Self::New {
                    repository: repository?,
                    harness: harness?,
                    interface: interface.unwrap_or("tui"),
                    defer,
                })
            }
            _ => None,
        }
    }
}

fn parse_end_flags<'a>(id: &'a str, rest: &'a [String]) -> Option<SessionCommand<'a>> {
    let mut options = rest.iter();
    let mut reason = None;
    let mut json = false;
    while let Some(flag) = options.next() {
        match flag.as_str() {
            "--json" if !json => json = true,
            "--reason" if reason.is_none() => {
                let value = options.next()?.as_str();
                if value.trim().is_empty() {
                    return None;
                }
                reason = Some(value);
            }
            _ => return None,
        }
    }
    Some(SessionCommand::End { id, reason, json })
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
        selection: Selection,
    },
    #[serde(alias = "Workspace")]
    Start {
        bindings: LaunchBindings,
        selection: Selection,
        #[serde(default)]
        on_demand: bool,
    },
    Launch {
        placement: Placement,
        body: String,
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
    ) -> Result<()> {
        placement.validate(id)?;
        ensure!(
            self.placement == *placement,
            "pending harness launch does not match its signed placement"
        );
        self.bindings.require_configured(config)?;
        placement.selection.require_configured(config)
    }
}

fn pending_name(id: &str) -> String {
    format!("session-{id}-pending.json")
}

fn save_deferred(
    home: &ClientHome,
    config: &ClientConfig,
    id: &str,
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
                bindings: config.launch_bindings(),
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
) -> Result<(LaunchBindings, Selection)> {
    let pending: PendingSession =
        load_pending(home, file)?.context("no deferred session intent")?;
    let Stage::Deferred {
        session_id,
        bindings,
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
    bindings.require_configured(config)?;
    selection.validate()?;
    selection.interface.structured()?;
    selection.require_configured(config)?;
    Ok((bindings, selection))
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
    let Stage::Launch { placement, body } = pending.stage else {
        bail!("no pending harness launch");
    };
    let claims = SignedSession::read(&body, Some(home))?;
    claims.require_placement(&placement, id, config)?;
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

fn parse_prompt_flags<'a>(id: &'a str, rest: &'a [String]) -> Option<SessionCommand<'a>> {
    let mut prompt: Option<&'a str> = None;
    let mut stdin = false;
    let mut json = false;
    for arg in rest {
        match arg.as_str() {
            "--stdin" if !stdin => stdin = true,
            "--json" if !json => json = true,
            other if !other.starts_with("--") && prompt.is_none() => prompt = Some(other),
            _ => return None,
        }
    }
    if stdin == prompt.is_some() {
        return None;
    }
    Some(SessionCommand::Prompt {
        id,
        prompt,
        stdin,
        json,
    })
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
        writeln!(stdout, "{}", serde_json::to_string_pretty(&json!({ "sessions": sessions }))?)?;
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

fn prompt_session(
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

    let body = json!({ "prompt": text });
    let receipt: serde_json::Value = read_response(dispatcher.post(
        &format!("{SESSIONS}/{id}/invocations"),
        body.to_string(),
    ))
    .map_err(|error| error.for_operation("session prompt"))?;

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
    let receipt: serde_json::Value = read_response(dispatcher.post(
        &format!("{SESSIONS}/{id}/end"),
        body.to_string(),
    ))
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
        if record.placement.selection.interface == Interface::Tui {
            ensure!(
                choices.len() < MAX_RESUME_CHOICES,
                "too many TUI sessions to display; run ap sessions and pass a session ID to ap resume"
            );
            choices.push(record);
        }
        Ok(())
    })?;
    let mut stdout = io::stdout().lock();
    if choices.is_empty() {
        writeln!(stdout, "No TUI sessions to resume.")?;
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
    let Stage::Launch { placement, body } = pending.stage else {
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
        let error = DispatcherError::Status(status).for_operation("harness launch");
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
}

fn launch(
    home: &ClientHome,
    config: &ClientConfig,
    dispatcher: &Dispatcher,
    placement: Placement,
) -> Result<HostedSession> {
    launch_with_extras(home, config, dispatcher, placement, LaunchExtras::default())
}

fn launch_with_extras(
    home: &ClientHome,
    config: &ClientConfig,
    dispatcher: &Dispatcher,
    placement: Placement,
    extras: LaunchExtras<'_>,
) -> Result<HostedSession> {
    let id = &placement.session_id;
    placement.validate(id)?;
    let mut claims = config.bindings(120)?;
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
    if !extras.args.is_empty() {
        claims["args"] = json!(extras.args);
    }
    claims["jti"] = json!(Uuid::new_v4().simple().to_string());
    claims["lease_seconds"] = json!(LEASE_SECONDS);
    let token = home.sign(claims, "ap-host+jwt")?;
    let file = pending_name(id);
    let replace = placement.resume_from.is_none();
    let pending = PendingSession {
        dispatcher_url: config.dispatcher_url.clone(),
        stage: Stage::Launch {
            placement,
            body: json!({ "launch": token }).to_string(),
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

fn initial_placement(
    home: &ClientHome,
    config: &ClientConfig,
    dispatcher: &Dispatcher,
    id: &str,
    selection: Selection,
    on_demand: bool,
) -> Result<HostedSession> {
    selection.validate()?;
    selection.terminal()?;
    selection.require_configured(config)?;
    let sandbox_id = if on_demand {
        None
    } else {
        Some(hosted_workspace(home, config, dispatcher, id, None)?)
    };
    launch(
        home,
        config,
        dispatcher,
        Placement {
            session_id: id.to_owned(),
            selection,
            sandbox_id,
            workspace_seconds: on_demand.then_some(LEASE_SECONDS),
            resume_from: None,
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
                let (bindings, selection) = load_deferred(home, config, id, &file)?;
                selection.require_interface(expected)?;
                save_pending(
                    home,
                    &file,
                    &PendingSession {
                        dispatcher_url: pending.dispatcher_url,
                        stage: Stage::Start {
                            on_demand: true,
                            bindings,
                            selection: selection.clone(),
                        },
                    },
                    true,
                )?;
                drop(lock);
                let receipt = initial_placement(home, config, dispatcher, id, selection, true)?;
                Ok((receipt, Attachment::Fresh))
            }
            Stage::Start {
                on_demand,
                bindings,
                selection,
            } => {
                selection.require_interface(expected)?;
                bindings.require_configured(config)?;
                let receipt =
                    initial_placement(home, config, dispatcher, id, selection, on_demand)?;
                Ok((receipt, Attachment::Fresh))
            }
            Stage::Launch {
                ref placement,
                ref body,
            } => {
                placement.selection.require_interface(expected)?;
                SignedSession::read(body, None)?.require_placement(placement, id, config)?;
                placement.selection.terminal()?;
                let receipt = submit_pending(home, config, dispatcher, pending, true)?;
                Ok((receipt, Attachment::Recovered))
            }
        };
    }
    let mut current = get_session(dispatcher, id, REQUEST_LIMIT)
        .map_err(|error| error.for_operation("session lookup"))?;
    current.validate(id)?;
    current.placement.selection.require_interface(expected)?;
    if let Some(picked) = picked {
        current
            .same_harness(picked)
            .context("session changed since selection")?;
    }
    current.placement.selection.terminal()?;
    if matches!(current.status, Status::Starting | Status::Stopping) {
        current = wait_harness(
            dispatcher,
            current,
            |status| matches!(status, Status::Starting | Status::Stopping),
            WAIT_LIMIT,
        )?;
    }
    if current.status == Status::Running {
        return Ok((current, Attachment::Live));
    }
    let selection = current.placement.selection;
    selection.require_configured(config)?;
    let sandbox_id = match current.placement.sandbox_id.as_deref() {
        Some(prior) => Some(hosted_workspace(home, config, dispatcher, id, Some(prior))?),
        None => None,
    };
    let receipt = launch(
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
    let (id, selection, expected) = match command {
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
            prompt_session(&Dispatcher::open(&home, &config)?, id, prompt, stdin, json)?;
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
                valid_repository(repository) && repository == config.repository,
                "--github must match the repository in client.json"
            );
            let harness = match harness {
                "pi" => Harness::Pi,
                "claude" => Harness::Claude,
                _ => bail!("--harness must be pi or claude"),
            };
            let interface = Interface::parse(interface)?;
            let selection = Selection {
                harness,
                interface,
                model_id: configured_model(&config, harness)?.to_owned(),
            };
            selection.validate()?;
            config.validate_bindings()?;
            let id = Uuid::new_v4().simple().to_string();
            if defer {
                interface.structured()?;
                super::dispatcher_client(&config.dispatcher_url)?;
                save_deferred(&home, &config, &id, selection)?;
                return Ok(ExitCode::SUCCESS);
            }
            selection.terminal()?;
            (id, Some(selection), None)
        }
    };
    let (dispatcher, picked) = match picker {
        Some((dispatcher, picked)) => (dispatcher, Some(picked)),
        None => (Dispatcher::open(&home, &config)?, None),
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
    let (mut receipt, attachment) = if let Some(selection) = selection {
        save_pending(
            &home,
            &pending_name(&id),
            &PendingSession {
                dispatcher_url: config.dispatcher_url.clone(),
                stage: Stage::Start {
                    on_demand: true,
                    bindings: config.launch_bindings(),
                    selection: selection.clone(),
                },
            },
            false,
        )?;
        (
            initial_placement(&home, &config, &dispatcher, &id, selection, true)?,
            Attachment::Fresh,
        )
    } else {
        resume(&home, &config, &dispatcher, &id, expected, picked.as_ref())?
    };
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
        hosted_workspace(&home, &config, &dispatcher, &id, Some(prior))?;
    }
    drop(lock);
    let mode = if matches!(command, SessionCommand::ResumeRpcTail(_)) {
        pane::Mode::RpcTail
    } else if receipt.placement.selection.interface == Interface::Tui {
        pane::Mode::Tui
    } else {
        pane::Mode::Structured
    };
    pane::attach(
        dispatcher,
        format!("{SESSIONS}/{id}/pane"),
        receipt.harness_id,
        mode,
        attachment == Attachment::Fresh,
    )?;
    Ok(ExitCode::SUCCESS)
}

fn find_last_session(
    dispatcher: &Dispatcher,
    harness: Harness,
    project: &str,
) -> Result<Option<HostedSession>> {
    let mut last = None;
    visit_sessions(dispatcher, |record| {
        if record.placement.selection.interface == Interface::Tui
            && record.placement.selection.harness == harness
            && record.project.as_deref().map_or(true, |p| p == project)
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
    if request.repository == crate::ergonomics::SCRATCH_PROJECT {
        config.project = crate::ergonomics::SCRATCH_PROJECT.to_owned();
        config.repository = crate::ergonomics::SCRATCH_PROJECT.to_owned();
    } else if request.repository != config.repository {
        if valid_repository(&request.repository) {
            config.repository = request.repository.clone();
        } else {
            config.project = request.repository.clone();
        }
    }

    let harness = Harness::parse_ergonomic(&request.harness)?;
    let dispatcher = Dispatcher::open(&home, &config)?;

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
        let (mut receipt, attachment) = resume(
            &home,
            &config,
            &dispatcher,
            &id,
            Some(Interface::Tui),
            Some(&last),
        )?;
        receipt
            .placement
            .selection
            .require_interface(Some(Interface::Tui))?;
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
            hosted_workspace(&home, &config, &dispatcher, &id, Some(prior))?;
        }
        drop(lock);
        pane::attach(
            dispatcher,
            format!("{SESSIONS}/{id}/pane"),
            receipt.harness_id,
            pane::Mode::Tui,
            attachment == Attachment::Fresh,
        )?;
        return Ok(ExitCode::SUCCESS);
    }

    let model_id = match request.model {
        Some(model) => model,
        None => configured_model(&config, harness)?.to_owned(),
    };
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
                selection: selection.clone(),
            },
        },
        false,
    )?;
    let mut receipt = launch_with_extras(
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
        },
    )?;
    receipt.report()?;
    receipt = wait_harness(
        &dispatcher,
        receipt,
        |status| status == Status::Starting,
        WAIT_LIMIT,
    )?;
    ensure!(
        receipt.status == Status::Running,
        "harness {} is {}; use ap resume {id} to reconnect or wake it",
        receipt.harness_id,
        receipt.status.name()
    );
    drop(lock);
    pane::attach(
        dispatcher,
        format!("{SESSIONS}/{id}/pane"),
        receipt.harness_id,
        pane::Mode::Tui,
        true,
    )?;
    Ok(ExitCode::SUCCESS)
}
