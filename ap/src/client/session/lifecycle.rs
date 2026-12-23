use super::pending::{
    PendingSession, SignedSession, Stage, load_deferred, pending_name, submit_pending,
};
use super::types::{Attachment, HostedSession, Interface, Placement, Selection, Status};
use super::{DEFERRED_LOCK, SESSIONS};
use crate::client::{
    ClientConfig, ClientHome, Dispatcher, DispatcherError, LEASE_SECONDS, LaunchBindings,
    MAX_POLL_RETRIES, POLL_INTERVAL, REQUEST_LIMIT, WAIT_LIMIT, pane, read_response,
    workspace::{hosted_workspace, load_pending, lock_pending, save_pending},
};
use crate::hosted::Harness;
use anyhow::{Context, Result, ensure};
use http::StatusCode;
use serde_json::json;
use std::{
    io::{self, IsTerminal, Read, Write},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub(super) fn get_session(
    dispatcher: &Dispatcher,
    id: &str,
    timeout: Duration,
) -> std::result::Result<HostedSession, DispatcherError> {
    read_response(dispatcher.get(&format!("{SESSIONS}/{id}"), timeout))
}

pub(super) fn wait_harness(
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

#[derive(Default)]
pub(super) struct LaunchExtras<'a> {
    pub(super) template: Option<&'a str>,
    pub(super) policy_revision: Option<&'a str>,
    pub(super) args: &'a [String],
    pub(super) git_ref: Option<&'a str>,
    pub(super) project: Option<&'a str>,
    pub(super) compartment: Option<&'a str>,
    pub(super) repository: Option<&'a str>,
    pub(super) catalog_resolved: bool,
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
    if let Some(revision) = extras.policy_revision {
        claims["policy_revision"] = json!(revision);
    }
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

pub(super) fn launch_with_extras(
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

pub(super) fn suspend(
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
    if let Some(revision) = &current.policy_revision {
        claims["policy_revision"] = json!(revision);
    }
    if let Some(repo) = current.launch_repository() {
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
pub(super) fn initial_placement(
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

pub(super) fn resume(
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
                let (bindings, catalog_resolved, selection) =
                    load_deferred(home, config, id, &file)?;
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
                    dispatcher,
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
    let mut selection = current.placement.selection.clone();
    if let Some(iface) = target_interface {
        selection.interface = iface;
    }
    selection.validate()?;
    let sandbox_id = current
        .placement
        .launch_sandbox_id()
        .map(|prior| hosted_workspace(home, &current.launch_config(config), dispatcher, id, Some(prior)))
        .transpose()?;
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
        repository: current.launch_repository(),
        template: current.template.as_deref(),
        catalog_resolved: current.template.is_some(),
        policy_revision: current.policy_revision.as_deref(),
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
            resume_from: Some(current.harness_id.clone()),
        },
        extras,
    )?;
    Ok((receipt, Attachment::Fresh))
}

fn build_prompt_resume_launch(
    home: &ClientHome,
    config: &ClientConfig,
    id: &str,
    current: &HostedSession,
) -> Result<String> {
    let sandbox_id = current.placement.launch_sandbox_id();
    let placement = Placement {
        session_id: id.to_owned(),
        selection: current.placement.selection.clone(),
        sandbox_id: sandbox_id.map(str::to_owned),
        workspace_seconds: if sandbox_id.is_some() {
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
        repository: current.launch_repository(),
        template: current.template.as_deref(),
        catalog_resolved: current.template.is_some(),
        policy_revision: current.policy_revision.as_deref(),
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

pub(super) fn prompt_session(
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

pub(super) fn end_session(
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
