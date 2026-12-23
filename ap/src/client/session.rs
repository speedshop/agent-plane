mod inspect;
mod lifecycle;
mod pending;
mod types;

use super::{
    ClientConfig, ClientHome, Dispatcher, LEASE_SECONDS, REQUEST_LIMIT, WAIT_LIMIT, pane,
    read_response, valid_repository,
    workspace::{hosted_workspace, lock_pending, save_pending},
};
use crate::hosted::Harness;
use anyhow::{Result, bail, ensure};
use inspect::{
    export_transcript, inspect_session, list, pick_resume, read_transcript, share_transcript,
    visit_sessions,
};
use lifecycle::{
    LaunchExtras, end_session, get_session, initial_placement, launch_with_extras, prompt_session,
    resume, suspend, wait_harness,
};
use pending::{PendingSession, Stage, abandon, discard, pending_name, save_deferred};
use serde::Deserialize;
use std::{
    io::{self, IsTerminal, Write},
    path::Path,
    process::ExitCode,
};
use types::{Attachment, HostedSession, Interface, Placement, Selection, Status, resolve_model_id};
use uuid::Uuid;

const SESSIONS: &str = "/v1/sessions";
const DEFAULT_TRANSCRIPT_VIEWER_URL: &str = "https://transcripts.speedshop.co";
const DEFERRED_LOCK: &str = "session-deferred.lock";
const MAX_RESUME_CHOICES: usize = 100;
const MAX_RESUME_INPUT_BYTES: usize = 32;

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
                None,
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
        hosted_workspace(home, &receipt.launch_config(config), &dispatcher, id, Some(prior))?;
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
                request.template.as_deref(),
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
