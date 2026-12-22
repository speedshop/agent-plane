use super::types::{HostedSession, Placement, Selection};
use super::{DEFERRED_LOCK, SESSIONS};
use crate::client::{
    ClientConfig, ClientHome, Dispatcher, DispatcherError, LaunchBindings, REQUEST_LIMIT,
    read_json, read_response, valid_id,
    workspace::{clear_pending, definitive_rejection, load_pending, lock_pending, save_pending},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::Signature;
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    io::{self, Write},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize, Serialize)]
pub(super) struct PendingSession {
    pub(super) dispatcher_url: String,
    pub(super) stage: Stage,
}

#[derive(Deserialize, Serialize)]
pub(super) enum Stage {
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
pub(super) struct SignedSession {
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
    pub(super) fn read(body: &str, verify_with: Option<&ClientHome>) -> Result<Self> {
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

    pub(super) fn require_placement(
        &self,
        placement: &Placement,
        id: &str,
        config: &ClientConfig,
        dispatcher: &Dispatcher,
        catalog_resolved: bool,
    ) -> Result<()> {
        placement.validate_launch(id)?;
        ensure!(
            self.placement == *placement,
            "pending harness launch does not match its signed placement"
        );
        let replacement = placement.resume_from.is_some() && placement.workspace_seconds.is_some();
        if !catalog_resolved && !replacement {
            self.bindings.require_configured(config)?;
            return placement
                .selection
                .require_configured_for_stage(config, false);
        }
        self.bindings.require_broker(config)?;
        if replacement && self.bindings != config.launch_bindings() {
            let current = lookup_pending_session(dispatcher, placement, PendingLookup::Scope)?
                .context("cannot confirm pending replacement session")?;
            ensure!(
                self.bindings.policy_revision == config.policy_revision
                    && current.project.as_ref() == Some(&self.bindings.project)
                    && current.compartment.as_ref() == Some(&self.bindings.compartment)
                    && current
                        .repositories
                        .as_deref()
                        .and_then(|repos| repos.first())
                        == Some(&self.bindings.repository),
                "pending launch does not match current session bindings"
            );
        }
        placement
            .selection
            .require_configured_for_stage(config, true)
    }
}

pub(super) fn pending_name(id: &str) -> String {
    format!("session-{id}-pending.json")
}

pub(super) fn save_deferred(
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

pub(super) fn load_deferred(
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

pub(super) fn discard(home: &ClientHome, config: &ClientConfig, id: &str) -> Result<()> {
    let _lock = lock_pending(home, DEFERRED_LOCK, "deferred session transition")?;
    let file = pending_name(id);
    load_deferred(home, config, id, &file)?;
    clear_pending(home, &file)
}

enum PendingLookup {
    Reconcile,
    Scope,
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
            && current.placement.launch_sandbox_id().is_some()
                == placement.launch_sandbox_id().is_some()
            && current.placement.workspace_seconds == placement.workspace_seconds
            && (matches!(purpose, PendingLookup::Scope)
                || current.placement.selection.interface == placement.selection.interface),
        "scoped current session does not match the pending harness selection or workspace type"
    );
    Ok(Some(current))
}

pub(super) fn abandon(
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
    claims.require_placement(&placement, id, config, dispatcher, catalog_resolved)?;
    let until = claims
        .exp
        .checked_add(claims.lease_seconds)
        .context("invalid pending harness launch expiration")?;
    ensure!(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() >= until,
        "cannot abandon pending harness launch before Unix time {until}"
    );
    let current = lookup_pending_session(dispatcher, &placement, PendingLookup::Scope)?;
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

pub(super) fn submit_pending(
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
                if current.placement.same_launch(&placement) {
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
            receipt.placement.same_launch(&placement),
            "Dispatcher returned mismatched signed harness placement"
        );
        Ok::<_, anyhow::Error>(receipt)
    })()
    .with_context(hint)?;
    clear_pending(home, &file)?;
    Ok(receipt)
}
