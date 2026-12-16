use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::{io, path::Path, process::ExitCode};

use crate::client::{ClientHome, Dispatcher, REQUEST_LIMIT, read_response, write_output};

const PROPOSALS_PATH: &str = "/v1/catalog/proposals";

pub enum ProposalsCommand<'a> {
    List { status: Option<&'a str> },
    Approve(&'a str),
    Reject(&'a str),
}

impl<'a> ProposalsCommand<'a> {
    pub fn parse(args: &'a [String]) -> Result<Self> {
        let [sub, rest @ ..] = args else {
            bail!(
                "expected: ap proposals list [--status pending|applied|rejected] | ap proposals approve <id> | ap proposals reject <id>"
            );
        };

        match sub.as_str() {
            "list" => {
                let mut status: Option<&'a str> = None;
                let mut i = 0;
                while i < rest.len() {
                    match rest[i].as_str() {
                        "--status" => {
                            ensure!(status.is_none(), "duplicate --status flag");
                            let value = rest
                                .get(i + 1)
                                .context("--status requires pending, applied, or rejected")?;
                            ensure!(
                                matches!(value.as_str(), "pending" | "applied" | "rejected"),
                                "--status must be pending, applied, or rejected"
                            );
                            status = Some(value.as_str());
                            i += 2;
                        }
                        other => bail!("unknown proposals list option: {other}"),
                    }
                }
                Ok(Self::List { status })
            }
            "approve" => {
                let [id] = rest else {
                    bail!("expected: ap proposals approve <proposal_id>");
                };
                validate_proposal_id(id)?;
                Ok(Self::Approve(id.as_str()))
            }
            "reject" => {
                let [id] = rest else {
                    bail!("expected: ap proposals reject <proposal_id>");
                };
                validate_proposal_id(id)?;
                Ok(Self::Reject(id.as_str()))
            }
            other => bail!("unknown proposals subcommand: {other}"),
        }
    }
}

#[derive(Deserialize)]
struct ProposalRecord {
    proposal_id: String,
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    project: String,
    #[serde(default)]
    template: String,
    #[serde(default)]
    target_path: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    diff_preview: String,
    status: String,
    #[serde(default)]
    commit_sha: Option<String>,
    #[serde(default)]
    snapshot_rebuild_queued: bool,
}

#[derive(Deserialize)]
struct ProposalListResponse {
    proposals: Vec<ProposalRecord>,
}

pub fn run(home: &Path, uid: u32, command: ProposalsCommand<'_>) -> Result<ExitCode> {
    let home = ClientHome::open(home, uid)?;
    let config = home.config()?;
    let api_url = config
        .broker_url
        .as_deref()
        .unwrap_or(&config.dispatcher_url);
    let api = Dispatcher::open_url(&home, api_url)?;

    match command {
        ProposalsCommand::List { status } => {
            let path = match status {
                Some(s) => format!("{PROPOSALS_PATH}?status={s}"),
                None => PROPOSALS_PATH.to_owned(),
            };
            let response = api.get(&path, REQUEST_LIMIT);
            let listed: ProposalListResponse =
                read_response(response).map_err(|error| error.for_operation("proposals list"))?;

            let mut output = String::new();
            if listed.proposals.is_empty() {
                if crate::ui::stdout_is_pretty() {
                    output.push_str(&format!(
                        "{}\n",
                        crate::ui::paint("No catalog proposals.", crate::ui::style_dim(), crate::ui::stdout_color())
                    ));
                } else {
                    output.push_str("No catalog proposals.\n");
                }
            } else if crate::ui::stdout_is_pretty() {
                let color = crate::ui::stdout_color();
                for prop in listed.proposals {
                    let badge = crate::ui::Cell::status(&prop.status);
                    let status_str = match badge.style {
                        Some(s) => crate::ui::paint(&badge.text, s, color),
                        None => badge.text,
                    };
                    let prop_id = crate::ui::sanitize(&prop.proposal_id);
                    let target_path = crate::ui::sanitize(&prop.target_path);
                    let meta = crate::ui::sanitize(&format!(
                        "project={} template={} session={}",
                        prop.project, prop.template, prop.session_id
                    ));
                    output.push_str(&format!(
                        "{}  {}  {}  {}\n",
                        crate::ui::paint(&prop_id, crate::ui::style_cyan_bold(), color),
                        status_str,
                        crate::ui::paint(&target_path, crate::ui::style_bold(), color),
                        crate::ui::paint(&meta, crate::ui::style_dim(), color),
                    ));
                    if !prop.reason.is_empty() {
                        output.push_str(&format!(
                            "  {} {}\n",
                            crate::ui::paint("reason:", crate::ui::style_dim(), color),
                            crate::ui::sanitize(&prop.reason)
                        ));
                    }
                    if !prop.diff_preview.is_empty() {
                        for line in prop.diff_preview.lines() {
                            let safe = crate::ui::sanitize(line);
                            let styled_line = if safe.starts_with('+') && !safe.starts_with("+++") {
                                crate::ui::paint(&safe, crate::ui::style_green(), color)
                            } else if safe.starts_with('-') && !safe.starts_with("---") {
                                crate::ui::paint(&safe, crate::ui::style_red(), color)
                            } else if safe.starts_with("@@") {
                                crate::ui::paint(&safe, crate::ui::style_cyan(), color)
                            } else {
                                crate::ui::paint(&safe, crate::ui::style_dim(), color)
                            };
                            output.push_str(&format!("  {styled_line}\n"));
                        }
                    }
                }
            } else {
                for prop in listed.proposals {
                    output.push_str(&format!(
                        "{} [{}] target={} project={} template={} session={}\n",
                        prop.proposal_id,
                        prop.status,
                        prop.target_path,
                        prop.project,
                        prop.template,
                        prop.session_id
                    ));
                    if !prop.reason.is_empty() {
                        output.push_str(&format!("  reason: {}\n", prop.reason));
                    }
                    if !prop.diff_preview.is_empty() {
                        for line in prop.diff_preview.lines() {
                            output.push_str(&format!("  {line}\n"));
                        }
                    }
                }
            }
            if crate::ui::stdout_is_pretty() {
                crate::ui::write_styled(&output)?;
            } else {
                write_output(io::stdout().lock(), &output)?;
            }
            Ok(ExitCode::SUCCESS)
        }
        ProposalsCommand::Approve(id) => {
            let path = format!("{PROPOSALS_PATH}/{id}/approve");
            let response = api.post(&path, "{}".to_owned());
            let updated: ProposalRecord =
                read_response(response).map_err(|error| error.for_operation("proposals approve"))?;

            let commit = updated.commit_sha.as_deref().unwrap_or("none");
            let output = format!(
                "Proposal {} {} (target={} commit={} snapshot_rebuild_queued={})\n",
                updated.proposal_id,
                updated.status,
                updated.target_path,
                commit,
                updated.snapshot_rebuild_queued
            );
            write_output(io::stdout().lock(), &output)?;
            Ok(ExitCode::SUCCESS)
        }
        ProposalsCommand::Reject(id) => {
            let path = format!("{PROPOSALS_PATH}/{id}/reject");
            let response = api.post(&path, "{}".to_owned());
            let updated: ProposalRecord =
                read_response(response).map_err(|error| error.for_operation("proposals reject"))?;

            let output = format!(
                "Proposal {} {} (target={})\n",
                updated.proposal_id, updated.status, updated.target_path
            );
            write_output(io::stdout().lock(), &output)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn validate_proposal_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id.len() <= 128
            && !id.contains("..")
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
        "invalid proposal ID: {id}"
    );
    Ok(())
}
