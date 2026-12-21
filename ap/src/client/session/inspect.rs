use super::types::HostedSession;
use super::{
    DEFAULT_TRANSCRIPT_VIEWER_URL, MAX_RESUME_CHOICES, MAX_RESUME_INPUT_BYTES, SESSIONS,
};
use crate::client::{
    Dispatcher, REQUEST_LIMIT, WAIT_LIMIT, read_response, workspace::required_option, write_output,
};
use crate::ui;
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::json;
use std::{
    io::{self, Read, Write},
    path::Path,
};

pub(super) fn visit_sessions(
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

pub(super) fn list(dispatcher: &Dispatcher, as_json: bool) -> Result<()> {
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

pub(super) fn inspect_session(dispatcher: &Dispatcher, id: &str, as_json: bool) -> Result<()> {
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

pub(super) fn read_transcript(dispatcher: &Dispatcher, id: &str, as_json: bool) -> Result<()> {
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
            write_output(&mut stdout, &line)?;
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
            write_output(&mut stdout, &line)?;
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

pub(super) fn export_transcript(
    dispatcher: &Dispatcher,
    id: &str,
    output: Option<&Path>,
) -> Result<()> {
    let doc = fetch_transcript_export(dispatcher, id)?;
    let serialized = format!("{}\n", serde_json::to_string_pretty(&doc)?);
    if let Some(dest) = output {
        std::fs::write(dest, serialized.as_bytes())
            .with_context(|| format!("failed to write transcript to {}", dest.display()))?;
    } else {
        let mut stdout = io::stdout().lock();
        write_output(&mut stdout, &serialized)?;
    }
    Ok(())
}

pub(super) fn share_transcript(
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

pub(super) fn pick_resume(dispatcher: &Dispatcher) -> Result<Option<HostedSession>> {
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
