use super::{
    ClientConfig, ClientHome, Dispatcher, DispatcherError, LaunchBindings, LaunchReceipt,
    REQUEST_LIMIT, SANDBOXES, SandboxStatus, WAIT_LIMIT, WorkspaceExpectation, read_json,
    read_response, report, valid_id, valid_repository, write_output,
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::ExitCode,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const PENDING: &str = "workspace-pending.json";
const WORKSPACES: &str = "/v1/workspaces";
const MAX_PENDING_BYTES: u64 = 128 * 1024;

pub(super) fn required_option<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    Option::deserialize(deserializer)
}

#[derive(Deserialize)]
struct Placement {
    session_id: String,
    #[serde(deserialize_with = "required_option")]
    resume_from: Option<String>,
}

impl Placement {
    fn validate(&self) -> Result<()> {
        ensure!(
            valid_id(&self.session_id) && self.resume_from.as_deref().is_none_or(valid_id),
            "invalid workspace lineage"
        );
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
struct PendingPost {
    dispatcher_url: String,
    body: String,
}

#[derive(Deserialize)]
struct SignedWorkspace {
    #[serde(flatten)]
    bindings: LaunchBindings,
    jti: String,
    exp: u64,
    lease_seconds: u64,
    workspace: Placement,
}

pub(super) fn load_pending<T: serde::de::DeserializeOwned>(
    home: &ClientHome,
    name: &str,
) -> Result<Option<T>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(home.path.join(name))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("opening {name}")),
    };
    let text = home.read_file(&file, name, true, MAX_PENDING_BYTES)?;
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|_| anyhow::anyhow!("invalid {name}"))
}

pub(super) fn save_pending(
    home: &ClientHome,
    name: &str,
    value: &impl Serialize,
    replace: bool,
) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        bytes.len() as u64 <= MAX_PENDING_BYTES,
        "{name} is too large"
    );
    let mut file = tempfile::NamedTempFile::new_in(&home.path)?;
    file.write_all(&bytes)?;
    file.as_file().sync_all()?;
    if replace {
        file.persist(home.path.join(name))?;
    } else {
        file.persist_noclobber(home.path.join(name))?;
    }
    File::open(&home.path)?.sync_all()?;
    Ok(())
}

pub(super) fn clear_pending(home: &ClientHome, name: &str) -> Result<()> {
    fs::remove_file(home.path.join(name)).with_context(|| format!("removing {name}"))?;
    File::open(&home.path)?.sync_all()?;
    Ok(())
}

impl PendingPost {
    fn signed_workspace(&self) -> Result<SignedWorkspace> {
        #[derive(Deserialize)]
        struct LaunchBody<'a> {
            launch: &'a str,
        }

        let invalid = || anyhow::anyhow!("invalid signed workspace in {PENDING}");
        let body: LaunchBody<'_> = serde_json::from_str(&self.body).map_err(|_| invalid())?;
        let payload = body.launch.split('.').nth(1).ok_or_else(invalid)?;
        let payload = URL_SAFE_NO_PAD.decode(payload).map_err(|_| invalid())?;
        let claims: SignedWorkspace = serde_json::from_slice(&payload).map_err(|_| invalid())?;
        ensure!(valid_id(&claims.jti), "invalid workspace operation ID");
        claims.workspace.validate()?;
        Ok(claims)
    }
}

pub(super) fn lock_pending(home: &ClientHome, name: &str, operation: &str) -> Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(home.path.join(name))
        .with_context(|| format!("opening {operation} lock"))?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == home.uid && meta.mode() & 0o077 == 0,
        "{operation} lock must be a private regular file owned by the current user"
    );
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => bail!("another ap process is handling a {operation}"),
        Err(TryLockError::Error(error)) => {
            Err(error).with_context(|| format!("locking {operation}"))
        }
    }
}

impl SignedWorkspace {
    fn recovery_hint(&self) -> String {
        format!(
            "pending workspace POST in {PENDING} (operation {}, session {}); use ap workspace recover, or ap workspace abandon after the launch and lease have expired",
            self.jti, self.workspace.session_id
        )
    }

    fn abandon(&self, home: &ClientHome) -> Result<ExitCode> {
        let until = self
            .exp
            .checked_add(self.lease_seconds)
            .context("invalid workspace expiration")?;
        ensure!(
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() >= until,
            "cannot abandon before Unix time {until}; {}",
            self.recovery_hint()
        );
        writeln!(
            io::stderr().lock(),
            "Abandoning local retry for workspace operation {} (session {}); this does not cancel a remote workspace",
            self.jti,
            self.workspace.session_id
        )?;
        clear_pending(home, PENDING)?;
        Ok(ExitCode::SUCCESS)
    }
}

pub enum Workspace<'a> {
    List,
    Recover,
    Abandon,
    Start(&'a str),
    Wake(&'a str, &'a str),
    Suspend(&'a str, &'a str),
    Archive(&'a str, &'a str),
}

#[derive(Deserialize)]
struct Entry {
    sandbox_id: String,
    #[serde(flatten)]
    placement: Placement,
    status: String,
    #[serde(default)]
    project: Option<String>,
}

fn visit_workspaces(
    dispatcher: &Dispatcher,
    mut visit: impl FnMut(Entry) -> Result<()>,
) -> Result<()> {
    #[derive(Deserialize)]
    struct Page {
        workspaces: Vec<Entry>,
        #[serde(deserialize_with = "required_option")]
        next_after: Option<u64>,
    }

    let mut after = 0;
    loop {
        let response = dispatcher.get(&format!("{WORKSPACES}?after={after}"), REQUEST_LIMIT);
        let page: Page =
            read_response(response).map_err(|error| error.for_operation("workspace list"))?;
        ensure!(
            page.next_after.is_none_or(|next| next > after),
            "invalid workspace list cursor"
        );
        for record in &page.workspaces {
            record.placement.validate()?;
            ensure!(
                valid_id(&record.sandbox_id)
                    && record.placement.resume_from.as_deref() != Some(record.sandbox_id.as_str())
                    && matches!(
                        record.status.as_str(),
                        "starting" | "running" | "exited" | "expired" | "suspended" | "archived"
                    ),
                "invalid workspace record"
            );
        }
        for record in page.workspaces {
            visit(record)?;
        }
        match page.next_after {
            Some(next) => after = next,
            None => return Ok(()),
        }
    }
}

fn list_workspaces(dispatcher: &Dispatcher) -> Result<ExitCode> {
    let mut stdout = io::stdout().lock();
    if crate::ui::stdout_is_pretty() {
        let color = crate::ui::stdout_color();
        let mut records = Vec::new();
        visit_workspaces(dispatcher, |record| {
            records.push(record);
            Ok(())
        })?;
        records.reverse();
        if records.is_empty() {
            writeln!(
                stdout,
                "{}",
                crate::ui::paint("No recorded workspaces.", crate::ui::style_dim(), color)
            )?;
            return Ok(ExitCode::SUCCESS);
        }
        let mut table = crate::ui::Table::new(&["SESSION", "PROJECT", "SANDBOX", "STATUS", "RESUME FROM"]);
        for record in records {
            table.push(vec![
                crate::ui::Cell::styled(record.placement.session_id, crate::ui::style_bold()),
                crate::ui::Cell::plain(record.project.as_deref().unwrap_or("-")),
                crate::ui::Cell::plain(record.sandbox_id),
                crate::ui::Cell::status(&record.status),
                crate::ui::Cell::dim(record.placement.resume_from.as_deref().unwrap_or("-")),
            ]);
        }
        write!(stdout, "{}", table.render(color))?;
        return Ok(ExitCode::SUCCESS);
    }
    visit_workspaces(dispatcher, |record| {
        writeln!(
            stdout,
            "{} {} {}",
            record.placement.session_id, record.sandbox_id, record.status
        )?;
        Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

pub(super) fn definitive_rejection(response: reqwest::blocking::Response) -> Option<&'static str> {
    #[derive(Deserialize)]
    struct Rejection {
        error: String,
    }

    let status = response.status().as_u16();
    if !matches!(status, 400 | 401 | 403 | 409) {
        return None;
    }
    let rejection: Rejection = read_json(response, 1024).ok()?;
    match (status, rejection.error.as_str()) {
        (409, "capacity_exhausted") => Some("capacity_exhausted"),
        (409, "operation_conflict") => Some("operation_conflict"),
        (400, "invalid_request") => Some("invalid_request"),
        (401, "unauthorized") => Some("unauthorized"),
        (403, "launch_not_authorized") => Some("launch_not_authorized"),
        _ => None,
    }
}

fn launch_workspace(
    home: &ClientHome,
    dispatcher: &Dispatcher,
    pending: PendingPost,
    signed: SignedWorkspace,
    replay: bool,
) -> Result<String> {
    let session = &signed.workspace.session_id;
    let prior = signed.workspace.resume_from.as_deref();
    let operation = if prior.is_some() {
        "workspace wake"
    } else {
        "workspace start"
    };
    let response = dispatcher
        .post(SANDBOXES, pending.body)
        .map_err(|error| DispatcherError::Request(error).for_operation(operation))
        .with_context(|| signed.recovery_hint())?;
    let status = response.status();
    if !status.is_success() {
        let rejection = definitive_rejection(response);
        let error = DispatcherError::Status(status, rejection).for_operation(operation);
        if !replay && rejection.is_some() {
            clear_pending(home, PENDING)?;
            return Err(error);
        }
        return Err(error).with_context(|| signed.recovery_hint());
    }
    let (id, status) = (|| {
        let receipt: LaunchReceipt =
            read_response(Ok(response)).map_err(|error| error.for_operation(operation))?;
        let id = receipt.validated_id()?;
        ensure!(
            Some(id.as_str()) != prior,
            "Dispatcher reused the previous placement"
        );
        let status = dispatcher.wait(
            &id,
            WAIT_LIMIT,
            false,
            Some(WorkspaceExpectation::Placement(session, prior)),
        )?;
        writeln!(io::stderr().lock(), "Session: {session}\nSandbox: {id}")?;
        clear_pending(home, PENDING)?;
        Ok::<_, anyhow::Error>((id, status))
    })()
    .with_context(|| signed.recovery_hint())?;
    if let SandboxStatus::Exited {
        exit_code, stderr, ..
    } = status
    {
        write_output(io::stderr().lock(), &stderr)?;
        bail!("workspace startup failed with exit code {exit_code}");
    }
    ensure!(
        matches!(status, SandboxStatus::Running),
        "workspace is {}",
        status.name()
    );
    Ok(id)
}

pub fn workspace(home: &Path, uid: u32, operation: Workspace<'_>) -> Result<ExitCode> {
    let home = ClientHome::open(home, uid)?;
    match operation {
        Workspace::List => {
            let config = home.config()?;
            return list_workspaces(&Dispatcher::open(&home, &config)?);
        }
        Workspace::Suspend(session, id) | Workspace::Archive(session, id) => {
            let config = home.config()?;
            let dispatcher = Dispatcher::open(&home, &config)?;
            let archive = matches!(operation, Workspace::Archive(..));
            let verb = if archive { "archive" } else { "suspend" };
            let mut claims = config.bindings(60)?;
            claims["sub"] = json!(id);
            claims["session_id"] = json!(session);
            let grant = home.sign(claims, &format!("ap-{verb}+jwt"))?;
            let target = dispatcher.submit(&format!("{SANDBOXES}/{id}/{verb}"), &grant, verb)?;
            ensure!(target == id, "Dispatcher returned a mismatched sandbox ID");
            let status = dispatcher.wait(
                id,
                REQUEST_LIMIT,
                true,
                Some(WorkspaceExpectation::Session(session)),
            )?;
            let expected = if archive { "archived" } else { "suspended" };
            ensure!(
                status.name() == expected,
                "expected {expected}, got {}",
                status.name()
            );
            return report(id, status);
        }
        _ => (),
    }
    let _lock = lock_pending(&home, "workspace-post.lock", "workspace POST")?;
    if matches!(operation, Workspace::Recover | Workspace::Abandon) {
        let pending =
            load_pending::<PendingPost>(&home, PENDING)?.context("no pending workspace POST")?;
        let signed = pending.signed_workspace()?;
        if matches!(operation, Workspace::Abandon) {
            return signed.abandon(&home);
        }
        let dispatcher = (|| {
            let config = home.config()?;
            ensure!(
                config.dispatcher_url == pending.dispatcher_url,
                "client.json Dispatcher URL has changed"
            );
            Dispatcher::open(&home, &config)
        })()
        .with_context(|| signed.recovery_hint())?;
        let id = launch_workspace(&home, &dispatcher, pending, signed, true)?;
        return report(&id, SandboxStatus::Running);
    }
    if let Some(pending) = load_pending::<PendingPost>(&home, PENDING)? {
        bail!("{}", pending.signed_workspace()?.recovery_hint());
    }

    let config = home.config()?;
    let dispatcher = Dispatcher::open(&home, &config)?;
    let (session, prior, repository) = match operation {
        Workspace::Start(repo) => {
            ensure!(
                repo == config.repository || valid_repository(repo),
                "--github requires a GitHub owner/repo"
            );
            (Uuid::new_v4().simple().to_string(), None, Some(repo))
        }
        Workspace::Wake(session, id) => (session.to_owned(), Some(id), None),
        _ => unreachable!(),
    };
    let id = post_workspace(&home, &config, &dispatcher, &session, prior, repository)?;
    report(&id, SandboxStatus::Running)
}

fn post_workspace(
    home: &ClientHome,
    config: &ClientConfig,
    dispatcher: &Dispatcher,
    session: &str,
    prior: Option<&str>,
    repository: Option<&str>,
) -> Result<String> {
    let mut claims = config.allocation()?;
    if let Some(repo) = repository {
        super::resolve_repository_claims(dispatcher, config, repo, &mut claims)?;
    }
    claims["workspace"] = json!({"session_id":session,"resume_from":prior});
    let launch = home.sign(claims, "JWT")?;
    let pending = PendingPost {
        dispatcher_url: config.dispatcher_url.clone(),
        body: json!({ "launch": launch }).to_string(),
    };
    let signed = pending.signed_workspace()?;
    save_pending(home, PENDING, &pending, false)
        .with_context(|| format!("saving {PENDING} before sending workspace POST"))?;
    launch_workspace(home, dispatcher, pending, signed, false)
}

pub(super) fn hosted_workspace(
    home: &ClientHome,
    config: &ClientConfig,
    dispatcher: &Dispatcher,
    session: &str,
    prior: Option<&str>,
) -> Result<String> {
    if let Some(prior) = prior {
        let pending = load_pending::<PendingPost>(home, PENDING)?;
        let own_post = pending
            .map(|pending| pending.signed_workspace())
            .transpose()?
            .is_some_and(|signed| signed.workspace.session_id == session);
        if !own_post
            && let Some((id, SandboxStatus::Running)) =
                discover_workspace(dispatcher, session, Some(prior))?
        {
            return report_running_workspace(id);
        }
    }
    let _lock = lock_pending(home, "workspace-post.lock", "workspace POST")?;
    if let Some(pending) = load_pending::<PendingPost>(home, PENDING)? {
        let signed = pending.signed_workspace()?;
        ensure!(
            session == signed.workspace.session_id,
            "{}",
            signed.recovery_hint()
        );
        ensure!(
            config.dispatcher_url == pending.dispatcher_url,
            "client.json Dispatcher URL has changed"
        );
        signed.bindings.require_configured(config)?;
        return launch_workspace(home, dispatcher, pending, signed, true);
    }
    match discover_workspace(dispatcher, session, prior)? {
        Some((id, SandboxStatus::Running)) => report_running_workspace(id),
        Some((
            id,
            SandboxStatus::Suspended | SandboxStatus::Exited { .. } | SandboxStatus::Expired,
        )) => post_workspace(home, config, dispatcher, session, Some(&id), None),
        Some((id, status)) => bail!("workspace {id} is {}; cannot wake it", status.name()),
        None => post_workspace(home, config, dispatcher, session, None, None),
    }
}

fn report_running_workspace(id: String) -> Result<String> {
    writeln!(io::stderr().lock(), "Sandbox: {id}")?;
    Ok(id)
}

fn discover_workspace(
    dispatcher: &Dispatcher,
    session: &str,
    prior: Option<&str>,
) -> Result<Option<(String, SandboxStatus)>> {
    let mut latest = None;
    visit_workspaces(dispatcher, |entry| {
        if entry.placement.session_id == session {
            latest = Some(entry);
        }
        Ok(())
    })?;
    let (mut id, mut expected) = match &latest {
        Some(entry) => (
            entry.sandbox_id.clone(),
            WorkspaceExpectation::Placement(session, entry.placement.resume_from.as_deref()),
        ),
        None => match prior {
            Some(prior) => (prior.to_owned(), WorkspaceExpectation::Session(session)),
            None => return Ok(None),
        },
    };
    let deadline = Instant::now() + WAIT_LIMIT;
    let mut visited = HashSet::new();
    loop {
        ensure!(
            visited.insert(id.clone()),
            "invalid workspace recovery cycle"
        );
        let sandbox = dispatcher.wait_sandbox(
            &id,
            deadline.saturating_duration_since(Instant::now()),
            false,
            Some(expected),
        )?;
        if let Some(predecessor) = sandbox.recover_from {
            id = predecessor;
            expected = WorkspaceExpectation::Session(session);
            continue;
        }
        return Ok(Some((id, sandbox.status)));
    }
}
