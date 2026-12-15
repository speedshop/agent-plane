mod admin;
mod catalog;
mod client;
mod daemon;
mod doctor;
mod ergonomics;
mod existing;
mod hosted;
mod inference;
mod init;
mod install;
mod models;
mod nomad;
mod oauth_login;
mod preview_ingress;
mod preview_install;
mod proposals;
mod services;
mod starlark_policy;
mod trust;
mod worker;

use anyhow::{Context, Result, bail, ensure};
use std::{
    env,
    ffi::OsStr,
    fs::{self, DirBuilder, File, TryLockError},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Output},
};

const USAGE: &str = "Usage: ap [--home ABSOLUTE_PATH] init [--bundle DIRECTORY] [--skip-download] [--no-register]\n       ap [--home ABSOLUTE_PATH] install [--port HTTP_PORT | --nomad CONFIG_JSON | --runtime-only]\n       ap [--home ABSOLUTE_PATH] deploy --bundle DIRECTORY --github owner/repo [--worker SSH_CONFIG_JSON] [--provider-keys-stdin]\n       ap [--home ABSOLUTE_PATH] upgrade [--bundle DIRECTORY | --manifest JSON] [--service NAME] [--timeout-ms MS]\n       ap [--home ABSOLUTE_PATH] upgrade SERVICE --bundle DIRECTORY\n       ap [--home ABSOLUTE_PATH] start|status|stop\n       ap [--home ABSOLUTE_PATH] daemon\n       ap [--home ABSOLUTE_PATH] run --github owner/repo -- 'shell command'\n       ap [--home ABSOLUTE_PATH] snapshot PROJECT\n       ap [--home ABSOLUTE_PATH] sandbox ID\n       ap [--home ABSOLUTE_PATH] cancel SANDBOX_ID\n       ap [--home ABSOLUTE_PATH] new --github owner/repo --harness pi|claude [--interface tui|rpc|stream-json]\n       ap [--home ABSOLUTE_PATH] new --github owner/repo --harness pi|claude --interface rpc|stream-json --defer\n       ap [--home ABSOLUTE_PATH] sessions [--json]\n       ap [--home ABSOLUTE_PATH] prompt SESSION_ID (TEXT | --stdin) [--json]\n       ap [--home ABSOLUTE_PATH] inspect SESSION_ID [--json]\n       ap [--home ABSOLUTE_PATH] transcript SESSION_ID [--json]\n       ap [--home ABSOLUTE_PATH] end SESSION_ID [--reason TEXT] [--json]\n       ap [--home ABSOLUTE_PATH] resume\n       ap [--home ABSOLUTE_PATH] resume SESSION_ID [--interface rpc|stream-json]\n       ap [--home ABSOLUTE_PATH] resume SESSION_ID --interface rpc --tail\n       ap [--home ABSOLUTE_PATH] resume SESSION_ID --abandon\n       ap [--home ABSOLUTE_PATH] suspend|discard SESSION_ID\n       ap [--home ABSOLUTE_PATH] preview start SESSION_ID SANDBOX_ID PORT\n       ap [--home ABSOLUTE_PATH] preview list SESSION_ID SANDBOX_ID\n       ap [--home ABSOLUTE_PATH] preview revoke SESSION_ID PREVIEW_ID\n       ap [--home ABSOLUTE_PATH] preview login PREVIEW_ID CHALLENGE\n       ap [--home ABSOLUTE_PATH] workspace list|recover|abandon\n       ap [--home ABSOLUTE_PATH] workspace start --github owner/repo\n       ap [--home ABSOLUTE_PATH] workspace wake|suspend|archive SESSION_ID SANDBOX_ID\n       ap [--home ABSOLUTE_PATH] trust [PATH]\n       ap [--home ABSOLUTE_PATH] route add NAME --api-key --stdin [--provider PROVIDER] [--policy POLICY] [--priority N]\n       ap [--home ABSOLUTE_PATH] route add NAME --subscription [--provider PROVIDER] [--allowed-harnesses CSV] [--policy POLICY] [--priority N]\n       ap [--home ABSOLUTE_PATH] routes\n       ap [--home ABSOLUTE_PATH] credential add NAME --capability CAP [--repo owner/repo] --stdin\n       ap [--home ABSOLUTE_PATH] credential plan TEMPLATE [--catalog DIR] [--format json|yaml]\n       ap [--home ABSOLUTE_PATH] credential login NAME --compartment COMP (--mcp-url URL [--service SVC] | --aws-sso --start-url URL --account-id ID --role ROLE --region REGION)\n       ap [--home ABSOLUTE_PATH] credentials\n       ap [--home ABSOLUTE_PATH] doctor [--catalog DIR] [--mcp-url URL] [--mcp-token TOKEN]\n       ap [--home ABSOLUTE_PATH] catalog validate [DIR]\n       ap [--home ABSOLUTE_PATH] catalog check [--catalog DIR] [--json]\n       ap [--home ABSOLUTE_PATH] models preview TEMPLATE [--explain] [--json] [--harness NAME]\n       ap [--home ABSOLUTE_PATH] policy eval-starlark\n       ap [--home ABSOLUTE_PATH] proposals list [--status pending|applied|rejected]\n       ap [--home ABSOLUTE_PATH] proposals approve PROPOSAL_ID\n       ap [--home ABSOLUTE_PATH] proposals reject PROPOSAL_ID\n       ap [--home ABSOLUTE_PATH] <claude|pi|codex|agy> [owner/repo] [--continue] [-- ARGS...]\n\nHome defaults to $HOME/.agent-plane-appliance and must be private to the current user.\n--nomad installs on a trusted Linux Nomad client. No cluster bootstrap or agent management.\nRun ap as a dedicated unprivileged account with KVM access. Requires a privileged raw_exec client, env and util-linux setpriv to drop privileges before any service runs.\nUse only a trusted operator-managed client and protected system paths. Nomad must permit allocation directory traversal by the service user.\nWith --nomad deploy requires --worker on a separate host without access to the deployment credentials.\nOn that worker, install --runtime-only then supervise ap start in the foreground as a dedicated non-root user without Nomad credentials. For direct placement reserve at least 6144 MiB for compute. It waits for enrollment and never starts a Nomad agent.\nUse a private home and a dedicated Nomad namespace. JSON fields: address (HTTPS origin), namespace, node_id (this client UUID), ca_file, cert_file, key_file, token_file (absolute paths).\nThe operator ACL needs node read, read-job, submit-job and alloc-lifecycle. Keep this host authority out of workloads.\nTo schedule each placement in Nomad, add a compute object at install: address (HTTPS origin reachable from the Broker guest, not loopback or the smolvm gateway), namespace, sandbox_job, harness_job, ca_file, cert_file, key_file, token_file.\nUse a separate client identity and a dispatch-job-only ACL token. Use a separate namespace containing only the two trusted, parameterized batch jobs. Do not use management credentials.\nPin both jobs to the enrolled worker. Forbid payloads, require only placement metadata and disable retries and rescheduling. Run as the dedicated worker user with a clean environment:\n  WORKER_HOME/cluster/services/ap-runtime WORKER_HOME/cluster/services/runtime allocated ${NOMAD_META_placement} ${NOMAD_ALLOC_ID}\nReserve capacity for each guest plus host overhead (sandbox: 1 CPU, 512 MiB; harness: 1 CPU, 1536 MiB). The runtime-only service must run independently of those jobs.\n--worker selects a dedicated ap installation over SSH with pinned host keys.\nWorker JSON fields: host, port, user, identity, known_hosts, ap, home, bundle.\nThe identity and known_hosts paths are local. The ap, home and bundle paths are remote.\nUpgrade harnesses on a stopped compute host with a matching boot/ap-harness-guest and all installed images under BUNDLE/harnesses/.\nDeploy executes a trusted local bundle containing ap-runtime, dispatcher.tar, broker.tar and provisioner.tar.\nFor registry-independent sandbox boot, include sandbox.tar (a trusted Docker save archive for the compute host) in its initial bundle.\nFor brokered inference, add inference.json and model.tar; its routes must match the harnesses in hosted.json.\nProvider keys require --worker on a separate compute host without access to the control appliance.\nWith --provider-keys-stdin, pipe a JSON array of {url,model,api_key} records for the exact upstreams. No subscription tokens.\nFor previews, add preview.tar and preview.json with {\"origin\":\"http://localhost:19451\",\"port\":19451}.\nFor an external HTTPS preview origin, set origin to the base DNS origin and port to the local loopback ingress port. The operator provides wildcard DNS, TLS and an ingress preserving Host and WebSockets.\nHosted sessions or previews with a remote worker require an updated worker ap and sshd with AllowStreamLocalForwarding yes and StreamLocalBindUnlink yes.\nSome OpenSSH versions also apply AllowTcpForwarding and PermitOpen to Unix socket forwarding.\nInstall uses three consecutive loopback ports (default: 14646-14648).\nInstall requires curl, unzip, tar, and shasum (Mac) or sha256sum (Linux).\nNomad runs in the background; use ap start after reboot.\nThe local Nomad token can submit host commands. Do not share it with workloads.\nClient commands use client.json and operator.token. Changes require operator-private.pem.\nHosted sessions default to tui; press Ctrl-] to detach without stopping the harness.\nNew sessions start the workspace on the first sandbox tool. Use workspace list to find its ID.\nResume without an ID prompts for an existing TUI session on a terminal.\nNew --defer records a local structured session intent and prints JSON without launching.\nResume starts a deferred session; discard removes only a never-started local intent.\nRPC --tail is for clients that match replies by request ID. If history was lost before attaching, it skips through the first retained newline; stdin must be JSONL, with at most 32768 bytes per record including the newline. Closing stdin detaches without closing the harness input.\nResume --abandon forgets an expired local harness submission without ending the remote session.\nPreview requires preview_origin in client.json. It grants no compute. Sign only a login challenge shown by your own preview origin.\nPreview list shows recorded grants (PORT EXPIRES_AT URL), not server availability. Expiry is Unix time in seconds. A missing receipt does not rule out an unconfirmed start; use the original revoke ID.\nWorkspace list shows recorded placements; sandbox checks live status. Archive deletes the suspended disk.\nDispatcher URLs may use HTTPS, literal loopback HTTP, or unix:///absolute/socket/path.\nRun waits for command output. Interrupting run does not request cancellation.\nSnapshot builds a project snapshot from its default branch with setup only. Project setup is repository code that runs in the guest, not on the host.\nCancel requests cancellation only for a standalone ap run command. Use ap sandbox SANDBOX_ID to check final status and output.\nSandbox checks status once and returns any completed output.";

fn main() -> Result<ExitCode> {
    let args: Vec<_> = env::args().skip(1).collect();
    if matches!(args.as_slice(), [arg] if arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let uid = unsafe { libc::geteuid() };
    ensure!(uid != 0, "run ap as an unprivileged user");
    unsafe { libc::umask(0o077) };
    if let [verb, port] = args.as_slice()
        && verb == preview_ingress::COMMAND
    {
        preview_ingress::run(port.parse().context("invalid preview ingress port")?)?;
        return Ok(ExitCode::SUCCESS);
    }
    let (home, args) = match args.as_slice() {
        [flag, path, rest @ ..] if flag == "--home" => (Some(PathBuf::from(path)), rest),
        _ => (None, args.as_slice()),
    };
    let action = match args {
        [verb, rest @ ..] if verb == "init" => {
            Action::Init(init::InitOptions::parse(rest).context(USAGE)?)
        }
        [verb, flag, config] if verb == "install" && flag == "--nomad" => {
            Action::Existing(Path::new(config))
        }
        [verb, flag] if verb == "install" && flag == "--runtime-only" => Action::RuntimeOnly,
        [verb] if verb == "install" => Action::Install(nomad::Ports::new(14646)?),
        [verb, flag, port] if verb == "install" && flag == "--port" => Action::Install(
            nomad::Ports::new(port.parse().context("invalid HTTP port")?)?,
        ),
        [verb, opt, bundle, github, repo, rest @ ..]
            if verb == "deploy" && opt == "--bundle" && github == "--github" =>
        {
            let (rest, keys) = match rest {
                [rest @ .., flag] if flag == "--provider-keys-stdin" => (rest, true),
                _ => (rest, false),
            };
            let worker = match rest {
                [] => None,
                [flag, path] if flag == "--worker" => Some(Path::new(path)),
                _ => bail!("{USAGE}"),
            };
            Action::Deploy(Path::new(bundle), repo, worker, keys)
        }
        [verb, opt, bundle] if verb == "worker" && opt == "--bundle" => {
            Action::Worker(Path::new(bundle))
        }
        [verb] if verb == worker::STREAMLOCAL_PROBE => Action::WorkerStreamlocalProbe,
        [verb, role, opt, bundle]
            if verb == "upgrade" && !role.starts_with("--") && opt == "--bundle" =>
        {
            Action::Upgrade(role, Path::new(bundle))
        }
        [verb, rest @ ..] if verb == "upgrade" => {
            Action::DaemonUpgrade(init::UpgradeOptions::parse(rest).context(USAGE)?)
        }
        [verb] if verb == "start" => Action::Start,
        [verb] if verb == "status" => Action::Status,
        [verb] if verb == "stop" => Action::Stop,
        [verb] if verb == "daemon" => Action::Daemon,
        [verb, flag, repository, separator, command]
            if verb == "run" && flag == "--github" && separator == "--" =>
        {
            Action::Run(repository, command)
        }
        [verb, project] if verb == "snapshot" => Action::Snapshot(project),
        [verb, id] if verb == "sandbox" => Action::Sandbox(id),
        [verb, id] if verb == "cancel" => Action::Cancel(id),
        [verb, rest @ ..] if verb == "preview" => {
            Action::Preview(client::Preview::parse(rest).context(USAGE)?)
        }
        [verb, rest @ ..] if verb == "workspace" => {
            Action::Workspace(client::Workspace::parse(rest).context(USAGE)?)
        }
        [verb] if verb == "trust" => Action::Trust(None),
        [verb, path] if verb == "trust" => Action::Trust(Some(Path::new(path))),
        [verb, rest @ ..] if verb == "route" => {
            Action::Route(admin::RouteCommand::parse(rest).context(USAGE)?)
        }
        [verb] if verb == "routes" => Action::Routes,
        [verb, rest @ ..] if verb == "credential" => {
            Action::Credential(admin::CredentialCommand::parse(rest).context(USAGE)?)
        }
        [verb] if verb == "credentials" => Action::Credentials,
        [verb, rest @ ..] if verb == "doctor" => {
            Action::Doctor(doctor::DoctorOptions::parse(rest).context(USAGE)?)
        }
        [verb, rest @ ..] if verb == "catalog" => {
            Action::Catalog(catalog::CatalogCommand::parse(rest).context(USAGE)?)
        }
        [verb, rest @ ..] if verb == "models" => {
            Action::Models(models::ModelsCommand::parse(rest).context(USAGE)?)
        }
        [verb, rest @ ..] if verb == "policy" => {
            Action::Policy(starlark_policy::PolicyCommand::parse(rest).context(USAGE)?)
        }
        [verb, rest @ ..] if verb == "proposals" => {
            Action::Proposals(proposals::ProposalsCommand::parse(rest).context(USAGE)?)
        }
        args => match ergonomics::LaunchArgs::parse(args) {
            Some(launch) => Action::Ergonomic(launch),
            None => Action::Session(client::SessionCommand::parse(args).context(USAGE)?),
        },
    };
    let home = match home {
        Some(home) => home,
        None => PathBuf::from(env::var_os("HOME").context("set HOME or pass --home")?)
            .join(".agent-plane-appliance"),
    };

    match action {
        Action::Run(repository, command) => return client::run(&home, uid, repository, command),
        Action::Snapshot(project) => return client::snapshot(&home, uid, project),
        Action::Sandbox(id) => return client::sandbox(&home, uid, id),
        Action::Cancel(id) => return client::cancel(&home, uid, id),
        Action::Preview(operation) => return client::preview(&home, uid, operation),
        Action::Workspace(operation) => return client::workspace(&home, uid, operation),
        Action::Session(command) => return client::session(&home, uid, command),
        Action::Trust(target) => {
            trust::run_trust(&home, uid, target)?;
            return Ok(ExitCode::SUCCESS);
        }
        Action::Route(command) => return admin::run_route(&home, uid, command),
        Action::Routes => return admin::list_routes(&home, uid),
        Action::Credential(command) => return admin::run_credential(&home, uid, command),
        Action::Credentials => return admin::list_credentials(&home, uid),
        Action::Doctor(opts) => return doctor::run_doctor(opts),
        Action::Catalog(cmd) => return catalog::run(cmd),
        Action::Models(cmd) => return models::run(&home, uid, cmd),
        Action::Policy(cmd) => return starlark_policy::run(cmd),
        Action::Proposals(cmd) => return proposals::run(&home, uid, cmd),
        Action::Ergonomic(launch) => {
            let cwd = env::current_dir().context("reading current working directory")?;
            let Some(resolved) = ergonomics::resolve_launch(launch, &cwd, &home, uid)? else {
                bail!("{USAGE}");
            };
            return client::launch_ergonomic(&home, uid, resolved);
        }
        Action::WorkerStreamlocalProbe => {
            worker::serve_streamlocal_probe(&private_home(&home, uid, false)?)?;
            return Ok(ExitCode::SUCCESS);
        }
        Action::Daemon => {
            daemon::run(&home, uid)?;
            return Ok(ExitCode::SUCCESS);
        }
        Action::Init(opts) => {
            init::run_init(&home, uid, opts)?;
            return Ok(ExitCode::SUCCESS);
        }
        Action::DaemonUpgrade(opts) => {
            init::run_upgrade(&home, uid, opts)?;
            return Ok(ExitCode::SUCCESS);
        }
        Action::Status
            if !home.join("cluster").try_exists()?
                && home
                    .join(daemon::DAEMON_DIR)
                    .join(daemon::SOCKET_FILE)
                    .try_exists()? =>
        {
            let home = private_home(&home, uid, false)?;
            init::run_daemon_status(&home)?;
            return Ok(ExitCode::SUCCESS);
        }
        Action::Stop
            if !home.join("cluster").try_exists()?
                && home
                    .join(daemon::DAEMON_DIR)
                    .join(daemon::SOCKET_FILE)
                    .try_exists()? =>
        {
            let home = private_home(&home, uid, false)?;
            init::run_daemon_stop(&home)?;
            return Ok(ExitCode::SUCCESS);
        }
        _ => (),
    }

    install::Release::host()?;
    let installing = matches!(
        action,
        Action::Install(_) | Action::Existing(_) | Action::RuntimeOnly
    );
    let (home, lock) = lock_home(&home, uid, installing)?;
    let root = home.join("cluster");
    if !installing && root.join(worker::RUNTIME_ONLY).try_exists()? {
        worker::manage_runtime(&root, action, lock)?;
        return Ok(ExitCode::SUCCESS);
    }
    if !installing && root.join(existing::CONFIG).try_exists()? {
        existing::manage(&root, action)?;
        return Ok(ExitCode::SUCCESS);
    }
    match action {
        Action::Existing(config) => existing::install(&home, &root, config),
        Action::RuntimeOnly => worker::install_runtime(&home, &root),
        Action::Install(ports) => {
            ensure!(
                fs::read_dir(&home)?.next().is_none(),
                "installation requires an empty appliance home; use start on an existing installation"
            );
            ports.ensure_available()?;
            install::prepare(&home, &root, ports)?;
            nomad::Appliance::open(root)?.start()
        }
        Action::Deploy(bundle, repo, target, keys) => {
            let keys = if keys {
                inference::ProviderKey::receive()?
            } else {
                Vec::new()
            };
            let worker = target.map(worker::Worker::load).transpose()?;
            nomad::Appliance::open(root)?.deploy(bundle, repo, worker, &keys)
        }
        Action::Worker(bundle) => {
            nomad::Appliance::open(root)?.enroll(bundle, worker::Enrollment::receive()?)
        }
        Action::Upgrade(role, bundle) => nomad::Appliance::open(root)?.upgrade(role, bundle),
        Action::Start => nomad::Appliance::open(root)?.start(),
        Action::Status => nomad::Appliance::open(root)?.status(),
        Action::Stop => nomad::Appliance::open(root)?.stop(),
        Action::Run(..)
        | Action::Snapshot(_)
        | Action::Sandbox(_)
        | Action::Cancel(_)
        | Action::Preview(_)
        | Action::Workspace(_)
        | Action::Session(_)
        | Action::Trust(_)
        | Action::Route(_)
        | Action::Routes
        | Action::Credential(_)
        | Action::Credentials
        | Action::Doctor(_)
        | Action::Catalog(_)
        | Action::Models(_)
        | Action::Policy(_)
        | Action::Proposals(_)
        | Action::Ergonomic(_)
        | Action::WorkerStreamlocalProbe
        | Action::Daemon
        | Action::Init(_)
        | Action::DaemonUpgrade(_) => unreachable!(),
    }?;
    Ok(ExitCode::SUCCESS)
}

enum Action<'a> {
    Init(init::InitOptions),
    Install(nomad::Ports),
    Existing(&'a Path),
    RuntimeOnly,
    Deploy(&'a Path, &'a str, Option<&'a Path>, bool),
    Worker(&'a Path),
    WorkerStreamlocalProbe,
    Upgrade(&'a str, &'a Path),
    DaemonUpgrade(init::UpgradeOptions),
    Start,
    Status,
    Stop,
    Daemon,
    Run(&'a str, &'a str),
    Snapshot(&'a str),
    Sandbox(&'a str),
    Cancel(&'a str),
    Preview(client::Preview<'a>),
    Workspace(client::Workspace<'a>),
    Session(client::SessionCommand<'a>),
    Trust(Option<&'a Path>),
    Route(admin::RouteCommand<'a>),
    Routes,
    Credential(admin::CredentialCommand<'a>),
    Credentials,
    Doctor(doctor::DoctorOptions<'a>),
    Catalog(catalog::CatalogCommand),
    Models(models::ModelsCommand<'a>),
    Policy(starlark_policy::PolicyCommand),
    Proposals(proposals::ProposalsCommand<'a>),
    Ergonomic(ergonomics::LaunchArgs),
}

fn private_home(home: &Path, uid: u32, install: bool) -> Result<PathBuf> {
    ensure!(
        home.is_absolute(),
        "appliance home must be an absolute path"
    );
    let name = home
        .file_name()
        .context("appliance home requires a directory name")?;
    let parent = home
        .parent()
        .context("appliance home requires a parent directory")?;
    let home = parent.canonicalize()?.join(name);
    ensure!(
        home.to_str()
            .is_some_and(|path| !path.chars().any(char::is_control)),
        "appliance home must be UTF-8 without control characters"
    );
    if install {
        match DirBuilder::new().mode(0o700).create(&home) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error).context("creating appliance home"),
        }
    }
    let meta =
        fs::symlink_metadata(&home).context("opening appliance home; run ap install first")?;
    ensure!(
        meta.is_dir() && meta.mode() & 0o777 == 0o700 && meta.uid() == uid,
        "appliance home must be a directory owned by the current user with mode 0700"
    );
    Ok(home)
}

fn lock_home(home: &Path, uid: u32, install: bool) -> Result<(PathBuf, File)> {
    let home = private_home(home, uid, install)?;
    let lock = File::open(&home)?;
    match lock.try_lock() {
        Ok(()) => Ok((home, lock)),
        Err(TryLockError::WouldBlock) => bail!("another ap command is using this appliance home"),
        Err(TryLockError::Error(error)) => Err(error).context("locking appliance home"),
    }
}

fn command(root: &Path, program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    command
        .current_dir(root)
        .env_clear()
        .env(
            "PATH",
            if cfg!(target_os = "linux") {
                "/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin"
            } else {
                "/usr/bin:/bin:/usr/sbin:/sbin"
            },
        )
        .env("HOME", root)
        .env("TMPDIR", root.join("tmp"))
        .env("LC_ALL", "C");
    command
}

fn run(command: &mut Command) -> Result<String> {
    let program = command.get_program().to_owned();
    let output = command
        .output()
        .with_context(|| format!("running {program:?}"))?;
    checked_output(&program.to_string_lossy(), output)
}

fn checked_output(program: &str, output: Output) -> Result<String> {
    ensure!(
        output.status.success(),
        "{program} exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8(output.stdout)?)
}
