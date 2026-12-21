mod admin;
mod catalog;
mod cli;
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
mod oauth_login;
mod preview_ingress;
mod preview_install;
mod proposals;
mod services;
mod surface;
mod surface_verify;
use ap_catalog::starlark_policy;
mod trust;
mod ui;
mod worker;

use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use cli::{
    CatalogSubcommand, Cli, Commands, CredentialSubcommand, EndArgs, InspectArgs, ModelsSubcommand,
    PolicySubcommand, PreviewSubcommand, PromptArgs, ProposalsSubcommand, RouteSubcommand,
    SessionsSubcommand, ShareArgs, SurfaceSubcommand, TranscriptArgs, WorkspaceSubcommand,
};
use std::{
    env,
    ffi::OsStr,
    fs::{self, DirBuilder, File, TryLockError},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Output},
};

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();

    if is_top_level_help(&raw_args) {
        let home = extract_home_flag(&raw_args).or_else(default_home_opt);
        print!("{}", ui::render_top_level_help(home.as_deref(), ui::stdout_color()));
        return ExitCode::SUCCESS;
    }

    let verbose = raw_args.iter().any(|a| a == "-v" || a == "--verbose");
    let home_hint = extract_home_flag(&raw_args).or_else(default_home_opt);

    match run_main(raw_args) {
        Ok(code) => code,
        Err(err) => {
            ui::render_error(&err, home_hint.as_deref(), verbose);
            ExitCode::FAILURE
        }
    }
}

fn is_top_level_help(args: &[String]) -> bool {
    match args {
        [flag] if flag == "-h" || flag == "--help" => true,
        [home_flag, _, flag] if home_flag == "--home" && (flag == "-h" || flag == "--help") => true,
        [flag, home_flag, _] if (flag == "-h" || flag == "--help") && home_flag == "--home" => true,
        _ => false,
    }
}

fn extract_home_flag(args: &[String]) -> Option<PathBuf> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if arg == "--home" {
            return iter.next().map(PathBuf::from);
        }
        if let Some(val) = arg.strip_prefix("--home=") {
            return Some(PathBuf::from(val));
        }
    }
    None
}

fn default_home_opt() -> Option<PathBuf> {
    env::var_os("HOME").map(|h| PathBuf::from(h).join(".agent-plane-appliance"))
}

fn run_main(raw_args: Vec<String>) -> Result<ExitCode> {
    #[allow(unsafe_code)]
    // SAFETY: `geteuid` has no preconditions and is always safe to call.
    let uid = unsafe { libc::geteuid() };
    ensure!(uid != 0, "run ap as an unprivileged user");
    #[allow(unsafe_code)]
    // SAFETY: `umask` sets the process file creation mask and has no memory-safety preconditions.
    unsafe { libc::umask(0o077) };

    if let [verb, port] = raw_args.as_slice()
        && verb == preview_ingress::COMMAND
    {
        preview_ingress::run(port.parse().context("invalid preview ingress port")?)?;
        return Ok(ExitCode::SUCCESS);
    }

    match raw_args.as_slice() {
        [flag, path, verb] if flag == "--home" && verb == worker::STREAMLOCAL_PROBE => {
            worker::serve_streamlocal_probe(&private_home(Path::new(path), uid, false)?)?;
            return Ok(ExitCode::SUCCESS);
        }
        [verb] if verb == worker::STREAMLOCAL_PROBE => {
            let home = default_home()?;
            worker::serve_streamlocal_probe(&private_home(&home, uid, false)?)?;
            return Ok(ExitCode::SUCCESS);
        }
        _ => {}
    }

    let parsed = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            let exit_code = match err.kind() {
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion => {
                    ExitCode::SUCCESS
                }
                _ => ExitCode::FAILURE,
            };
            let _ = err.print();
            return Ok(exit_code);
        }
    };
    let home = match parsed.home {
        Some(home) => home,
        None => default_home()?,
    };

    let Some(command) = parsed.command else {
        let launch = ergonomics::LaunchArgs {
            harness: None,
            repository: None,
            continue_session: parsed.continue_session,
            extra_args: Vec::new(),
        };
        let cwd = env::current_dir().context("reading current working directory")?;
        if let Some(resolved) = ergonomics::resolve_launch(launch, &cwd, &home, uid)? {
            return client::launch_ergonomic(&home, uid, resolved);
        }
        if parsed.continue_session {
            bail!(
                "no trusted `.agent-plane` with a default harness found in this directory; specify a harness such as `ap claude --continue`"
            );
        }
        print!("{}", ui::render_top_level_help(Some(&home), ui::stdout_color()));
        return Ok(ExitCode::SUCCESS);
    };

    match command {
        Commands::Completions { shell } => {
            cli::print_completions(shell);
            Ok(ExitCode::SUCCESS)
        }
        Commands::Claude(args) => run_harness("claude", args.args, &home, uid),
        Commands::Pi(args) => run_harness("pi", args.args, &home, uid),
        Commands::Codex(args) => run_harness("codex", args.args, &home, uid),
        Commands::Agy(args) => run_harness("agy", args.args, &home, uid),
        Commands::Run(args) => client::run(&home, uid, &args.github, &args.command),
        Commands::Snapshot { project } => client::snapshot(&home, uid, &project),
        Commands::Sandbox { id } => client::sandbox(&home, uid, &id),
        Commands::Cancel { sandbox_id } => client::cancel(&home, uid, &sandbox_id),
        Commands::Trust { path } => {
            trust::run_trust(&home, uid, path.as_deref())?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Sessions(args) => {
            let cmd = match &args.subcommand {
                None => client::SessionCommand::List { json: args.json },
                Some(SessionsSubcommand::List { json }) => {
                    client::SessionCommand::List { json: args.json || *json }
                }
                Some(SessionsSubcommand::Inspect(a)) => parse_inspect(a),
                Some(SessionsSubcommand::Transcript(a)) => parse_transcript(a),
                Some(SessionsSubcommand::Share(a)) => parse_share(a),
                Some(SessionsSubcommand::Prompt(a)) => parse_prompt(a),
                Some(SessionsSubcommand::End(a)) => parse_end(a),
            };
            client::session(&home, uid, cmd)
        }
        Commands::New(args) => {
            if let Some(harness) = args.shorthand_harness {
                if !matches!(harness.as_str(), "claude" | "pi" | "codex" | "agy") {
                    cli::exit_usage_error(
                        Some("new"),
                        &format!(
                            "unknown harness `{harness}`; expected one of: claude, pi, codex, agy"
                        ),
                    );
                }
                return run_harness(&harness, args.shorthand_args, &home, uid);
            }
            let (Some(github), Some(harness)) = (args.github.as_deref(), args.harness) else {
                cli::exit_usage_error(
                    Some("new"),
                    "pass a harness shorthand (e.g. `ap new claude`) or both --github <OWNER/REPO> and --harness <HARNESS>",
                );
            };
            let cmd = client::SessionCommand::New {
                repository: github,
                harness,
                interface: &args.interface,
                defer: args.defer,
            };
            client::session(&home, uid, cmd)
        }
        Commands::Inspect(args) => {
            let cmd = parse_inspect(&args);
            client::session(&home, uid, cmd)
        }
        Commands::Transcript(args) => {
            let cmd = parse_transcript(&args);
            client::session(&home, uid, cmd)
        }
        Commands::Share(args) => {
            let cmd = parse_share(&args);
            client::session(&home, uid, cmd)
        }
        Commands::Prompt(args) => {
            let cmd = parse_prompt(&args);
            client::session(&home, uid, cmd)
        }
        Commands::End(args) => {
            let cmd = parse_end(&args);
            client::session(&home, uid, cmd)
        }
        Commands::Resume(args) => {
            let cmd = parse_resume(&args);
            client::session(&home, uid, cmd)
        }
        Commands::Suspend { session_id } => {
            if !client::valid_id(&session_id) {
                cli::exit_usage_error(Some("suspend"), "invalid SESSION_ID");
            }
            client::session(&home, uid, client::SessionCommand::Suspend(&session_id))
        }
        Commands::Discard { session_id } => {
            if !client::valid_id(&session_id) {
                cli::exit_usage_error(Some("discard"), "invalid SESSION_ID");
            }
            client::session(&home, uid, client::SessionCommand::Discard(&session_id))
        }
        Commands::Preview { command } => {
            let op = parse_preview(&command);
            client::preview(&home, uid, op)
        }
        Commands::Workspace { command } => {
            let op = parse_workspace(&command);
            client::workspace(&home, uid, op)
        }
        Commands::Routes => admin::list_routes(&home, uid),
        Commands::Route { command } => match command {
            RouteSubcommand::List => admin::list_routes(&home, uid),
            RouteSubcommand::Add { name, rest } => {
                let mut raw = Vec::with_capacity(rest.len() + 2);
                raw.push("add".to_owned());
                raw.push(name);
                raw.extend(rest);
                let cmd = admin::RouteCommand::parse(&raw)?;
                admin::run_route(&home, uid, cmd)
            }
        },
        Commands::Credentials => admin::list_credentials(&home, uid),
        Commands::Credential { command } => match command {
            CredentialSubcommand::List => admin::list_credentials(&home, uid),
            CredentialSubcommand::Add { name, rest } => {
                let mut raw = Vec::with_capacity(rest.len() + 2);
                raw.push("add".to_owned());
                raw.push(name);
                raw.extend(rest);
                let cmd = admin::CredentialCommand::parse(&raw)?;
                admin::run_credential(&home, uid, cmd)
            }
            CredentialSubcommand::Plan { template, rest } => {
                let mut raw = Vec::with_capacity(rest.len() + 2);
                raw.push("plan".to_owned());
                raw.push(template);
                raw.extend(rest);
                let cmd = admin::CredentialCommand::parse(&raw)?;
                admin::run_credential(&home, uid, cmd)
            }
            CredentialSubcommand::Login { name, rest } => {
                let mut raw = Vec::with_capacity(rest.len() + 2);
                raw.push("login".to_owned());
                raw.push(name);
                raw.extend(rest);
                let cmd = admin::CredentialCommand::parse(&raw)?;
                admin::run_credential(&home, uid, cmd)
            }
        },
        Commands::Surfaces => surface::run_list(&home, uid),
        Commands::Surface { command } => match command {
            SurfaceSubcommand::List => surface::run_list(&home, uid),
            SurfaceSubcommand::Add(args) => {
                let opts = surface::AddSurfaceOptions {
                    name: args.surface,
                    stdin: args.stdin,
                    kind: args.kind,
                    provider: args.provider,
                    tier: args.tier,
                    os: args.os,
                    arch: args.arch,
                    runtimes: args.runtimes,
                    features: args.features,
                    optional_operations: args.optional_operations,
                    plugin_source: args.plugin_source,
                    plugin_sha256: args.plugin_sha256,
                };
                surface::run_add(&home, uid, opts)
            }
            SurfaceSubcommand::Verify(args) => surface_verify::run_verify(surface_verify::VerifyOptions {
                plugin: args.plugin,
                surface_id: args.surface_id,
                sha256: args.sha256,
                live: args.live,
                json: args.json,
                timeout_secs: args.timeout_secs,
            }),
        },
        Commands::Doctor(args) => {
            if let Some(url) = args.mcp_url.as_deref() {
                ensure!(
                    url.starts_with("http://") || url.starts_with("https://"),
                    "--mcp-url must start with http:// or https://"
                );
            }
            if let Some(tok) = args.mcp_token.as_deref() {
                ensure!(!tok.trim().is_empty(), "--mcp-token cannot be empty");
            }
            if let Some(url) = args.broker_url.as_deref() {
                ensure!(
                    url.starts_with("http://") || url.starts_with("https://"),
                    "--broker-url must start with http:// or https://"
                );
            }
            if let Some(tok) = args.broker_token.as_deref() {
                ensure!(!tok.trim().is_empty(), "--broker-token cannot be empty");
            }
            let opts = doctor::DoctorOptions {
                catalog: args.catalog.as_deref(),
                home: Some(home.as_path()),
                uid,
                mcp_url: args.mcp_url.as_deref(),
                mcp_token: args.mcp_token.as_deref(),
                broker_url: args.broker_url.as_deref(),
                broker_token: args.broker_token.as_deref(),
                json: args.json,
            };
            doctor::run_doctor(opts)
        }
        Commands::Catalog { command } => {
            let cmd = match command {
                CatalogSubcommand::Validate { dir } => catalog::CatalogCommand::Validate {
                    dir: dir.unwrap_or_else(|| PathBuf::from(".")),
                },
                CatalogSubcommand::Check { catalog, dir, json } => {
                    ensure!(
                        !(catalog.is_some() && dir.is_some()),
                        "pass either --catalog <DIR> or a positional DIR, not both"
                    );
                    catalog::CatalogCommand::Check {
                        dir: catalog.or(dir).unwrap_or_else(|| PathBuf::from(".")),
                        json,
                    }
                }
            };
            catalog::run(cmd)
        }
        Commands::Models { command } => match command {
            ModelsSubcommand::Preview {
                template,
                explain,
                json,
                harness,
                project,
                repository,
            } => {
                let mut raw = vec!["preview".to_owned(), template];
                if explain {
                    raw.push("--explain".to_owned());
                }
                if json {
                    raw.push("--json".to_owned());
                }
                if let Some(h) = harness {
                    raw.push("--harness".to_owned());
                    raw.push(h);
                }
                if let Some(p) = project {
                    raw.push("--project".to_owned());
                    raw.push(p);
                }
                if let Some(r) = repository {
                    raw.push("--repository".to_owned());
                    raw.push(r);
                }
                let cmd = models::ModelsCommand::parse(&raw)?;
                models::run(&home, uid, cmd)
            }
        },
        Commands::Policy { command } => match command {
            PolicySubcommand::EvalStarlark => {
                starlark_policy::run(starlark_policy::PolicyCommand::EvalStarlark)
            }
        },
        Commands::Proposals { command } => match command {
            ProposalsSubcommand::List { status } => {
                let mut raw = vec!["list".to_owned()];
                if let Some(s) = status {
                    raw.push("--status".to_owned());
                    raw.push(s);
                }
                let cmd = proposals::ProposalsCommand::parse(&raw)?;
                proposals::run(&home, uid, cmd)
            }
            ProposalsSubcommand::Approve { proposal_id } => {
                let raw = vec!["approve".to_owned(), proposal_id];
                let cmd = proposals::ProposalsCommand::parse(&raw)?;
                proposals::run(&home, uid, cmd)
            }
            ProposalsSubcommand::Reject { proposal_id } => {
                let raw = vec!["reject".to_owned(), proposal_id];
                let cmd = proposals::ProposalsCommand::parse(&raw)?;
                proposals::run(&home, uid, cmd)
            }
        },
        Commands::Daemon => {
            daemon::run(&home, uid)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Init(args) => {
            let opts = init::InitOptions {
                skip_download: args.skip_download,
                bundle: args.bundle,
                no_register: args.no_register,
                bind: args.bind,
            };
            init::run_init(&home, uid, opts)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Start if init::is_daemon_home(&home)? => {
            let home = private_home(&home, uid, false)?;
            init::run_daemon_start(&home, uid)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Status if init::is_daemon_home(&home)? => {
            let home = private_home(&home, uid, false)?;
            init::run_daemon_status(&home)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Stop if init::is_daemon_home(&home)? => {
            let home = private_home(&home, uid, false)?;
            init::run_daemon_stop(&home)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Upgrade(args) if args.role.is_none() => {
            ensure!(
                args.bundle.is_some() ^ args.manifest.is_some(),
                "single-machine upgrade requires exactly one of --bundle <DIR> or --manifest <JSON>"
            );
            if let Some(ms) = args.timeout_ms {
                ensure!(ms > 0, "--timeout-ms must be greater than zero");
            }
            let opts = init::UpgradeOptions {
                bundle: args.bundle,
                manifest: args.manifest,
                service: args.service,
                timeout_ms: args.timeout_ms,
            };
            init::run_upgrade(&home, uid, opts)?;
            Ok(ExitCode::SUCCESS)
        }
        other => {
            let action = match &other {
                Commands::Install(args) => {
                    if let Some(config) = args.nomad.as_deref() {
                        Action::Existing(config)
                    } else if args.runtime_only {
                        Action::RuntimeOnly
                    } else {
                        cli::exit_usage_error(
                            Some("install"),
                            "specify --nomad <CONFIG_JSON> or --runtime-only (use `ap init` for a local single-machine setup)",
                        );
                    }
                }
                Commands::Deploy(args) => {
                    let worker = match args.worker.as_deref() {
                        Some(path) => worker::Worker::load(path)?,
                        None => bail!("existing Nomad requires --worker on an isolated compute host"),
                    };
                    Action::Deploy(&args.bundle, &args.github, worker, args.provider_keys_stdin)
                }
                Commands::Worker { bundle } => Action::Worker(bundle),
                Commands::Upgrade(args) => {
                    let Some(role) = args.role.as_deref() else {
                        anyhow::bail!("missing role for appliance upgrade");
                    };
                    let Some(bundle) = args.bundle.as_deref() else {
                        cli::exit_usage_error(
                            Some("upgrade"),
                            "appliance role upgrade requires --bundle <DIRECTORY>",
                        );
                    };
                    if args.manifest.is_some() || args.service.is_some() || args.timeout_ms.is_some()
                    {
                        cli::exit_usage_error(
                            Some("upgrade"),
                            "appliance role upgrade only accepts SERVICE --bundle <DIRECTORY>",
                        );
                    }
                    Action::Upgrade(role, bundle)
                }
                Commands::Start => Action::Start,
                Commands::Status => Action::Status,
                Commands::Stop => Action::Stop,
                _ => unreachable!(),
            };
            run_appliance(&home, uid, action)
        }
    }
}

fn default_home() -> Result<PathBuf> {
    Ok(PathBuf::from(env::var_os("HOME").context("set HOME or pass --home")?)
        .join(".agent-plane-appliance"))
}

fn run_harness(harness: &str, args: Vec<String>, home: &Path, uid: u32) -> Result<ExitCode> {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push(harness.to_owned());
    full.extend(args);
    let launch = ergonomics::LaunchArgs::parse(&full)
        .context("parsing harness launch arguments")?;
    let cwd = env::current_dir().context("reading current working directory")?;
    let Some(resolved) = ergonomics::resolve_launch(launch, &cwd, home, uid)? else {
        bail!("unable to resolve launch target");
    };
    client::launch_ergonomic(home, uid, resolved)
}

fn parse_inspect(args: &InspectArgs) -> client::SessionCommand<'_> {
    if !client::valid_id(&args.session_id) {
        cli::exit_usage_error(Some("inspect"), "invalid SESSION_ID");
    }
    client::SessionCommand::Inspect {
        id: &args.session_id,
        json: args.json,
    }
}

fn parse_transcript(args: &TranscriptArgs) -> client::SessionCommand<'_> {
    if !client::valid_id(&args.session_id) {
        cli::exit_usage_error(Some("transcript"), "invalid SESSION_ID");
    }
    if args.share && (args.export || args.output.is_some()) {
        cli::exit_usage_error(Some("transcript"), "cannot combine --share with --export/--output");
    }
    if args.share {
        return client::SessionCommand::ShareTranscript {
            id: &args.session_id,
            viewer: args.viewer.as_deref(),
            public: args.public,
            json: args.json,
        };
    }
    if args.export || args.output.is_some() {
        return client::SessionCommand::ExportTranscript {
            id: &args.session_id,
            output: args.output.as_deref(),
        };
    }
    client::SessionCommand::Transcript {
        id: &args.session_id,
        json: args.json,
    }
}

fn parse_share(args: &ShareArgs) -> client::SessionCommand<'_> {
    if !client::valid_id(&args.session_id) {
        cli::exit_usage_error(Some("share"), "invalid SESSION_ID");
    }
    client::SessionCommand::ShareTranscript {
        id: &args.session_id,
        viewer: args.viewer.as_deref(),
        public: args.public,
        json: args.json,
    }
}

fn parse_prompt(args: &PromptArgs) -> client::SessionCommand<'_> {
    if !client::valid_id(&args.session_id) {
        cli::exit_usage_error(Some("prompt"), "invalid SESSION_ID");
    }
    if args.stdin == args.text.is_some() {
        cli::exit_usage_error(Some("prompt"), "specify either TEXT or --stdin (not both)");
    }
    client::SessionCommand::Prompt {
        id: &args.session_id,
        prompt: args.text.as_deref(),
        stdin: args.stdin,
        json: args.json,
    }
}

fn parse_end(args: &EndArgs) -> client::SessionCommand<'_> {
    if !client::valid_id(&args.session_id) {
        cli::exit_usage_error(Some("end"), "invalid SESSION_ID");
    }
    if let Some(reason) = args.reason.as_deref()
        && reason.trim().is_empty()
    {
        cli::exit_usage_error(Some("end"), "--reason cannot be empty");
    }
    client::SessionCommand::End {
        id: &args.session_id,
        reason: args.reason.as_deref(),
        json: args.json,
    }
}

fn parse_resume(args: &cli::ResumeArgs) -> client::SessionCommand<'_> {
    let Some(id) = args.session_id.as_deref() else {
        if args.interface.is_some() || args.tail || args.abandon {
            cli::exit_usage_error(
                Some("resume"),
                "SESSION_ID is required when using --interface, --tail, or --abandon",
            );
        }
        return client::SessionCommand::PickResume;
    };
    if !client::valid_id(id) {
        cli::exit_usage_error(Some("resume"), "invalid SESSION_ID");
    }
    if args.abandon {
        if args.interface.is_some() || args.tail {
            cli::exit_usage_error(
                Some("resume"),
                "--abandon cannot be combined with --interface or --tail",
            );
        }
        return client::SessionCommand::Abandon(id);
    }
    if args.tail {
        if args.interface.as_deref() != Some("rpc") {
            cli::exit_usage_error(Some("resume"), "--tail requires `--interface rpc`");
        }
        return client::SessionCommand::ResumeRpcTail(id);
    }
    client::SessionCommand::Resume(id, args.interface.as_deref())
}

fn parse_preview(command: &PreviewSubcommand) -> client::Preview<'_> {
    match command {
        PreviewSubcommand::Start {
            session_id,
            sandbox_id,
            port,
        } => {
            if !client::valid_id(session_id) || !client::valid_id(sandbox_id) || *port < 1024 {
                cli::exit_usage_error(
                    Some("preview"),
                    "preview start requires valid SESSION_ID, SANDBOX_ID, and PORT >= 1024",
                );
            }
            client::Preview::Start(session_id, sandbox_id, *port)
        }
        PreviewSubcommand::List {
            session_id,
            sandbox_id,
        } => {
            if !client::valid_id(session_id) || !client::valid_id(sandbox_id) {
                cli::exit_usage_error(
                    Some("preview"),
                    "preview list requires valid SESSION_ID and SANDBOX_ID",
                );
            }
            client::Preview::List(session_id, sandbox_id)
        }
        PreviewSubcommand::Revoke {
            session_id,
            preview_id,
        } => {
            if !client::valid_id(session_id) || !client::valid_id(preview_id) {
                cli::exit_usage_error(
                    Some("preview"),
                    "preview revoke requires valid SESSION_ID and PREVIEW_ID",
                );
            }
            client::Preview::Revoke(session_id, preview_id)
        }
        PreviewSubcommand::Login {
            preview_id,
            challenge,
        } => {
            let valid_nonce = challenge.len() == 64
                && challenge
                    .as_bytes()
                    .iter()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
            if !client::valid_id(preview_id) || !valid_nonce {
                cli::exit_usage_error(
                    Some("preview"),
                    "preview login requires a valid PREVIEW_ID and 64-char lowercase hex CHALLENGE",
                );
            }
            client::Preview::Login(preview_id, challenge)
        }
    }
}

fn parse_workspace(command: &WorkspaceSubcommand) -> client::Workspace<'_> {
    match command {
        WorkspaceSubcommand::List => client::Workspace::List,
        WorkspaceSubcommand::Recover => client::Workspace::Recover,
        WorkspaceSubcommand::Abandon => client::Workspace::Abandon,
        WorkspaceSubcommand::Start { github } => client::Workspace::Start(github),
        WorkspaceSubcommand::Wake {
            session_id,
            sandbox_id,
        } => {
            if !client::valid_id(session_id) || !client::valid_id(sandbox_id) {
                cli::exit_usage_error(
                    Some("workspace"),
                    "workspace wake requires valid SESSION_ID and SANDBOX_ID",
                );
            }
            client::Workspace::Wake(session_id, sandbox_id)
        }
        WorkspaceSubcommand::Suspend {
            session_id,
            sandbox_id,
        } => {
            if !client::valid_id(session_id) || !client::valid_id(sandbox_id) {
                cli::exit_usage_error(
                    Some("workspace"),
                    "workspace suspend requires valid SESSION_ID and SANDBOX_ID",
                );
            }
            client::Workspace::Suspend(session_id, sandbox_id)
        }
        WorkspaceSubcommand::Archive {
            session_id,
            sandbox_id,
        } => {
            if !client::valid_id(session_id) || !client::valid_id(sandbox_id) {
                cli::exit_usage_error(
                    Some("workspace"),
                    "workspace archive requires valid SESSION_ID and SANDBOX_ID",
                );
            }
            client::Workspace::Archive(session_id, sandbox_id)
        }
    }
}

fn run_appliance(home: &Path, uid: u32, action: Action<'_>) -> Result<ExitCode> {
    install::Release::host()?;
    let installing = matches!(action, Action::Existing(_) | Action::RuntimeOnly);
    let (home, lock) = lock_home(home, uid, installing)?;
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
        _ => bail!(
            "appliance not installed; run `ap install --nomad <CONFIG_JSON>` or `ap install --runtime-only`"
        ),
    }?;
    Ok(ExitCode::SUCCESS)
}

enum Action<'a> {
    Existing(&'a Path),
    RuntimeOnly,
    Deploy(&'a Path, &'a str, worker::Worker, bool),
    Worker(&'a Path),
    Upgrade(&'a str, &'a Path),
    Start,
    Status,
    Stop,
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

pub(crate) fn ensure_private_dir(path: &Path, uid: u32) -> Result<PathBuf> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e).with_context(|| format!("creating {}", path.display())),
    }
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_dir() && meta.mode() & 0o777 == 0o700 && meta.uid() == uid,
        "{} must be a directory owned by the current user with mode 0700",
        path.display()
    );
    Ok(path.to_path_buf())
}

pub(crate) fn write_atomic_file(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    use std::{io::Write, os::unix::fs::PermissionsExt};
    let parent = path
        .parent()
        .with_context(|| format!("{} has no parent directory", path.display()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.write_all(content)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

fn checked_output(program: &str, output: Output) -> Result<String> {
    ensure!(
        output.status.success(),
        "{program} failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    String::from_utf8(output.stdout).with_context(|| format!("{program} produced non-UTF-8 output"))
}
