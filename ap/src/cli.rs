use crate::ui;
use clap::{Args, CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "ap",
    version,
    about = "Agent Plane CLI",
    styles = ui::clap_styles(),
    disable_help_subcommand = true,
    subcommand_negates_reqs = false,
)]
pub struct Cli {
    /// Override appliance/client home directory (defaults to ~/.agent-plane-appliance)
    #[arg(long, global = true, value_name = "ABSOLUTE_PATH")]
    pub home: Option<PathBuf>,

    /// Show full error chains and debug details
    #[arg(short, long, global = true)]
    pub verbose: bool,

    /// Resume the last session for the current project (with a trusted .agent-plane)
    #[arg(long = "continue")]
    pub continue_session: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Start a hosted Claude session in the current repo (or scratch)
    #[command(
        long_about = "Start a hosted Claude session with zero required flags.\n\nInside a git checkout, infers the repository from `git remote`. Outside a git checkout, binds to the `scratch` project. Pass `owner/repo` to target a repository explicitly, `--continue` to resume the last session for that project, and `-- ARGS...` to forward native harness flags."
    )]
    Claude(HarnessLaunchArgs),

    /// Start a hosted Pi session in the current repo (or scratch)
    #[command(
        long_about = "Start a hosted Pi session with zero required flags.\n\nInside a git checkout, infers the repository from `git remote`. Outside a git checkout, binds to the `scratch` project. Pass `owner/repo` to target a repository explicitly, `--continue` to resume the last session for that project, and `-- ARGS...` to forward native harness flags."
    )]
    Pi(HarnessLaunchArgs),

    /// Start a hosted Codex session in the current repo (or scratch)
    #[command(
        long_about = "Start a hosted Codex session with zero required flags.\n\nInside a git checkout, infers the repository from `git remote`. Outside a git checkout, binds to the `scratch` project. Pass `owner/repo` to target a repository explicitly, `--continue` to resume the last session for that project, and `-- ARGS...` to forward native harness flags."
    )]
    Codex(HarnessLaunchArgs),

    /// Start a hosted Agy session in the current repo (or scratch)
    #[command(
        long_about = "Start a hosted Agy session with zero required flags.\n\nInside a git checkout, infers the repository from `git remote`. Outside a git checkout, binds to the `scratch` project. Pass `owner/repo` to target a repository explicitly, `--continue` to resume the last session for that project, and `-- ARGS...` to forward native harness flags."
    )]
    Agy(HarnessLaunchArgs),

    /// List sessions (or manage a session via subcommands)
    #[command(visible_alias = "session")]
    Sessions(SessionsArgs),

    /// Start a hosted session with explicit flags
    #[command(
        after_help = "Notes:\n  Hosted sessions default to `tui`; press Ctrl-] to detach without stopping the harness.\n  New sessions start the workspace on the first sandbox tool. Use `ap workspace list` to find its ID.\n  `--defer` records a local structured session intent and prints JSON without launching."
    )]
    New(NewSessionArgs),

    /// Attach to or resume a hosted session
    #[command(
        after_help = "Notes:\n  Without SESSION_ID, prompts for an existing TUI session on a terminal.\n  `resume` starts a deferred session; `discard` removes a never-started local intent.\n  `--interface rpc --tail` is for clients that match replies by request ID. If history was lost before attaching, it skips through the first retained newline; stdin must be JSONL (max 32768 bytes per record including newline). Closing stdin detaches without closing harness input.\n  `--abandon` forgets an expired local harness submission without ending the remote session."
    )]
    Resume(ResumeArgs),

    /// Show session metadata and status
    Inspect(InspectArgs),

    /// Read, export, or share a session's transcript
    Transcript(TranscriptArgs),

    /// Share a session transcript via GitHub Gist and print a viewer link
    Share(ShareArgs),

    /// Send a prompt to a running session
    Prompt(PromptArgs),

    /// End a session
    End(EndArgs),

    /// Suspend an active session
    Suspend {
        /// Session ID to suspend
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
    },

    /// Discard a never-started deferred local session intent
    Discard {
        /// Deferred session ID to discard
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
    },

    /// Manage sandboxes and workspaces
    #[command(
        after_help = "Notes:\n  `workspace list` shows recorded placements; `ap sandbox ID` checks live status.\n  `workspace archive` deletes the suspended disk."
    )]
    Workspace {
        #[command(subcommand)]
        command: WorkspaceSubcommand,
    },

    /// Manage preview URLs for sandbox ports
    #[command(
        after_help = "Notes:\n  Preview requires `preview_origin` in client.json. It grants no compute.\n  Sign only a login challenge shown by your own preview origin.\n  `preview list` shows recorded grants (PORT EXPIRES_AT URL), not server availability. Expiry is Unix time in seconds. A missing receipt does not rule out an unconfirmed start; use the original revoke ID."
    )]
    Preview {
        #[command(subcommand)]
        command: PreviewSubcommand,
    },

    /// Run a one-off shell command in a sandbox
    #[command(
        after_help = "Notes:\n  Waits for command output. Interrupting `run` does not request cancellation; use `ap cancel SANDBOX_ID` instead."
    )]
    Run(RunArgs),

    /// Build a project snapshot from its default branch with setup only
    #[command(
        long_about = "Build a project snapshot from its default branch with setup only.\n\nProject setup is repository code that runs in the guest, not on the host."
    )]
    Snapshot {
        /// Project name (must match client.json)
        #[arg(value_name = "PROJECT")]
        project: String,
    },

    /// Check live status and completed output of a sandbox
    #[command(
        long_about = "Check status once and return any completed output for a sandbox."
    )]
    Sandbox {
        /// Sandbox ID
        #[arg(value_name = "ID")]
        id: String,
    },

    /// Cancel a standalone `ap run` sandbox
    #[command(
        long_about = "Request cancellation only for a standalone `ap run` command.\n\nUse `ap sandbox SANDBOX_ID` to check final status and output."
    )]
    Cancel {
        /// Sandbox ID to cancel
        #[arg(value_name = "SANDBOX_ID")]
        sandbox_id: String,
    },

    /// Trust a `.agent-plane` file in the current directory or target path
    Trust {
        /// Optional path to a directory or `.agent-plane` file
        #[arg(value_name = "PATH")]
        path: Option<PathBuf>,
    },

    /// Manage inference routes (add, list)
    Route {
        #[command(subcommand)]
        command: RouteSubcommand,
    },

    /// List active inference routes (alias for `ap route list`)
    #[command(hide = true)]
    Routes,

    /// Manage credentials (add, login, plan, list)
    Credential {
        #[command(subcommand)]
        command: CredentialSubcommand,
    },

    /// List configured credentials (alias for `ap credential list`)
    #[command(hide = true)]
    Credentials,

    /// Enroll and list compute surfaces (local KVM, Nomad, Kubernetes, or elastic cloud plugins)
    Surface {
        #[command(subcommand)]
        command: SurfaceSubcommand,
    },

    /// List enrolled compute surfaces (alias for `ap surface list`)
    #[command(hide = true)]
    Surfaces,

    /// Validate and check template catalogs
    Catalog {
        #[command(subcommand)]
        command: CatalogSubcommand,
    },

    /// Preview resolved models for a template
    Models {
        #[command(subcommand)]
        command: ModelsSubcommand,
    },

    /// Review and approve/reject catalog proposals
    Proposals {
        #[command(subcommand)]
        command: ProposalsSubcommand,
    },

    /// Check local catalog, credentials, and MCP health
    Doctor(DoctorArgs),

    /// Initialize a local single-machine Agent Plane
    Init(InitArgs),

    /// Install an Agent Plane appliance (existing Nomad or runtime-only worker)
    #[command(
        after_help = "Notes:\n  Home defaults to $HOME/.agent-plane-appliance and must be private (0700).\n  `--nomad CONFIG_JSON` installs on a trusted Linux Nomad client with KVM access and raw_exec.\n  `--runtime-only` installs a dedicated compute worker that waits for enrollment and never starts a Nomad agent.\n  Use `ap init` for a local single-machine setup."
    )]
    Install(InstallArgs),

    /// Deploy a release bundle to an appliance
    #[command(
        after_help = "Notes:\n  Executes a trusted local bundle containing ap-runtime, dispatcher.tar, broker.tar, and provisioner.tar.\n  Include sandbox.tar for registry-independent sandbox boot, inference.json + model.tar for brokered inference, and preview.tar + preview.json for previews.\n  `--worker SSH_CONFIG_JSON` selects a dedicated ap installation over SSH with pinned host keys.\n  `--provider-keys-stdin` reads a JSON array of {url,model,api_key} records from stdin (requires --worker)."
    )]
    Deploy(DeployArgs),

    /// Upgrade daemon services or a Nomad appliance role
    #[command(
        after_help = "Forms:\n  ap upgrade [--bundle DIRECTORY | --manifest JSON] [--service NAME] [--timeout-ms MS]\n  ap upgrade SERVICE --bundle DIRECTORY\n\nUpgrade harnesses on a stopped compute host with a matching boot/ap-harness-guest and all installed images under BUNDLE/harnesses/."
    )]
    Upgrade(UpgradeArgs),

    /// Start appliance or daemon services
    Start,

    /// Show appliance or daemon status
    Status,

    /// Stop appliance or daemon services
    Stop,

    /// Generate shell completions (bash, zsh, fish, elvish, powershell)
    Completions {
        /// Target shell
        #[arg(value_enum)]
        shell: Shell,
    },

    /// Run the single-machine supervisor daemon
    #[command(hide = true)]
    Daemon,

    /// Enroll a runtime-only worker node
    #[command(hide = true)]
    Worker {
        #[arg(long, value_name = "DIRECTORY")]
        bundle: PathBuf,
    },

    /// Evaluate a Starlark policy module
    #[command(hide = true)]
    Policy {
        #[command(subcommand)]
        command: PolicySubcommand,
    },
}

#[derive(Args, Debug)]
pub struct HarnessLaunchArgs {
    /// Optional owner/repo, --continue, or harness flags (use `--` to forward `--help`)
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, value_name = "ARGS")]
    pub args: Vec<String>,
}

#[derive(Args, Debug)]
pub struct SessionsArgs {
    /// Output sessions as JSON
    #[arg(long)]
    pub json: bool,

    #[command(subcommand)]
    pub subcommand: Option<SessionsSubcommand>,
}

#[derive(Subcommand, Debug)]
pub enum SessionsSubcommand {
    /// List sessions
    List {
        /// Output sessions as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show session metadata and status
    Inspect(InspectArgs),
    /// Read, export, or share a session's transcript
    Transcript(TranscriptArgs),

    /// Share a session transcript via GitHub Gist and print a viewer link
    Share(ShareArgs),
    /// Send a prompt to a running session
    Prompt(PromptArgs),
    /// End a session
    End(EndArgs),
}

#[derive(Args, Debug)]
pub struct NewSessionArgs {
    /// Optional shorthand harness (e.g., `ap new claude [owner/repo]`)
    #[arg(
        value_name = "HARNESS",
        conflicts_with_all = ["github", "harness", "defer"]
    )]
    pub shorthand_harness: Option<String>,

    /// Additional shorthand arguments (optional owner/repo, --continue, or -- ARGS...)
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        requires = "shorthand_harness",
        value_name = "ARGS"
    )]
    pub shorthand_args: Vec<String>,

    /// GitHub repository (owner/repo)
    #[arg(long, value_name = "OWNER/REPO")]
    pub github: Option<String>,

    /// Harness to run
    #[arg(long, value_enum, value_name = "HARNESS")]
    pub harness: Option<crate::hosted::Harness>,

    /// Session interface (tui, rpc, stream-json)
    #[arg(long, default_value = "tui", value_name = "INTERFACE")]
    pub interface: String,

    /// Record a local structured session intent and print JSON without launching
    #[arg(long)]
    pub defer: bool,
}

#[derive(Args, Debug)]
pub struct ResumeArgs {
    /// Session ID to resume (omit to pick interactively on a terminal)
    #[arg(value_name = "SESSION_ID")]
    pub session_id: Option<String>,

    /// Interface mode (rpc, stream-json)
    #[arg(long, value_name = "INTERFACE")]
    pub interface: Option<String>,

    /// Tail JSONL RPC stream from the first retained record boundary (requires --interface rpc)
    #[arg(long)]
    pub tail: bool,

    /// Forget an expired local harness submission without ending the remote session
    #[arg(long)]
    pub abandon: bool,
}

#[derive(Args, Debug)]
pub struct InspectArgs {
    /// Session ID
    #[arg(value_name = "SESSION_ID")]
    pub session_id: String,

    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct TranscriptArgs {
    /// Session ID
    #[arg(value_name = "SESSION_ID")]
    pub session_id: String,

    /// Output as JSON
    #[arg(long)]
    pub json: bool,

    /// Export canonical single-file agent-plane.transcript.v1 JSON
    #[arg(long)]
    pub export: bool,

    /// Write exported transcript JSON to a file (implies --export)
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    pub output: Option<PathBuf>,

    /// Publish single-file transcript to a GitHub Gist and print viewer URL
    #[arg(long)]
    pub share: bool,

    /// Override transcript viewer base URL (default: AP_TRANSCRIPT_VIEWER_URL or https://transcripts.speedshop.co)
    #[arg(long, value_name = "URL")]
    pub viewer: Option<String>,

    /// Create a public GitHub Gist instead of a secret gist (only with --share)
    #[arg(long)]
    pub public: bool,
}

#[derive(Args, Debug)]
pub struct ShareArgs {
    /// Session ID
    #[arg(value_name = "SESSION_ID")]
    pub session_id: String,

    /// Override transcript viewer base URL (default: AP_TRANSCRIPT_VIEWER_URL or https://transcripts.speedshop.co)
    #[arg(long, value_name = "URL")]
    pub viewer: Option<String>,

    /// Create a public GitHub Gist instead of a secret gist
    #[arg(long)]
    pub public: bool,

    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct PromptArgs {
    /// Session ID
    #[arg(value_name = "SESSION_ID")]
    pub session_id: String,

    /// Prompt text (or pass --stdin)
    #[arg(value_name = "TEXT")]
    pub text: Option<String>,

    /// Read prompt text from stdin
    #[arg(long)]
    pub stdin: bool,

    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct EndArgs {
    /// Session ID
    #[arg(value_name = "SESSION_ID")]
    pub session_id: String,

    /// Optional reason for ending the session
    #[arg(long, value_name = "TEXT")]
    pub reason: Option<String>,

    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand, Debug)]
pub enum WorkspaceSubcommand {
    /// List recorded workspace placements
    List,
    /// Recover a pending workspace launch
    Recover,
    /// Abandon a pending workspace launch
    Abandon,
    /// Start a workspace for a GitHub repository
    Start {
        /// GitHub repository (owner/repo)
        #[arg(long, value_name = "OWNER/REPO")]
        github: String,
    },
    /// Wake a suspended workspace
    Wake {
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
        #[arg(value_name = "SANDBOX_ID")]
        sandbox_id: String,
    },
    /// Suspend a running workspace
    Suspend {
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
        #[arg(value_name = "SANDBOX_ID")]
        sandbox_id: String,
    },
    /// Archive a suspended workspace (deletes the suspended disk)
    Archive {
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
        #[arg(value_name = "SANDBOX_ID")]
        sandbox_id: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum PreviewSubcommand {
    /// Start a preview tunnel for a sandbox port
    Start {
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
        #[arg(value_name = "SANDBOX_ID")]
        sandbox_id: String,
        #[arg(value_name = "PORT")]
        port: u16,
    },
    /// List recorded preview grants for a sandbox
    List {
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
        #[arg(value_name = "SANDBOX_ID")]
        sandbox_id: String,
    },
    /// Revoke an active preview grant
    Revoke {
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
        #[arg(value_name = "PREVIEW_ID")]
        preview_id: String,
    },
    /// Sign a preview login challenge
    #[command(hide = true)]
    Login {
        #[arg(value_name = "PREVIEW_ID")]
        preview_id: String,
        #[arg(value_name = "CHALLENGE")]
        challenge: String,
    },
}

#[derive(Args, Debug)]
pub struct RunArgs {
    /// GitHub repository (owner/repo)
    #[arg(long, value_name = "OWNER/REPO")]
    pub github: String,

    /// Shell command to run (after `--`)
    #[arg(last = true, required = true, value_name = "COMMAND")]
    pub command: String,
}

#[derive(Subcommand, Debug)]
pub enum RouteSubcommand {
    /// List active inference routes
    List,
    /// Add an API-key or subscription inference route
    #[command(
        after_help = "Options:\n  --api-key --stdin                Add an API-key route (secret read from stdin)\n  --subscription                   Add a subscription route\n  --provider <PROVIDER>            Provider identifier (defaults to NAME)\n  --policy <POLICY[,...]>          Inference policy name(s)\n  --priority <N>                   Route priority (non-negative integer)\n  --allowed-harnesses <CSV>        Allowed harnesses (subscription routes only)"
    )]
    Add {
        /// Route slug name
        #[arg(value_name = "NAME")]
        name: String,

        /// Remaining route add options
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, value_name = "OPTIONS")]
        rest: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum CredentialSubcommand {
    /// List configured credentials
    List,
    /// Add a static-token credential (secret read from stdin via --stdin)
    #[command(
        after_help = "Options:\n  --capability <CAP>               Capability name (required)\n  --repo <owner/repo>              Scope credential to a GitHub repository\n  --stdin                          Read credential secret from stdin (required)"
    )]
    Add {
        /// Credential slug name
        #[arg(value_name = "NAME")]
        name: String,

        /// Remaining credential add options
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, value_name = "OPTIONS")]
        rest: Vec<String>,
    },
    /// Print the minimal credential plan for a template
    #[command(
        after_help = "Options:\n  --catalog <DIR>                  Catalog directory path\n  --broker-url <URL>               Access broker URL\n  --broker-token <TOKEN>           Access broker bearer token\n  --format <json|yaml>             Output format (default: json)"
    )]
    Plan {
        /// Template name or path
        #[arg(value_name = "TEMPLATE")]
        template: String,

        /// Remaining plan options
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, value_name = "OPTIONS")]
        rest: Vec<String>,
    },
    /// Log in to an OAuth/MCP or AWS SSO credential
    #[command(
        after_help = "Options:\n  --compartment <COMP>             Compartment name (required)\n  --mcp-url <URL>                  MCP server URL for OAuth login\n  --service <SVC>                  Service identifier\n  --scope <SCOPE>                  OAuth scope\n  --aws-sso                        Use AWS SSO device authorization flow\n  --start-url <URL>                AWS SSO start URL\n  --account-id <ID>                AWS account ID\n  --role <ROLE>                    AWS IAM role name\n  --region <REGION>                AWS region\n  --broker-url <URL>               Access broker URL\n  --broker-token-file <PATH>       Broker bearer token file\n  --no-browser                     Do not open the browser automatically"
    )]
    Login {
        /// Credential name
        #[arg(value_name = "NAME")]
        name: String,

        /// Remaining login options
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, value_name = "OPTIONS")]
        rest: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum CatalogSubcommand {
    /// Validate catalog YAML files and templates
    Validate {
        /// Catalog directory (defaults to `.`)
        #[arg(value_name = "DIR")]
        dir: Option<PathBuf>,
    },
    /// Check catalog policies and rules
    Check {
        /// Catalog directory path
        #[arg(long, value_name = "DIR")]
        catalog: Option<PathBuf>,

        /// Optional positional catalog directory path
        #[arg(value_name = "DIR")]
        dir: Option<PathBuf>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ModelsSubcommand {
    /// Preview resolved models for a template
    Preview {
        /// Template name
        #[arg(value_name = "TEMPLATE")]
        template: String,

        /// Explain model resolution decisions
        #[arg(long)]
        explain: bool,

        /// Output as JSON
        #[arg(long)]
        json: bool,

        /// Filter to a specific harness
        #[arg(long, value_name = "NAME")]
        harness: Option<String>,

        /// Override project name
        #[arg(long, value_name = "NAME")]
        project: Option<String>,

        /// Override repository (owner/repo)
        #[arg(long, value_name = "OWNER/REPO")]
        repository: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum ProposalsSubcommand {
    /// List catalog proposals
    List {
        /// Filter by status (pending, applied, rejected)
        #[arg(long, value_name = "STATUS")]
        status: Option<String>,
    },
    /// Approve a catalog proposal
    Approve {
        /// Proposal ID
        #[arg(value_name = "PROPOSAL_ID")]
        proposal_id: String,
    },
    /// Reject a catalog proposal
    Reject {
        /// Proposal ID
        #[arg(value_name = "PROPOSAL_ID")]
        proposal_id: String,
    },
}

#[derive(Args, Debug)]
pub struct DoctorArgs {
    /// Catalog directory to validate
    #[arg(long, value_name = "DIR")]
    pub catalog: Option<PathBuf>,

    /// Live MCP server URL to probe
    #[arg(long, value_name = "URL")]
    pub mcp_url: Option<String>,

    /// Bearer token for MCP server probe
    #[arg(long, value_name = "TOKEN")]
    pub mcp_token: Option<String>,

    /// Access broker URL to check credentials against
    #[arg(long, value_name = "URL")]
    pub broker_url: Option<String>,

    /// Bearer token for access broker
    #[arg(long, value_name = "TOKEN")]
    pub broker_token: Option<String>,

    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct InitArgs {
    /// Local bundle directory to populate the daemon manifest
    #[arg(long, value_name = "DIRECTORY")]
    pub bundle: Option<PathBuf>,

    /// Skip downloading release artifacts
    #[arg(long)]
    pub skip_download: bool,

    /// Skip registering the launchd/systemd service
    #[arg(long)]
    pub no_register: bool,

    /// Private network, tailnet, or loopback IP to bind client and operator listeners (never 0.0.0.0)
    #[arg(long, value_name = "IP")]
    pub bind: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum SurfaceSubcommand {
    /// Enroll a compute surface uniformly via stdin credentials
    Add(Box<SurfaceAddArgs>),
    /// List enrolled compute surfaces without printing credentials
    List,
    /// Verify an external JSON-RPC compute surface plugin against the v1 contract
    Verify(SurfaceVerifyArgs),
}

#[derive(Args, Debug)]
pub struct SurfaceVerifyArgs {
    /// Path to the compute surface plugin executable
    #[arg(value_name = "PLUGIN")]
    pub plugin: PathBuf,

    /// Synthetic surface identifier passed via AP_SURFACE_ID and params.surface_id
    #[arg(long, default_value = "verify-surface", value_name = "SURFACE")]
    pub surface_id: String,

    /// Expected SHA-256 hex digest of the plugin binary
    #[arg(long, value_name = "HEX")]
    pub sha256: Option<String>,

    /// Also run live lifecycle checks for operations advertised by surface.capabilities
    #[arg(long)]
    pub live: bool,

    /// Output conformance report as JSON
    #[arg(long)]
    pub json: bool,

    /// Per-RPC timeout in seconds
    #[arg(long, default_value_t = 30, value_name = "SECONDS")]
    pub timeout_secs: u64,
}

#[derive(Args, Debug)]
pub struct SurfaceAddArgs {
    /// Compute surface identifier (e.g. kvm-homelab, nomad-prod, k8s-gpu, modal-us, fly-iad, daytona-cloud)
    #[arg(value_name = "SURFACE")]
    pub surface: String,

    /// Read host or provider credentials from stdin (required)
    #[arg(long)]
    pub stdin: bool,

    /// Compute surface kind (local, nomad, kubernetes, elastic, plugin)
    #[arg(long, value_name = "KIND")]
    pub kind: Option<String>,

    /// Compute surface provider (e.g. kvm, nomad, kubernetes, modal, fly, daytona)
    #[arg(long, value_name = "PROVIDER")]
    pub provider: Option<String>,

    /// Placement tier (owned or elastic)
    #[arg(long, value_name = "TIER")]
    pub tier: Option<String>,

    /// Target OS (default: linux)
    #[arg(long, value_name = "OS")]
    pub os: Option<String>,

    /// Target architecture (default: amd64)
    #[arg(long, value_name = "ARCH")]
    pub arch: Option<String>,

    /// Supported sandbox runtimes (repeatable or comma-separated)
    #[arg(long = "runtime", value_name = "RUNTIME")]
    pub runtimes: Vec<String>,

    /// Advertised static features (repeatable or comma-separated, e.g. gpu,xcode)
    #[arg(long = "feature", value_name = "FEATURE")]
    pub features: Vec<String>,

    /// Advertised optional contract operations (repeatable or comma-separated)
    #[arg(long = "optional-op", value_name = "OP")]
    pub optional_operations: Vec<String>,

    /// Path to an external JSON-RPC compute surface plugin executable to install
    #[arg(long, value_name = "PATH")]
    pub plugin_source: Option<PathBuf>,

    /// Expected SHA-256 hex digest of the external plugin binary (required with --plugin-source)
    #[arg(long, value_name = "HEX")]
    pub plugin_sha256: Option<String>,
}

#[derive(Args, Debug)]
pub struct InstallArgs {
    /// Install on an existing Linux Nomad client using CONFIG_JSON
    #[arg(long, value_name = "CONFIG_JSON", conflicts_with = "runtime_only")]
    pub nomad: Option<PathBuf>,

    /// Install as a dedicated runtime-only compute worker
    #[arg(long, conflicts_with = "nomad")]
    pub runtime_only: bool,
}

#[derive(Args, Debug)]
pub struct DeployArgs {
    /// Local release bundle directory
    #[arg(long, value_name = "DIRECTORY")]
    pub bundle: PathBuf,

    /// Target GitHub repository (owner/repo)
    #[arg(long, value_name = "OWNER/REPO")]
    pub github: String,

    /// Remote worker SSH config JSON
    #[arg(long, value_name = "SSH_CONFIG_JSON")]
    pub worker: Option<PathBuf>,

    /// Read provider API keys JSON array from stdin
    #[arg(long)]
    pub provider_keys_stdin: bool,
}

#[derive(Args, Debug)]
pub struct UpgradeArgs {
    /// Nomad appliance service role to upgrade (e.g. broker, dispatcher, harnesses)
    #[arg(value_name = "SERVICE")]
    pub role: Option<String>,

    /// Local release bundle directory
    #[arg(long, value_name = "DIRECTORY")]
    pub bundle: Option<PathBuf>,

    /// Upgrade manifest JSON file
    #[arg(long, value_name = "JSON")]
    pub manifest: Option<PathBuf>,

    /// Target single daemon service name
    #[arg(long, value_name = "NAME")]
    pub service: Option<String>,

    /// Healthcheck timeout in milliseconds
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,
}

#[derive(Subcommand, Debug)]
pub enum PolicySubcommand {
    /// Evaluate a Starlark policy module from stdin
    EvalStarlark,
}

pub fn print_completions(shell: Shell) {
    let mut cmd = Cli::command();
    clap_complete::generate(shell, &mut cmd, "ap", &mut std::io::stdout());
}

pub fn exit_usage_error(subcommand: Option<&str>, message: &str) -> ! {
    let mut cmd = Cli::command();
    cmd.build();
    let err = if let Some(target) = subcommand.and_then(|name| cmd.find_subcommand_mut(name)) {
        target.error(clap::error::ErrorKind::InvalidValue, message)
    } else {
        cmd.error(clap::error::ErrorKind::InvalidValue, message)
    };
    let _ = err.print();
    std::process::exit(1);
}
