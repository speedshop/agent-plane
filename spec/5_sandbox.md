# Sandbox

A sandbox is an isolated runtime holding a workspace, where untrusted commands execute. Everything in it is hostile, including the repositories, their dependencies, and whatever the agent or command installs.

Every sandbox belongs to a project, and optionally to a session.

A command finishing and a sandbox ending are separate events. A launch can request cleanup when a command exits, or keep the workspace for later commands within its authorized lifetime. A session may use several sandboxes, for example to edit code and run tests in parallel, each with its own sandbox identity and lease. An API client may launch an app directly in a project without a session.

Every sandbox in a project starts from that project's newest [snapshot](3_provisioner.md#snapshots) for its sandbox runtime (or from a sealed prepared base when no snapshot exists), so dependencies and builds are already in its workspace. Hosted sessions authorized for workspace tools may also launch with a deferred workspace—starting inference before any sandbox exists and waiting for on-demand placement on the first workspace tool call—while sessions without workspace authority receive no workspace tools.

Workspace handoff between sandboxes happens only via Git: an additional sandbox checks out a repository ref through its git sandbox grant rather than mounting or copying another sandbox's filesystem. To run a sandbox against uncommitted edits without polluting upstream remotes or requiring upstream push grants, a session may snapshot its current workspace as a detached Git tree pushed to a plane-internal ephemeral Git store scoped to that session (explicitly or automatically when `create_sandbox` omits `ref`).

The sandbox runtime determines its OS access and isolation level. Every runtime keeps a sandbox out of other sandboxes' filesystems and processes (including other sandboxes belonging to the same session), out of every harness host, and out of the compute surface's own files and credentials. A template can disable a sandbox's direct outbound network access so only explicitly granted brokered endpoints remain reachable.

## Sandbox API and sandbox endpoint

Every sandbox—whether a session's default interactive workspace or an additional one-shot sandbox—is managed and used through the single sandbox capability API reached via the MCP gateway and authorized by the access broker under the session's compute grant:

- **Lifecycle:** `create_sandbox` (accepting `command`, `ref`, optional `name`, `features`, `resources`, `priority`, `artifacts`, `supersede_key`, and `wait_seconds` to return inline if fast), `list_sandboxes`, and `cancel_sandbox` (or `destroy_sandbox`). If `supersede_key` is set, creating a sandbox cancels any older queued or running sandbox in the same session with that key.
- **Interaction and observation:** `exec`, `read_file`, and `write_file` (on interactive sandboxes; bound by the harness adapter to native workspace tools for the session's default sandbox), `wait_sandbox` (blocks until one or more sandboxes reach a terminal state so agents never poll), `sandbox_logs` (reads live or completed output, with optional `until` pattern matching), and `read_sandbox_artifact`.

Under the hood, a running sandbox is reached only through its authenticated sandbox endpoint, which runs a command, reads a file, or writes a file in the workspace, and returns the result. It accepts calls only from its session's identity (or broker-authorized sandbox capability token). A sandbox cannot call the harness, the dispatcher, or the gateways, and it cannot read the harness's context.

## Artifact return

A `create_sandbox` call may declare `artifacts` (a list of path globs such as `tmp/screenshots/**` or `junit.xml`). Right before the provisioner tears down a sandbox—whether its command passed or failed—it copies matching files (within an operator-configured size cap) into durable plane storage keyed by sandbox ID and records their manifest on the sandbox result. The harness inspects captured files through `read_sandbox_artifact`, treating them as untrusted data without ever mounting or sharing filesystems between sandboxes.

## Sandbox identity

Each sandbox has its own identity, apart from any session's. It holds only the grants the template marks as sandbox grants (or a narrower subset for an additional or standalone sandbox), for what must happen inside the sandbox:

- the git remote, for the sandbox's repositories
- upstream APIs that tools in the sandbox call themselves, such as the GitHub API for `gh`, through a stand-in backed by a repo-scoped or dynamically minted credential
- dynamic secrets that tools in the sandbox use directly, such as a database login for a test suite

An app running without a session uses these same sandbox grants. It receives no session identity or session grants. A sandbox identity files no access requests and reaches neither gateway.

The sandbox is disposable. A sandbox may be suspended (stopped with its workspace disk preserved on the compute surface and no live identity) and woken on demand; its workspace is deleted when the sandbox is archived or ends. Unpushed workspace changes are lost with it unless pushed through its git grant or captured as declared artifacts, and the transcript or the command output reported to the dispatcher says what happened in it.

## Commit identity

A project or project rule may declare `git_author` (`Name <email>`). When present, the runtime configures Git inside the sandbox with that author identity, splits the committer identity to the compartment's configured GitHub App committer when one is present, and leaves Git unconfigured when neither the project nor its matching rule declares `git_author`.

When a workspace belongs to a session with a known harness and model, the runtime installs a Git `prepare-commit-msg` hook that appends a `Co-authored-by:` trailer corresponding to that model and harness unless the commit message already attributes that provider.

## Preview tunnels

An operator can expose a port running inside a sandbox through an authenticated preview tunnel (`ap preview start`, `ap preview list`, `ap preview revoke`).

The preview gateway terminates browser connections over a reverse mTLS HTTP/2 tunnel from the sandbox's compute host, requires an operator-signed Ed25519 challenge-response login (`ap preview login`) before setting a browser session cookie, enforces periodic broker liveness pulses, and stops forwarding immediately on revocation or sandbox exit.
