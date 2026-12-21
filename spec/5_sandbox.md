# Sandbox

A sandbox is an isolated runtime holding a workspace, where untrusted commands execute. Everything in it is hostile, including the repositories, their dependencies, and whatever the agent or command installs.

Every sandbox belongs to a project, and optionally to a session.

A command finishing and a sandbox ending are separate events. A launch can request cleanup when a command exits, or keep the workspace for later commands within its authorized lifetime. A session may use several sandboxes, for example to edit code and run tests in parallel, each with its own sandbox identity and lease. An API client may launch an app directly in a project without a session.

Every sandbox in a project starts from that project's newest [snapshot](3_provisioner.md#snapshots) for its sandbox runtime (or from a sealed prepared base when no snapshot exists), so dependencies and builds are already in its workspace. Hosted sessions authorized for workspace tools may also launch with a deferred workspace—starting inference before any sandbox exists and waiting for on-demand placement on the first workspace tool call—while sessions without workspace authority receive no workspace tools.

Workspace handoff between sandboxes happens only via Git: an additional sandbox checks out a repository ref through its git sandbox grant rather than mounting or copying another sandbox's filesystem. To run a sandbox against uncommitted edits without polluting upstream remotes or requiring upstream push grants, a session may snapshot its current workspace as a detached Git tree pushed to a plane-internal ephemeral Git store scoped to that session (explicitly or automatically when `create_sandbox` omits `ref`).

The sandbox runtime determines its OS access and isolation level. Every runtime keeps a sandbox out of other sandboxes' filesystems and processes (including other sandboxes belonging to the same session), out of every harness host, and out of the compute surface's own files and credentials. By default, a sandbox has no direct outbound network access so only explicitly granted brokered endpoints remain reachable; a template may opt in via `grants.sandbox.granted.network` (`none`, `public`, a list of public hosts/wildcards, or `{public, private, deny}`).

## Sandbox endpoint

Every sandbox—whether a session's default interactive workspace or an additional one-shot sandbox—is managed and used through the [provisioner's sandbox compute tools](3_provisioner.md#sandbox-compute-tools) reached via the MCP gateway and authorized by the access broker under the session's compute grant.

Under the hood, a running sandbox is reached only through its authenticated sandbox endpoint, which runs a command, reads a file, or writes a file in the workspace, and returns the result. It accepts calls only from its session's identity (or broker-authorized sandbox capability token). A sandbox cannot call the harness, the dispatcher, or the gateways, and it cannot read the harness's context.

Authenticated operator clients reach a session's running sandbox directly through the MCP gateway's sandbox compute tools (`read_file`, `write_file`, and `exec`) with a broker-issued operator token, rather than through client-specific workspace or Git routes in the dispatcher.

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

## Preview tunnels

An operator can expose a port running inside a sandbox through an authenticated preview tunnel (`ap preview start`, `ap preview list`, `ap preview revoke`).

The preview gateway terminates browser connections over a reverse mTLS HTTP/2 tunnel from the sandbox's compute host, requires an operator-signed Ed25519 challenge-response login (`ap preview login`) before setting a browser session cookie, enforces periodic broker liveness pulses, and stops forwarding immediately on revocation or sandbox exit.

Because preview URLs serve untrusted sandbox content, the preview gateway runs on loopback on a single machine or behind an operator-managed HTTPS reverse proxy on a dedicated wildcard domain (for example `*.preview.example.com`)—never on the same root domain or origin as the access broker's operator interface or the dispatcher. Revoking an operator, a device, or a preview tunnel stops forwarding and invalidates active preview browser sessions within one minute.
