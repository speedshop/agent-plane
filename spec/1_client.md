# Client

A client starts, watches and steers sessions. It owns no session state and talks only to the dispatcher. It is only a view.

Each client signs in as one operator. A client acts with its operator's authority until its sign-in expires or is revoked. Revoking an operator or a device makes the dispatcher end every session it started, closing all session and sandbox identities within one minute and opening no new ones.

Operators are trusted members of one tenant with no inter-operator privacy or per-operator compartment ACLs: every operator can list, watch, co-steer, and fork any session, view any preview, launch in any compartment or project, and approve any pending access request. Normal client operations and launches never require a hardware authenticator touch per action; clients authenticate silently as an operator through the access broker's private operator ingress (local `0600` Unix socket or `localhost` cookie on a laptop, private-network/edge identity such as Tailscale `WhoIs` or a trusted proxy header plus optional `HttpOnly` browser cookie on a cluster, or an enrolled revocable key for CLI and API clients).

A person decides access requests through the [access broker's configured approval provider](6_capabilities.md#access-requests), never inside a client's UI; a client may surface the approval URL to the operator.

## Kinds

| Kind | Gets | Examples |
|---|---|---|
| Terminal | The full TUI of a hosted harness, in a named pane, through the dispatcher's tunnel. | `ap`, Herdr, tmux |
| GUI | Structured events, from each harness's harness adapter. | T3 Code, BB, Paseo |
| API | The session API, with no person at the keyboard. | A scheduler, a CI job, a Fabro workflow, a chat bot |

An API client acts for the operator it signs in as, so a session it starts records that operator as who started it. Starting sessions on a schedule or an event, chaining them, and acting on their results is the API client's job, not the plane's.

## Support

The session API is the contract. Clients will almost always use only part of it, and we support many at once:

- A harness is supported when it has a harness adapter. Only a supported harness can run a session.
- Every kind of client can start, list, inspect and end sessions, and read transcripts.
- Only terminal clients attach to a hosted harness's pane. Only GUI clients get structured events. Only GUI clients get notifications.

Some clients may only access a single project. Where possible, we expose multiple projects to a client in their native format. A client needs no list of projects: it can start a session by naming a repository, and the dispatcher [finds or creates its project](2_dispatcher.md#launching-by-repository).

## Terminal client ergonomics

An operator starts a hosted session from their terminal with `ap <harness>` (such as `ap claude` or `ap pi`) with zero required flags, attaching directly to its pane.

Inside a git checkout, `ap <harness>` infers the repository from `git remote`, submits a signed launch to the dispatcher, resolves the project and default template via project rules, and attaches or omits a sandbox automatically based on the resolved template. When the local git checkout has uncommitted changes or an unpushed branch, `ap <harness>` snapshots the local working tree into the session's plane-internal ephemeral scratch Git store and starts the sandbox on that ref without mounting the host filesystem.

`ap <harness>` forwards prompts, native flags, and `--continue` (to resume the last session for that project), preserving stdin, stdout, stderr, and exit status so operators can trivially alias or wrap `ap <harness>` in their own shell.

Outside a git checkout, `ap <harness>` launches a session bound to the declared `scratch` project and compartment, and `ap <harness> owner/repo` targets a repository directly without requiring `--github`.

### Local `.agent-plane` defaults

`ap` reads a trusted `.agent-plane` file in `$PWD` or an ancestor directory for default launch hints (`plane`, `project`, `template`, `harness`, `model`), enabling bare `ap` in a directory.

`plane` resolves only against named planes pre-registered in the operator's local config. `ap` refuses any untrusted or modified `.agent-plane` file until the operator explicitly runs `ap trust`, and never allows `.agent-plane` to specify an arbitrary dispatcher URL, execute host commands, or widen grants beyond the template catalog.

## GUI clients

A GUI client (such as T3 Code, BB, or Paseo) connects to the dispatcher through the session API to launch, stream, cancel, and resume hosted sessions across all supported harnesses (`pi`, `claude`, `codex`, `agy`).

- **Streaming, cancellation, and resume:** Invocations stream incremental assistant text, tool calls, tool results, and thread title updates from the harness adapter; stopping an invocation cancels it cleanly without breaking the session; reconnecting or sending a follow-up to a suspended session reattaches to the existing session, opens fresh identities in the access broker, and wakes the harness and sandbox transparently.
- **Attachments and usage:** Image attachments are forwarded to the harness and model gateway, and per-session token and cost usage is readable from the dispatcher.
- **In-place cross-harness handoff:** Handing off a session from one harness to another stops the previous harness, closes its session identity (refused within one minute), validates `allowed_harnesses` and the project's inference policy for the target harness, opens a fresh session identity on the same session, and attaches the new harness (seeded with handoff context) to the same session's existing sandbox endpoint—preserving uncommitted workspace state without ever mounting a sandbox disk across sessions.
- **Context forking:** Forking a session starts a new session in the same compartment seeded with the forked context, with an isolated sandbox and transcript and zero inherited grants or temporary approvals.
- **Up-front model validation:** The dispatcher validates `(harness, model, thinking_level)` up front and rejects invalid combinations cleanly without leaving a session stuck in a failed state.
- **Operator sandbox capability API:** An authenticated operator client obtains a broker-issued operator token and invokes a session's running sandbox compute tools (`read_file`, `write_file`, and `exec`) directly through the MCP gateway—using the dispatcher only for session lookup and lifecycle—executing strictly inside the sandbox under its existing brokered grants with bounded output and timeouts while keeping all source code, Git/PR/checkpoint semantics, and credentials off the client host.
- **Client-agnostic MCP relay:** When an attached client exposes UI or client-side tools over MCP, the dispatcher relays both `tools/list` and `tools/call` between the hosted harness and that client over the session's event stream without hardcoding any client-specific tool names or schemas; when no client with MCP tools is attached, `tools/list` returns an empty list and `tools/call` fails cleanly.
