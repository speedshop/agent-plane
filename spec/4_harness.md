# Harness

The harness is the session's head: the agent loop that sends the model its context, reads the reply, and calls tools. It is trusted code, the release of a supported harness such as Pi, Claude Code, Codex, or agy, and it runs outside the sandbox on a harness host. What the agent writes is not trusted; the harness carries it out only as tool calls.

## Where it runs

Every harness is hosted: the provisioner places it on a harness host the plane runs, on a compute surface the template allows and outside every sandbox's VM. A terminal client attaches to its named pane through the dispatcher's tunnel, and it outlives any client connection.

A harness host runs harnesses and nothing a session asks it to run. It holds no repository checkout, never mounts a host or container control socket (such as a Docker socket) or infrastructure credentials into a harness, and no command the agent chooses runs on it.

## Tools

The harness uses its session identity for inference. Sandbox and MCP tools are optional and independent. Without a sandbox grant the adapter omits shell and workspace tools; it never falls back to local execution. Without a toolkit it exposes no MCP tools.

- **The MCP gateway,** for every tool under the session's grants—including the [provisioner's sandbox compute tools](3_provisioner.md#sandbox-compute-tools), upstream MCP toolkits, web search, scheduling, and [`propose_catalog_change`](6_capabilities.md#catalog-change-proposals). A harness has no local filesystem or shell tool; a harness adapter may optionally alias default-sandbox MCP calls to native tool names as a per-harness ergonomic layer, or expose the MCP tools directly.
- **The model gateway,** for inference.

### Native built-in tool policy

Harnesses ship with built-in tools that fall into two classes, governed by the host-isolation boundary:

- **Host- and network-touching built-ins (always disabled):** local shell, filesystem, git, web fetch/search, local plugins, and unmanaged host slash commands are always disabled in every harness launcher. Those capabilities are provided exclusively through the sandbox MCP bridge (whose first workspace call transparently starts a deferred default sandbox) or the MCP gateway.
- **Pure in-session UX/state built-ins (allowlisted and normalized):** in-memory tools that never touch the harness host's filesystem, shell, or network—such as live step checklists (`TodoWrite` in Claude Code, `update_steps` in agy, `update_plan` in Codex)—are explicitly allowlisted per harness where safe, normalized by the harness adapter or client bridge into one event shape, and backfilled by the harness extension (such as `update_steps` in Pi) for harnesses that lack one.

The harness never hands its identity to the sandbox, and nothing the sandbox returns can change which identity the harness acts as.

## Contract and harness adapter protocol

The terminal pane is the lowest-common-denominator harness contract for terminal clients, while the **harness adapter** provides the single structured event protocol that the dispatcher and GUI clients consume.

A pane does not report state. A state hook does. Each supported harness has a small hook that tells the dispatcher when an invocation transitions between `running`, `needs input`, `needs approval`, `finished`, and `failed`.

The pane is disposable. The transcript is the source of truth. The harness saves it outside its harness host.

A harness adapter turns a template into that harness's config layout: read-only configuration files (such as `AGENTS.md`, skills, and harness extensions) mounted inside the harness's confinement boundary, mapped into that harness's native layout, and its enabled tools pointed at their endpoints. Every harness adapter normalizes its harness's native output (such as Pi `rpc`, Claude Code `stream-json`, Codex, and agy) into the single structured event protocol before events reach the dispatcher:

- **Uniform events:** assistant text deltas, tool calls, tool results, invocation completion, state hooks, and errors use one schema across all harnesses, so neither the dispatcher nor GUI clients carry harness-specific stream parsers.
- **Meta-tool unwrapping:** when a harness wraps MCP calls in a meta-tool (such as `call_mcp_tool`), its harness adapter unwraps local sandbox tools (`bash`, `read`, `write`, `edit`) and attached client MCP tools into bare tool names and arguments on both `tool_call` and `tool_result` events, while preserving toolkit grouping for external MCP gateway tools.
- **Uniform diffs and tool call identity:** `write` and `edit` `tool_result` events emit structured file diff metadata in the same format across all harnesses, and `tool_result` events retain the normalized tool name recorded at `tool_call` start even if a harness emits a generic fallback name on completion.
