# Harness

The harness is the session's head: the agent loop that sends the model its context, reads the reply, and calls tools. It is trusted code, the release of a supported harness such as Pi, Claude Code, Codex, or agy, and it runs outside the sandbox on a harness host. What the agent writes is not trusted; the harness carries it out only as tool calls.

## Where it runs

Every harness is hosted: the provisioner places it on a harness host the plane runs, on a compute surface the template allows and outside every sandbox's VM. A terminal client attaches to its named pane through the dispatcher's tunnel, and it outlives any client connection.

A harness host runs harnesses and nothing a session asks it to run. It holds no repository checkout, never mounts a host or container control socket (such as a Docker socket) or infrastructure credentials into a harness, and no command the agent chooses runs on it.

## Tools

The harness uses its session identity for inference. Sandbox and MCP tools are optional and independent. Without a sandbox grant the adapter omits shell and workspace tools; it never falls back to local execution. Without a toolkit it exposes no MCP tools.

- **The sandbox capability (via the MCP gateway),** for every shell command, file read, file write, edit, and additional sandbox lifecycle call (`create_sandbox`, `wait_sandbox`, `sandbox_logs`, `cancel_sandbox`, `list_sandboxes`, `read_sandbox_artifact`). A harness has no local filesystem or shell tool; a harness adapter binds the session's default sandbox as the target for native workspace tools (`bash`, `read`, `write`, `edit`) and exposes the session's allowed features and compute bounds in its injected skills.
- **The MCP gateway,** for upstream tools under the session's grants (including web search and scheduling tools when granted by the template).
- **The model gateway,** for inference.

The harness never hands its identity to the sandbox, and nothing the sandbox returns can change which identity the harness acts as.

## Contract and harness adapter protocol

The terminal pane is the lowest-common-denominator harness contract for terminal clients, while the **harness adapter** provides the single structured event protocol that the dispatcher and GUI clients consume.

A pane does not report state. A state hook does. Each supported harness has a small hook that tells the dispatcher when an invocation transitions between `running`, `needs input`, `needs approval`, `finished`, and `failed`.

The pane is disposable. The transcript is the source of truth. The harness saves it outside its harness host.

A harness adapter turns a template into that harness's config layout: `AGENTS.md` and read-only skills readable inside the harness's confinement boundary, and its enabled tools pointed at their endpoints. Every harness adapter normalizes its harness's native output (such as Pi `rpc`, Claude Code `stream-json`, Codex, and agy) into the single structured event protocol before events reach the dispatcher:

- **Uniform events:** assistant text deltas, tool calls, tool results, invocation completion, state hooks, and errors use one schema across all harnesses, so neither the dispatcher nor GUI clients carry harness-specific stream parsers.
- **Meta-tool unwrapping:** when a harness wraps MCP calls in a meta-tool (such as `call_mcp_tool`), its harness adapter unwraps local sandbox tools (`bash`, `read`, `write`, `edit`) and GUI tools (`html_render`, `html_preview`, `send_to_user`) into bare tool names and arguments on both `tool_call` and `tool_result` events, while preserving toolkit grouping for external MCP gateway tools.
- **Uniform diffs and tool call identity:** `write` and `edit` `tool_result` events emit structured file diff metadata in the same format across all harnesses, and `tool_result` events retain the normalized tool name recorded at `tool_call` start even if a harness emits a generic fallback name on completion.
