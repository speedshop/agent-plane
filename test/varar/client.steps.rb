# frozen_string_literal: true

require_relative "spec_rules"

module ClientSteps
  Rule = SpecRules::Rule

  RULES = SpecRules.register([
    Rule.new(
      id: "CLI-STATELESS-DISPATCHER-ONLY",
      spec: "spec/1_client.md#client",
      sentences: [
        "It owns no session state and talks only to the dispatcher."
      ],
      status: :implemented,
      files: ["ap/src/client.rs", "ap/src/client/session.rs"],
      note: "CLI client holds no session state and communicates exclusively with the dispatcher."
    ),
    Rule.new(
      id: "CLI-MESSAGE-ACCOUNT-LINK",
      spec: "spec/1_client.md#client",
      sentences: [
        "A message client is linked to the operator's account on its message service, and its channel adapter acts only on messages from that account."
      ],
      status: :someday,
      note: "Deferred (Someday/Maybe): message clients and channel adapters."
    ),
    Rule.new(
      id: "CLI-OPERATOR-AUTHORITY-AND-REVOCATION",
      spec: "spec/1_client.md#client",
      sentences: [
        "A client acts with its operator's authority until its sign-in expires or is revoked.",
        "Revoking an operator, a device, or a message link makes the dispatcher end every session it started, closing all session and sandbox identities within one minute and opening no new ones."
      ],
      status: :todo,
      note: "Needs multi-operator/device revocation and 1-minute identity/session teardown."
    ),
    Rule.new(
      id: "CLI-FLAT-MULTIPLAYER-SILENT-AUTH",
      spec: "spec/1_client.md#client",
      sentences: [
        "Operators are trusted members of one tenant with no inter-operator privacy or per-operator compartment ACLs: every operator can list, watch, co-steer, and fork any session, view any preview, launch in any compartment or project, and approve any pending access request.",
        "Normal client operations and launches never require a hardware authenticator touch per action; clients authenticate silently as an operator through the access broker's private operator ingress (local `0600` Unix socket or `localhost` cookie on a laptop, private-network/edge identity such as Tailscale `WhoIs` or a trusted proxy header plus optional `HttpOnly` browser cookie on a cluster, or an enrolled revocable key for CLI and API clients)."
      ],
      status: :todo,
      note: "Needs broker operator ingress for silent launch tickets (local socket, Tailscale WhoIs / trusted proxy header, HttpOnly cookie) and flat multi-operator visibility/co-steering/preview access."
    ),
    Rule.new(
      id: "CLI-APPROVALS-OUTSIDE-CLIENT",
      spec: "spec/1_client.md#client",
      sentences: [
        "A person decides access requests through the [access broker's configured approval provider](6_capabilities.md#access-requests), never inside a client's UI; a client may surface the approval URL to the operator."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/controllers/approvals_controller.rb",
        "apps/broker/app/services/approval_providers/webauthn_provider.rb",
        "apps/broker/app/services/approval_providers/external_webhook_provider.rb",
        "apps/dispatcher/app/controllers/session_access_requests_controller.rb",
        "apps/dispatcher/test/integration/access_request_state_sync_test.rb"
      ],
      note: "Broker's built-in /approvals/:request_id UI sets X-Frame-Options: DENY and CSP frame-ancestors 'none' so approvals can never be embedded in a client UI; Dispatcher refuses client/dispatcher decision attempts and only surfaces approval_url."
    ),
    Rule.new(
      id: "CLI-API-CLIENT",
      spec: "spec/1_client.md#kinds",
      sentences: [
        "An API client acts for the operator it signs in as, so a session it starts records that operator as who started it.",
        "Starting sessions on a schedule or an event, chaining them, and acting on their results is the API client's job, not the plane's."
      ],
      status: :someday,
      note: "Deferred (Someday/Maybe): unattended API clients."
    ),
    Rule.new(
      id: "CLI-SUPPORTED-HARNESS-ADAPTER",
      spec: "spec/1_client.md#support",
      sentences: [
        "A harness is supported when it has a harness adapter.",
        "Only a supported harness can run a session."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/services/harness_adapter_registry.rb",
        "apps/dispatcher/app/services/hosted_launch.rb",
        "apps/dispatcher/test/integration/harness_adapter_registry_test.rb",
        "harnesses/adapter/registry.mjs"
      ],
      tags: [:every_harness],
      note: "HarnessAdapterRegistry authoritatively registers supported harnesses (pi, claude, codex, agy) and gates all session launches in HostedLaunch, rejecting unsupported harnesses with 422."
    ),
    Rule.new(
      id: "CLI-COMMON-SESSION-OPS",
      spec: "spec/1_client.md#support",
      sentences: [
        "Every kind of client can start, list, inspect and end sessions, and read transcripts."
      ],
      status: :implemented,
      files: [
        "ap/src/client/session.rs",
        "ap/src/main.rs",
        "ap/tests/session_ops.rs",
        "apps/dispatcher/app/controllers/sessions_controller.rb",
        "apps/dispatcher/app/controllers/session_transcripts_controller.rb"
      ],
      note: "Terminal CLI (ap new/sessions/inspect/transcript/end) and GUI clients can start, list, inspect, end sessions, and read paginated decrypted transcripts through the Dispatcher session API."
    ),
    Rule.new(
      id: "CLI-TERMINAL-PANE-ATTACH",
      spec: "spec/1_client.md#support",
      sentences: [
        "Only terminal clients attach to a hosted harness's pane."
      ],
      status: :implemented,
      files: ["ap/src/client/pane.rs", "apps/dispatcher/app/services/pane_exchange.rb", "runtime/src/harness/pane.rs"],
      note: "Terminal pane attach implemented over Dispatcher tunnel with Broker-signed pane_token."
    ),
    Rule.new(
      id: "CLI-GUI-STRUCTURED-EVENTS",
      spec: "spec/1_client.md#support",
      sentences: [
        "Only GUI clients get structured events."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/controllers/session_events_controller.rb",
        "apps/dispatcher/app/models/session_event.rb",
        "test/e2e/story_a_t3_e2e_test.rb"
      ],
      tags: [:every_harness],
      note: "Structured SSE/JSON event stream served for GUI clients via /v1/sessions/:id/events."
    ),
    Rule.new(
      id: "CLI-NOTIFICATIONS",
      spec: "spec/1_client.md#support",
      sentences: [
        "Only message and GUI clients get notifications."
      ],
      status: :someday,
      note: "Deferred (Someday/Maybe): push and channel notifications."
    ),
    Rule.new(
      id: "CLI-LAUNCH-BY-REPO",
      spec: "spec/1_client.md#support",
      sentences: [
        "Where possible, we expose multiple projects to a client in their native format.",
        "A client needs no list of projects: it can start a session by naming a repository, and the dispatcher [finds or creates its project](2_dispatcher.md#launching-by-repository)."
      ],
      status: :implemented,
      files: ["apps/dispatcher/app/controllers/projects_controller.rb", "apps/dispatcher/app/controllers/sessions_controller.rb", "apps/dispatcher/test/integration/compartment_isolation_test.rb"],
      note: "Clients can launch sessions by naming a repository; Dispatcher resolves the project and template automatically."
    ),
    Rule.new(
      id: "CLI-AP-HARNESS-ZERO-FLAG",
      spec: "spec/1_client.md#terminal-client-ergonomics",
      sentences: [
        "An operator starts a hosted session from their terminal with `ap <harness>` (such as `ap claude` or `ap pi`) with zero required flags, attaching directly to its pane.",
        "Inside a git checkout, `ap <harness>` infers the repository from `git remote`, submits a signed launch to the dispatcher, resolves the project and default template via project rules, and attaches or omits a sandbox automatically based on the resolved template.",
        "Outside a git checkout, `ap <harness>` launches a session bound to the declared `scratch` project and compartment, and `ap <harness> owner/repo` targets a repository directly without requiring `--github`."
      ],
      status: :implemented,
      files: ["ap/src/ergonomics.rs", "ap/src/client.rs", "ap/src/main.rs"],
      tags: [:every_harness],
      note: "Needs zero-flag `ap <harness>` hosted terminal UX, git remote inference, and `scratch` fallback."
    ),
    Rule.new(
      id: "CLI-AP-HARNESS-PASSTHROUGH",
      spec: "spec/1_client.md#terminal-client-ergonomics",
      sentences: [
        "`ap <harness>` forwards prompts, native flags, and `--continue` (to resume the last session for that project), preserving stdin, stdout, stderr, and exit status so operators can trivially alias or wrap `ap <harness>` in their own shell."
      ],
      status: :implemented,
      files: [
        "ap/src/ergonomics.rs",
        "ap/src/client.rs",
        "ap/tests/spec_contradictions.rs",
        "apps/dispatcher/test/integration/spec_contradictions_test.rb"
      ],
      tags: [:every_harness],
      note: "CONTRADICTION: Dispatcher HostedLaunch rejects forwarded 'args' with HTTP 400, and `ap <harness> --continue` ignores the current project."
    ),
    Rule.new(
      id: "CLI-LOCAL-DEFAULTS-TRUST",
      spec: "spec/1_client.md#local-agent-plane-defaults",
      sentences: [
        "`ap` reads a trusted `.agent-plane` file in `$PWD` or an ancestor directory for default launch hints (`plane`, `project`, `template`, `harness`, `model`), enabling bare `ap` in a directory.",
        "`plane` resolves only against named planes pre-registered in the operator's local config.",
        "`ap` refuses any untrusted or modified `.agent-plane` file until the operator explicitly runs `ap trust`, and never allows `.agent-plane` to specify an arbitrary dispatcher URL, execute host commands, or widen grants beyond the template catalog."
      ],
      status: :implemented,
      files: ["ap/src/trust.rs", "ap/src/ergonomics.rs", "ap/src/main.rs"],
      note: "Needs `.agent-plane` directory hint discovery and `ap trust` allowlisting."
    ),
    Rule.new(
      id: "CLI-GUI-INTEGRATION",
      spec: "spec/1_client.md#gui-clients",
      sentences: [
        "A GUI client (such as T3 Code, BB, or Paseo) connects to the dispatcher through the session API to launch, stream, cancel, and resume hosted sessions across all supported harnesses (`pi`, `claude`, `codex`, `agy`)."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/controllers/sessions_controller.rb",
        "apps/dispatcher/app/controllers/session_invocations_controller.rb",
        "apps/dispatcher/app/controllers/session_events_controller.rb",
        "apps/provisioner/app/services/harness_lease.rb",
        "test/e2e/story_a_t3_e2e_test.rb"
      ],
      tags: [:every_harness],
      note: "Client-neutral GUI session API verified end-to-end across pi, claude, codex, and agy with agent-plane-t3."
    ),
    Rule.new(
      id: "CLI-GUI-STREAM-CANCEL-RESUME",
      spec: "spec/1_client.md#gui-clients",
      sentences: [
        "**Streaming, cancellation, and resume:** Invocations stream incremental assistant text, tool calls, tool results, and thread title updates from the harness adapter; stopping an invocation cancels it cleanly without breaking the session; reconnecting or sending a follow-up to a suspended session reattaches to the existing session, opens fresh identities in the access broker, and wakes the harness and sandbox transparently."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/controllers/session_invocations_controller.rb",
        "apps/dispatcher/app/controllers/session_events_controller.rb",
        "apps/dispatcher/app/models/hosted_placement.rb",
        "test/e2e/story_a_t3_e2e_test.rb"
      ],
      tags: [:every_harness],
      note: "Incremental SSE streaming with Last-Event-ID resume, mid-flight cancel, and transparent wake on follow-up."
    ),
    Rule.new(
      id: "CLI-GUI-ATTACHMENTS-AND-USAGE",
      spec: "spec/1_client.md#gui-clients",
      sentences: [
        "**Attachments and usage:** Image attachments are forwarded to the harness and model gateway, and per-session token and cost usage is readable from the dispatcher."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/controllers/session_attachments_controller.rb",
        "apps/dispatcher/app/controllers/session_usages_controller.rb",
        "apps/dispatcher/app/services/image_attachment.rb",
        "test/e2e/story_a_t3_e2e_test.rb"
      ],
      tags: [:every_harness],
      note: "Validated data:image/* attachments and per-session token/cost usage served via Dispatcher."
    ),
    Rule.new(
      id: "CLI-GUI-CROSS-HARNESS-HANDOFF",
      spec: "spec/1_client.md#gui-clients",
      sentences: [
        "**In-place cross-harness handoff:** Handing off a session from one harness to another stops the previous harness, closes its session identity (refused within one minute), validates `allowed_harnesses` and the project's inference policy for the target harness, opens a fresh session identity on the same session, and attaches the new harness (seeded with handoff context) to the same session's existing sandbox endpoint—preserving uncommitted workspace state without ever mounting a sandbox disk across sessions."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/controllers/sessions_controller.rb",
        "apps/dispatcher/app/models/hosted_placement.rb",
        "apps/dispatcher/app/models/session_transcript.rb",
        "apps/dispatcher/test/integration/handoff_fork_and_transcripts_test.rb"
      ],
      tags: [:every_harness],
      note: "POST /v1/sessions/:id/handoff validates allowed_harnesses/policy, rotates harness_id, records handoff context, and preserves session_id and sandbox_endpoint_id."
    ),
    Rule.new(
      id: "CLI-GUI-CONTEXT-FORKING",
      spec: "spec/1_client.md#gui-clients",
      sentences: [
        "**Context forking:** Forking a session starts a new session in the same compartment seeded with the forked context, with an isolated sandbox and transcript and zero inherited grants or temporary approvals."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/controllers/sessions_controller.rb",
        "apps/dispatcher/app/models/hosted_placement.rb",
        "apps/dispatcher/app/models/session_transcript.rb",
        "apps/dispatcher/test/integration/handoff_fork_and_transcripts_test.rb"
      ],
      note: "POST /v1/sessions/:id/fork creates an isolated session with fresh session_id/harness_id, nil sandbox_endpoint_id, zero inherited grants, and re-encrypted seeded transcript."
    ),
    Rule.new(
      id: "CLI-GUI-UPFRONT-MODEL-VALIDATION",
      spec: "spec/1_client.md#gui-clients",
      sentences: [
        "**Up-front model validation:** The dispatcher validates `(harness, model, thinking_level)` up front and rejects invalid combinations cleanly without leaving a session stuck in a failed state."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/controllers/models_controller.rb",
        "apps/dispatcher/app/services/hosted_launch.rb",
        "test/e2e/story_a_t3_e2e_test.rb"
      ],
      tags: [:every_harness],
      note: "POST /v1/models/validate and POST /v1/sessions reject invalid (harness, model, thinking_level) up front before launching compute."
    ),
    Rule.new(
      id: "CLI-GUI-OPERATOR-SANDBOX-CAPABILITY-API",
      spec: "spec/1_client.md#gui-clients",
      sentences: [
        "**Operator sandbox capability API:** An authenticated operator client obtains a broker-issued operator token and invokes a session's running sandbox compute tools (`read_file`, `write_file`, and `exec`) directly through the MCP gateway—using the dispatcher only for session lookup and lifecycle—executing strictly inside the sandbox under its existing brokered grants with bounded output and timeouts while keeping all source code, Git/PR/checkpoint semantics, and credentials off the client host."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/controllers/mcp_controller.rb",
        "apps/broker/config/routes.rb",
        "apps/broker/test/integration/operator_sandbox_mcp_token_test.rb",
        "apps/provisioner/app/services/runtime_client.rb",
        "apps/provisioner/app/services/sandbox_mcp_service.rb",
        "apps/provisioner/test/integration/sandbox_mcp_runtime_fallback_test.rb",
        "runtime/src/main.rs",
        "runtime/src/workspace.rs"
      ],
      note: "POST /v1/mcp/operator_tokens mints a sandbox-scoped MCP token (read_file, write_file, exec) with operator bearer auth; gateways/mcp proxies it to Provisioner /mcp/sandbox, which forwards runtime-managed sandboxes to runtime /v1/sandboxes/:id/tools."
    ),
    Rule.new(
      id: "CLI-GUI-CLIENT-AGNOSTIC-MCP-RELAY",
      spec: "spec/1_client.md#gui-clients",
      sentences: [
        "**Client-agnostic MCP relay:** When an attached client exposes UI or client-side tools over MCP, the dispatcher relays both `tools/list` and `tools/call` between the hosted harness and that client over the session's event stream without hardcoding any client-specific tool names or schemas; when no client with MCP tools is attached, `tools/list` returns an empty list and `tools/call` fails cleanly."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/controllers/client_mcp_controller.rb",
        "apps/dispatcher/app/controllers/session_events_controller.rb",
        "apps/dispatcher/app/services/client_tool_broker.rb",
        "apps/dispatcher/config/routes.rb",
        "apps/dispatcher/test/integration/client_mcp_relay_test.rb",
        "apps/broker/app/models/mcp_token.rb",
        "apps/broker/app/models/harness_lease.rb",
        "harnesses/adapter/index.mjs"
      ],
      note: "POST /mcp/client relays both tools/list and tools/call to the active MCP-capable event subscriber without hardcoded tool names or schemas, failing fast when no client is attached."
    ),
    Rule.new(
      id: "CLI-AP-DIRTY-TREE-LAUNCH",
      spec: "spec/1_client.md#terminal-client-ergonomics",
      sentences: [
        "When the local git checkout has uncommitted changes or an unpushed branch, `ap <harness>` snapshots the local working tree into the session's plane-internal ephemeral scratch Git store and starts the sandbox on that ref without mounting the host filesystem."
      ],
      status: :implemented,
      files: [
        "ap/src/ergonomics.rs",
        "ap/src/client.rs",
        "ap/src/client/session.rs",
        "ap/tests/dirty_tree_launch.rs",
        "apps/dispatcher/app/controllers/sessions_controller.rb",
        "apps/dispatcher/app/services/broker_client.rb",
        "apps/dispatcher/app/services/hosted_launch.rb",
        "apps/dispatcher/test/integration/dirty_tree_launch_test.rb",
        "apps/broker/app/controllers/sessions_controller.rb",
        "apps/broker/app/models/scratch_snapshot.rb",
        "apps/broker/app/models/sandbox_lease.rb",
        "apps/broker/app/services/harness_launch.rb",
        "apps/broker/app/services/workspace_demand.rb",
        "apps/broker/app/services/provisioner_client.rb",
        "apps/broker/test/integration/dirty_tree_launch_test.rb",
        "apps/provisioner/app/services/scratch_git_store.rb",
        "apps/provisioner/app/controllers/sessions_controller.rb",
        "apps/provisioner/test/integration/scratch_git_bundle_test.rb",
        "runtime/src/lease.rs",
        "runtime/src/workspace.rs",
        "runtime/tests/unified_sandbox_lease_test.rs"
      ],
      note: "Detects uncommitted changes (respecting .gitignore) or unpushed local branches in `ap <harness>`, snapshots into a non-mutating git bundle uploaded via Dispatcher -> Broker -> Provisioner ScratchGitStore, binds `git_ref` in the signed launch and `scratch_git_url` in WorkspaceDemand SandboxLease, and checks out inside the sandbox guest over stdin without host filesystem mounts (#206)."
    )
  ])
end

by_sentence = Hash.new { |h, k| h[k] = [] }
ClientSteps::RULES.each_value do |rule|
  rule.sentences.each { |sentence| by_sentence[sentence] << rule.id }
end

steps(-> { {} }) do
  by_sentence.each do |sentence, ids|
    sensor(SpecRules.escape_cucumber(sentence)) do |_state, *slots|
      ids.each { |id| SpecRules.verify!(id) }
      slots.empty? ? nil : (slots.size == 1 ? slots.first : slots)
    end
  end
end
