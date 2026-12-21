# frozen_string_literal: true

require_relative "spec_rules"

module HarnessSteps
  Rule = SpecRules::Rule

  RULES = SpecRules.register([
    Rule.new(
      id: "HARNESS-SUPPORTED-RELEASES-OUTSIDE-SANDBOX",
      spec: "spec/4_harness.md#harness",
      sentences: [
        "It is trusted code, the release of a supported harness such as Pi, Claude Code, Codex, or agy, and it runs outside the sandbox on a harness host."
      ],
      status: :implemented,
      files: [
        "harnesses/pi/adapter.json",
        "harnesses/pi/launch.mjs",
        "harnesses/claude/adapter.json",
        "harnesses/claude/launch.mjs",
        "harnesses/codex/adapter.json",
        "harnesses/codex/launch.mjs",
        "harnesses/agy/adapter.json",
        "harnesses/agy/launch.mjs",
        "harnesses/adapter/registry.mjs",
        "harnesses/adapter/test/adapter.integration.test.mjs",
        "runtime/src/harness_adapter.rs"
      ],
      tags: [:every_harness],
      note: "Pi, Claude Code, Codex, and agy all ship uniform outside-sandbox adapter manifests and launchers under harnesses/ and are validated by harnesses/adapter/registry.mjs and runtime/src/harness_adapter.rs."
    ),
    Rule.new(
      id: "HARNESS-AGENT-OUTPUT-TOOL-CALLS-ONLY",
      spec: "spec/4_harness.md#harness",
      sentences: [
        "What the agent writes is not trusted; the harness carries it out only as tool calls."
      ],
      status: :implemented,
      files: ["harnesses/guest/src/confine.rs", "harnesses/pi/launch.mjs", "harnesses/guest/src/main.rs"],
      note: "Hosted harnesses disable local execution tools and route all workspace actions through sandbox tool calls."
    ),
    Rule.new(
      id: "HARNESS-HOSTED-PLACEMENT",
      spec: "spec/4_harness.md#where-it-runs",
      sentences: [
        "Every harness is hosted: the provisioner places it on a harness host the plane runs, on a compute surface the template allows and outside every sandbox's VM.",
        "A terminal client attaches to its named pane through the dispatcher's tunnel, and it outlives any client connection."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/services/hosted_launch.rb",
        "apps/dispatcher/app/services/pane_exchange.rb",
        "apps/broker/app/services/harness_launch.rb",
        "runtime/src/harness.rs",
        "runtime/src/harness/pane.rs"
      ],
      note: "Hosted harnesses run outside sandbox VMs and expose named panes via Broker-signed pane_token through Dispatcher."
    ),
    Rule.new(
      id: "HARNESS-HOST-NO-EXECUTION",
      spec: "spec/4_harness.md#where-it-runs",
      sentences: [
        "A harness host runs harnesses and nothing a session asks it to run.",
        "It holds no repository checkout, never mounts a host or container control socket (such as a Docker socket) or infrastructure credentials into a harness, and no command the agent chooses runs on it."
      ],
      status: :implemented,
      files: [
        "harnesses/guest/src/main.rs",
        "harnesses/guest/src/container.rs",
        "harnesses/guest/src/confine.rs",
        "harnesses/pi/launch.mjs",
        "harnesses/adapter/test/spec_contradictions.integration.test.mjs"
      ],
      note: "CONTRADICTION: harnesses/codex/launch.mjs runs with --dangerously-bypass-approvals-and-sandbox without disabling non-shell local file tools."
    ),
    Rule.new(
      id: "HARNESS-MODEL-GATEWAY",
      spec: "spec/4_harness.md#tools",
      sentences: [
        "The harness uses its session identity for inference.",
        "**The model gateway,** for inference."
      ],
      status: :implemented,
      files: [
        "gateways/model/model.go",
        "harnesses/guest/src/main.rs",
        "apps/broker/app/controllers/inference_controller.rb",
        "harnesses/adapter/test/spec_contradictions.integration.test.mjs"
      ],
      note: "CONTRADICTION: harnesses/agy/launch.mjs ignores model_url instead of routing inference through the model gateway."
    ),
    Rule.new(
      id: "HARNESS-OPTIONAL-INDEPENDENT-TOOLS",
      spec: "spec/4_harness.md#tools",
      sentences: [
        "Sandbox and MCP tools are optional and independent.",
        "Without a sandbox grant the adapter omits shell and workspace tools; it never falls back to local execution.",
        "Without a toolkit it exposes no MCP tools."
      ],
      status: :implemented,
      files: ["harnesses/adapter/config_layout.mjs", "harnesses/adapter/test/adapter.integration.test.mjs"],
      tags: [:every_harness],
      note: "Harness adapter omits MCP config when no toolkits are granted and omits sandbox tools for sandbox-less sessions."
    ),
    Rule.new(
      id: "HARNESS-MCP-GATEWAY-TOOLS",
      spec: "spec/4_harness.md#tools",
      sentences: [
        "**The MCP gateway,** for every tool under the session's grants—including the [provisioner's sandbox compute tools](3_provisioner.md#sandbox-compute-tools), upstream MCP toolkits, web search, scheduling, and [`propose_catalog_change`](6_capabilities.md#catalog-change-proposals).",
        "A harness has no local filesystem or shell tool; a harness adapter may optionally alias default-sandbox MCP calls to native tool names as a per-harness ergonomic layer, or expose the MCP tools directly."
      ],
      status: :implemented,
      files: [
        "harnesses/adapter/config_layout.mjs",
        "harnesses/adapter/index.mjs",
        "harnesses/pi/sandbox.mjs",
        "harnesses/guest/src/confine.rs",
        "harnesses/adapter/test/adapter.integration.test.mjs"
      ],
      note: "All harness tools (sandbox compute and external MCP toolkits) route through the MCP gateway; adapters may optionally alias default-sandbox MCP calls to native tool names."
    ),
    Rule.new(
      id: "HARNESS-IDENTITY-ISOLATED-FROM-SANDBOX",
      spec: "spec/4_harness.md#tools",
      sentences: [
        "The harness never hands its identity to the sandbox, and nothing the sandbox returns can change which identity the harness acts as."
      ],
      status: :implemented,
      files: ["runtime/src/workspace.rs", "runtime/src/harness.rs", "harnesses/guest/src/main.rs"],
      note: "Session identity stays inside the harness guest; sandbox endpoints receive only workspace_token."
    ),
    Rule.new(
      id: "HARNESS-STATE-HOOK",
      spec: "spec/4_harness.md#contract-and-harness-adapter-protocol",
      sentences: [
        "A pane does not report state.",
        "A state hook does.",
        "Each supported harness has a small hook that tells the dispatcher when an invocation transitions between `running`, `needs input`, `needs approval`, `finished`, and `failed`."
      ],
      status: :implemented,
      files: ["harnesses/adapter/index.mjs", "apps/dispatcher/app/models/session_state.rb", "apps/dispatcher/app/controllers/session_states_controller.rb"],
      tags: [:every_harness],
      note: "Harness adapter emits state_hook events for invocation state transitions; dispatcher persists them via session_state.rb."
    ),
    Rule.new(
      id: "HARNESS-DURABLE-TRANSCRIPT",
      spec: "spec/4_harness.md#contract-and-harness-adapter-protocol",
      sentences: [
        "The pane is disposable.",
        "The transcript is the source of truth.",
        "The harness saves it outside its harness host."
      ],
      status: :implemented,
      files: ["apps/dispatcher/app/models/transcript_entry.rb", "apps/dispatcher/app/controllers/session_transcripts_controller.rb"],
      tags: [:every_harness],
      note: "Dispatcher persists transcript entries encrypted at rest via transcript_entry.rb; harness adapter submits them off-host through the dispatcher API."
    ),
    Rule.new(
      id: "HARNESS-TEMPLATE-CONFIG-LAYOUT",
      spec: "spec/4_harness.md#contract-and-harness-adapter-protocol",
      sentences: [
        "A harness adapter turns a template into that harness's config layout: read-only configuration files (such as `AGENTS.md`, skills, and harness extensions) mounted inside the harness's confinement boundary, mapped into that harness's native layout, and its enabled tools pointed at their endpoints."
      ],
      status: :implemented,
      files: [
        "harnesses/adapter/config_layout.mjs",
        "harnesses/adapter/test/adapter.integration.test.mjs"
      ],
      tags: [:every_harness],
      note: "materializeHarnessConfig and harness launchers map read-only /config/ files (AGENTS.md, skills, extensions) and endpoint configs for pi, claude, codex, and agy."
    ),
    Rule.new(
      id: "HARNESS-ADAPTER-UNIFORM-EVENTS",
      spec: "spec/4_harness.md#contract-and-harness-adapter-protocol",
      sentences: [
        "The terminal pane is the lowest-common-denominator harness contract for terminal clients, while the **harness adapter** provides the single structured event protocol that the dispatcher and GUI clients consume.",
        "Every harness adapter normalizes its harness's native output (such as Pi `rpc`, Claude Code `stream-json`, Codex, and agy) into the single structured event protocol before events reach the dispatcher:",
        "**Uniform events:** assistant text deltas, tool calls, tool results, invocation completion, state hooks, and errors use one schema across all harnesses, so neither the dispatcher nor GUI clients carry harness-specific stream parsers."
      ],
      status: :implemented,
      files: [
        "harnesses/adapter/index.mjs",
        "harnesses/adapter/bin/ap-adapter.mjs",
        "test/e2e/story_a_t3_e2e_test.rb"
      ],
      tags: [:every_harness],
      note: "Harness adapters normalize native pi, claude, codex, and agy streams into one uniform structured event schema."
    ),
    Rule.new(
      id: "HARNESS-META-TOOL-UNWRAPPING",
      spec: "spec/4_harness.md#contract-and-harness-adapter-protocol",
      sentences: [
        "**Meta-tool unwrapping:** when a harness wraps MCP calls in a meta-tool (such as `call_mcp_tool`), its harness adapter unwraps local sandbox tools (`bash`, `read`, `write`, `edit`) and attached client MCP tools into bare tool names and arguments on both `tool_call` and `tool_result` events, while preserving toolkit grouping for external MCP gateway tools."
      ],
      status: :implemented,
      files: [
        "harnesses/adapter/index.mjs",
        "test/e2e/story_a_t3_e2e_test.rb"
      ],
      tags: [:every_harness],
      note: "unwrapToolCall unwraps call_mcp_tool and internal wrappers into bare sandbox and attached client MCP tool names while preserving external MCP toolkit grouping."
    ),
    Rule.new(
      id: "HARNESS-UNIFORM-DIFFS-AND-TOOL-IDENTITY",
      spec: "spec/4_harness.md#contract-and-harness-adapter-protocol",
      sentences: [
        "**Uniform diffs and tool call identity:** `write` and `edit` `tool_result` events emit structured file diff metadata in the same format across all harnesses, and `tool_result` events retain the normalized tool name recorded at `tool_call` start even if a harness emits a generic fallback name on completion."
      ],
      status: :implemented,
      files: [
        "harnesses/adapter/index.mjs",
        "test/e2e/story_a_t3_e2e_test.rb"
      ],
      tags: [:every_harness],
      note: "write and edit tool_result events emit uniform structured diff metadata and retain normalized tool names across all four harnesses."
    )
  ])
end

by_sentence = Hash.new { |h, k| h[k] = [] }
HarnessSteps::RULES.each_value do |rule|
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
