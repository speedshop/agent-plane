# frozen_string_literal: true

require_relative "spec_rules"

module PerfSteps
  Rule = SpecRules::Rule

  RULES = SpecRules.register([
    Rule.new(
      id: "PERF-01-PANE-ECHO",
      spec: "PERF.md#-100ms",
      sentences: ["Keystroke echo and terminal resize over an attached hosted harness pane complete within 100ms."],
      status: :someday,
      note: "Pane tunnel implemented; needs p95 latency benchmark."
    ),
    Rule.new(
      id: "PERF-02-EVENT-STREAM-HOP",
      spec: "PERF.md#-100ms",
      sentences: ["Each structured event (assistant text delta, tool call, tool result, state hook) propagates from the harness adapter through the dispatcher to subscribed clients within 100ms."],
      status: :someday,
      tags: [:every_harness],
      note: "Needs structured harness adapter streaming + p95 benchmark."
    ),
    Rule.new(
      id: "PERF-03-BROKER-AUTH-OVERHEAD",
      spec: "PERF.md#-100ms",
      sentences: ["Access broker authorization overhead (Ed25519 JWS verification, stand-in swap, native MCP tool-name check, or inference ticket exchange) adds no more than 100ms on top of the upstream call."],
      status: :someday,
      note: "Needs p95 broker overhead benchmark across inference, stand-in, and MCP paths."
    ),
    Rule.new(
      id: "PERF-04-CLI-READS",
      spec: "PERF.md#-100ms",
      sentences: ["Local CLI read commands (`ap status`, `ap sessions`, `ap workspace list`, `ap preview list`, `ap routes`, `ap credentials`) return within 100ms."],
      status: :someday,
      note: "Needs CLI read latency benchmark."
    ),
    Rule.new(
      id: "PERF-05-UPFRONT-REFUSAL",
      spec: "PERF.md#-100ms",
      sentences: ["Up-front launch refusals (unmatched repository, invalid `(harness, model, thinking_level)`, untrusted `.agent-plane`, or `forbidden` MCP tool) fail within 100ms."],
      status: :someday,
      note: "Needs up-front validation paths + benchmark."
    ),
    Rule.new(
      id: "PERF-06-SANDBOX-FILE-OPS",
      spec: "PERF.md#-100ms",
      sentences: ["Small file operations (`read`, `write`, `edit`) over the sandbox endpoint complete within 100ms."],
      status: :someday,
      note: "Sandbox tool endpoint implemented; needs p95 latency benchmark."
    ),

    Rule.new(
      id: "PERF-07-DEFERRED-LAUNCH",
      spec: "PERF.md#-1s",
      sentences: ["Launching a deferred hosted session (`ap new --defer` or a new GUI thread) becomes ready for its first prompt within 1 second without waiting on sandbox boot."],
      status: :someday,
      tags: [:every_harness],
      note: "Needs deferred launch latency benchmark."
    ),
    Rule.new(
      id: "PERF-08-REATTACH-RUNNING",
      spec: "PERF.md#-1s",
      sentences: ["Reattaching to a running hosted session (`ap resume` or GUI reconnect after reload or server restart) completes within 1 second."],
      status: :someday,
      note: "Needs reconnect latency benchmark."
    ),
    Rule.new(
      id: "PERF-09-HOSTED-NO-SANDBOX",
      spec: "PERF.md#-1s",
      sentences: ["Starting a sandbox-less hosted session (`ap claude` or `ap pi` on an MCP-only template) attaches the terminal pane within 1 second."],
      status: :someday,
      tags: [:every_harness],
      note: "Needs sandbox-less hosted terminal startup benchmark."
    ),
    Rule.new(
      id: "PERF-10-CANCEL-PROPAGATION",
      spec: "PERF.md#-1s",
      sentences: ["Cancelling an in-flight invocation or standalone command (`ap cancel` or GUI stop) propagates and interrupts execution within 1 second."],
      status: :someday,
      note: "Needs cancel propagation latency benchmark."
    ),
    Rule.new(
      id: "PERF-11-PREVIEW-OPS",
      spec: "PERF.md#-1s",
      sentences: ["Opening, signing into, or revoking a preview tunnel (`ap preview start`, `ap preview login`, `ap preview revoke`) completes within 1 second."],
      status: :someday,
      note: "Preview tunnels implemented; needs p95 latency benchmark."
    ),
    Rule.new(
      id: "PERF-12-DYNAMIC-MODEL-PICKER",
      spec: "PERF.md#-1s",
      sentences: ["Populating a GUI client's dynamic model picker from the dispatcher's filtered model intersection completes within 1 second."],
      status: :someday,
      note: "Needs dynamic model discovery + benchmark."
    ),
    Rule.new(
      id: "PERF-13-APPROVAL-RESUME",
      spec: "PERF.md#-1s",
      sentences: ["After an operator approves an access request with a hardware authenticator, the held gateway call resumes within 1 second."],
      status: :someday,
      note: "Needs WebAuthn approval flow + resume latency benchmark."
    ),

    Rule.new(
      id: "PERF-14-WARM-SNAPSHOT-BOOT",
      spec: "PERF.md#-10s",
      sentences: ["Starting a sandbox from a warm project snapshot (copy-on-write clone, microVM boot, `.agents/resume`, and sandbox endpoint readiness) completes within 10 seconds."],
      status: :someday,
      note: "Snapshots implemented; needs warm boot p95 benchmark."
    ),
    Rule.new(
      id: "PERF-15-WAKE-SUSPENDED",
      spec: "PERF.md#-10s",
      sentences: ["Waking a suspended sandbox or suspended hosted harness (opening fresh identities and resuming from saved disk) completes within 10 seconds."],
      status: :someday,
      note: "Wake implemented; needs p95 wake benchmark."
    ),
    Rule.new(
      id: "PERF-16-DEFERRED-FIRST-TOOL",
      spec: "PERF.md#-10s",
      sentences: ["On-demand workspace materialization on the first sandbox tool call of a deferred session completes within 10 seconds."],
      status: :someday,
      note: "On-demand demand.rs implemented; needs p95 materialization benchmark."
    ),
    Rule.new(
      id: "PERF-17-IN-PLACE-HANDOFF",
      spec: "PERF.md#-10s",
      sentences: ["In-place cross-harness handoff (stopping the previous harness, rotating the session identity, and attaching the new harness to the existing sandbox endpoint) completes within 10 seconds."],
      status: :someday,
      tags: [:every_harness],
      note: "Needs in-place handoff + benchmark."
    ),
    Rule.new(
      id: "PERF-18-CONTEXT-FORK",
      spec: "PERF.md#-10s",
      sentences: ["Context forking (starting a fresh sandbox from snapshot and a new harness seeded with forked context) completes within 10 seconds."],
      status: :someday,
      note: "Needs context fork + benchmark."
    ),
    Rule.new(
      id: "PERF-19-DOCTOR-AND-PLAN",
      spec: "PERF.md#-10s",
      sentences: ["Running `ap doctor` or `ap credential plan` (provider token introspection and live MCP `tools/list` validation) completes within 10 seconds."],
      status: :someday,
      note: "Needs ap doctor / ap credential plan + benchmark."
    ),

    Rule.new(
      id: "PERF-20-REVOCATION-SLA",
      spec: "PERF.md#-1-minute",
      sentences: ["Closing a session or sandbox identity, or revoking an operator or device, causes all subsequent broker, gateway, and stand-in calls to be refused within 1 minute."],
      status: :someday,
      note: "Matches SECURITY.md P4 and P29 revocation SLA."
    ),
    Rule.new(
      id: "PERF-21-COLD-SANDBOX-NO-SNAPSHOT",
      spec: "PERF.md#-1-minute",
      sentences: ["Cold-starting a sandbox with no project snapshot (prepared base, git clone, and lightweight `.agents/setup`) completes within 1 minute."],
      status: :someday,
      note: "Prepared base implemented; needs cold boot benchmark."
    ),
    Rule.new(
      id: "PERF-22-ROLLING-UPGRADE",
      spec: "PERF.md#-1-minute",
      sentences: ["A zero-downtime control-plane rolling upgrade (via `ap upgrade` on `ap daemon`, or a Helm/Nomad rolling deploy on a cluster) completes within 1 minute without dropping running sandboxes."],
      status: :someday,
      note: "Needs rolling upgrade benchmark."
    ),
    Rule.new(
      id: "PERF-23-SANDBOX-REPLACEMENT",
      spec: "PERF.md#-1-minute",
      sentences: ["Mid-session sandbox replacement after an unexpected sandbox crash or host drain completes within 1 minute while keeping the harness alive."],
      status: :someday,
      note: "Needs mid-session sandbox replacement + benchmark."
    ),

    Rule.new(
      id: "PERF-24-FRESH-AP-INIT",
      spec: "PERF.md#-10-minutes",
      sentences: ["A fresh single-machine `ap init` (downloading verified sandbox runtime, release bundle, harness images, and staging the prepared sandbox base) completes within 10 minutes."],
      status: :someday,
      note: "Needs ap init release bundle flow + benchmark."
    ),
    Rule.new(
      id: "PERF-25-COLD-SNAPSHOT-BUILD",
      spec: "PERF.md#-10-minutes",
      sentences: ["A cold project snapshot build (running full `.agents/setup` for toolchains, dependencies, and migrations, then freezing the snapshot disk) completes within 10 minutes."],
      status: :someday,
      note: "Snapshot build implemented; needs cold build timing verification."
    ),
    Rule.new(
      id: "PERF-26-NOMAD-HOST-ENROLL",
      spec: "PERF.md#-10-minutes",
      sentences: ["Enrolling a new remote Nomad compute host (`ap install --runtime-only` and `ap deploy --worker`) completes within 10 minutes."],
      status: :someday,
      note: "Worker enrollment implemented; needs end-to-end timing verification."
    ),
    Rule.new(
      id: "PERF-27-CONTROL-PLANE-MEMORY",
      spec: "PERF.md#resource-budgets",
      sentences: ["Fixed control-plane overhead (dispatcher, access broker, provisioner, gateways, and `ap daemon`) stays within 2 GiB RAM and minimal idle CPU regardless of active session count."],
      status: :someday,
      note: "Needs RSS/CPU measurement across control-plane microVMs under idle and active sessions."
    ),
    Rule.new(
      id: "PERF-28-PER-SESSION-HARNESS-OVERHEAD",
      spec: "PERF.md#resource-budgets",
      sentences: ["Per-session harness microVM overhead stays within 64 MiB RAM and negligible idle CPU beyond what the harness process itself uses natively."],
      status: :someday,
      tags: [:every_harness],
      note: "Needs per-harness microVM RSS/CPU overhead verification across supported harnesses."
    ),
    Rule.new(
      id: "PERF-29-PER-SANDBOX-OVERHEAD-AND-SUSPEND",
      spec: "PERF.md#resource-budgets",
      sentences: ["Per-sandbox microVM overhead stays within 64 MiB RAM and negligible idle CPU beyond what the workspace processes use natively, and suspended sandboxes and detached harnesses consume zero active CPU and RAM."],
      status: :someday,
      note: "Needs sandbox microVM overhead measurement and zero-active-compute verification after suspend."
    )
  ])
end

by_sentence = Hash.new { |h, k| h[k] = [] }
PerfSteps::RULES.each_value do |rule|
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
