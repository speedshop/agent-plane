# frozen_string_literal: true

require_relative "spec_rules"

module ProvisionerSteps
  Rule = SpecRules::Rule

  RULES = SpecRules.register([
    Rule.new(
      id: "PROV-AUTHORIZED-OPS-ONLY",
      spec: "spec/3_provisioner.md#provisioner",
      sentences: [
        "It receives an authorized operation, not a launch.",
        "It does not select a grant policy, route inference or decide whether a session needs a sandbox."
      ],
      status: :implemented,
      files: ["apps/provisioner/app/controllers/sandboxes_controller.rb", "apps/provisioner/app/controllers/harnesses_controller.rb", "apps/provisioner/app/services/signed_lease.rb"],
      note: "Provisioner accepts only Broker-signed lease operations and makes no policy or routing decisions."
    ),
    Rule.new(
      id: "PROV-SANDBOX-COMPUTE-CAPABILITY",
      spec: "spec/3_provisioner.md#provisioner",
      sentences: [
        "**Sandbox compute.** Choose a qualifying compute surface, start the requested runtime with the sandbox's own identity and prepare its workspace.",
        "Start from the project's newest snapshot for that runtime, check out the requested refs through the sandbox's git grant (or the session's ephemeral scratch Git store), rerun setup if any commit differs, start any declared services, and run resume.",
        "Run any requested command, stream live output (supporting `until` readiness matching), and report its state and output.",
        "Before teardown on exit or failure, collect any declared `artifacts` globs (within a size cap) into durable plane storage.",
        "Return a sandbox endpoint when interactive access is needed, and release the sandbox according to the requested lifetime rather than on every command exit."
      ],
      status: :implemented,
      files: [
        "apps/provisioner/app/services/sandbox_mcp_service.rb",
        "apps/provisioner/app/services/sandbox_service_manager.rb",
        "apps/provisioner/app/services/surface_placement_service.rb",
        "apps/provisioner/app/services/scratch_git_store.rb",
        "apps/provisioner/app/services/artifact_store.rb",
        "runtime/src/workspace.rs",
        "runtime/src/scripts.rs",
        "apps/provisioner/test/integration/compute_surfaces_and_services_test.rb",
        "runtime/tests/surfaces_services_and_harness_adapter_test.rs"
      ],
      note: "Unified sandbox MCP tools, multi-surface placement, snapshot commit diff setup rerun, declared background services with readiness/suspend/wake lifecycle, scratch Git checkout, live log streaming with until, and pre-teardown artifact capture are implemented."
    ),
    Rule.new(
      id: "PROV-HOSTED-HARNESS-PLACEMENT",
      spec: "spec/3_provisioner.md#provisioner",
      sentences: [
        "**Hosted harness placement.** Place the harness on a harness host on an allowed surface.",
        "Start it through the adapter with the session's identity and only the configured endpoints.",
        "This operation neither creates nor requires a sandbox."
      ],
      status: :implemented,
      files: [
        "apps/provisioner/app/services/hosted_harness_placement_service.rb",
        "apps/provisioner/app/controllers/surfaces_controller.rb",
        "apps/provisioner/app/controllers/harnesses_controller.rb",
        "apps/provisioner/app/services/harness_lease.rb",
        "runtime/src/harness.rs",
        "runtime/src/harness_adapter.rs",
        "apps/provisioner/test/integration/compute_surfaces_and_services_test.rb",
        "runtime/tests/surfaces_services_and_harness_adapter_test.rs"
      ],
      tags: [:every_harness],
      note: "HostedHarnessPlacementService and runtime/src/harness_adapter.rs place hosted harnesses on allowed compute surfaces through uniform adapters with session identity and only configured endpoints, without creating or requiring a sandbox."
    ),
    Rule.new(
      id: "PROV-LEASE-ENFORCEMENT",
      spec: "spec/3_provisioner.md#provisioner",
      sentences: [
        "For leased work the provisioner checks the lease before starting or waking, places only within its constraints and stops work at expiry unless renewed.",
        "It reports failure, suspension and termination for release."
      ],
      status: :implemented,
      files: [
        "apps/provisioner/app/services/signed_lease.rb",
        "apps/provisioner/app/services/sandbox_lease.rb",
        "apps/provisioner/app/services/harness_lease.rb",
        "runtime/src/lease.rs",
        "apps/provisioner/test/integration/spec_contradictions_test.rb"
      ],
      note: "CONTRADICTION: ManagedSandboxesController#wake wakes a suspended ManagedSandbox without verifying a signed broker compute lease."
    ),
    Rule.new(
      id: "PROV-HOSTED-LEASE-RENEWAL",
      spec: "spec/3_provisioner.md#provisioner",
      sentences: [
        "The broker renews one-hour compute leases for active hosted harnesses and their active workspaces before expiry, including during a single long invocation or command.",
        "If renewal stops, the runtime stops work at the last confirmed expiry.",
        "Renewal preserves session budgets, explicit time limits and the original deadlines of standalone commands."
      ],
      status: :todo,
      note: "Keep active work running with bounded, renewable leases and retain an expiry for abandoned work."
    ),
    Rule.new(
      id: "PROV-HOSTED-HARNESS-IDLE",
      spec: "spec/3_provisioner.md#provisioner",
      sentences: [
        "A hosted harness suspends after its own idle threshold even with a pane attached, closing its session identity and keeping its conversation state until woken or archived."
      ],
      status: :todo,
      note: "An idle attached pane still prevents suspension."
    ),
    Rule.new(
      id: "PROV-SUSPEND-WAKE-LIFECYCLE",
      spec: "spec/3_provisioner.md#provisioner",
      sentences: [
        "It stops, suspends, wakes, and deletes sandboxes and hosted harnesses independently and releases their resources.",
        "Suspend and wake are available where the sandbox runtime supports them: suspending a sandbox stops the sandbox to free CPU and memory while keeping its disk on the compute surface with no live identity on disk (without stopping an attached hosted harness); waking opens a fresh sandbox identity, starts the sandbox from its saved disk, starts any declared services, runs the project's resume script, and reopens the sandbox endpoint."
      ],
      status: :implemented,
      files: [
        "apps/provisioner/app/models/managed_sandbox.rb",
        "apps/provisioner/app/services/sandbox_lifecycle_service.rb",
        "apps/provisioner/app/services/sandbox_mcp_service.rb",
        "apps/provisioner/app/controllers/managed_sandboxes_controller.rb",
        "apps/provisioner/db/migrate/20261215020000_add_suspend_wake_to_managed_sandboxes.rb",
        "apps/provisioner/test/integration/sandbox_suspend_wake_test.rb"
      ],
      note: "SandboxLifecycleService implements suspend (stopping processes, clearing live identity, preserving workspace disk), transparent/explicit wake with fresh endpoint and resume hook, archive disk deletion, and idle reaping."
    ),
    Rule.new(
      id: "PROV-ARCHIVE-AND-CLEANUP",
      spec: "spec/3_provisioner.md#provisioner",
      sentences: [
        "When a suspended sandbox is archived—because it passed its configured archive threshold, because a compute surface crossed its configured disk-usage threshold (evicting least-recently-used suspended sandboxes first without touching running sandboxes), or on explicit request—the provisioner deletes its disk and any saved harness state.",
        "Before cleanup it preserves the transcript of a hosted harness in durable storage."
      ],
      status: :implemented,
      files: [
        "lib/agent_plane_shared/lifecycle_thresholds.rb",
        "apps/provisioner/app/services/compute_surface.rb",
        "apps/provisioner/app/services/sandbox_lifecycle_service.rb",
        "apps/provisioner/app/controllers/managed_sandboxes_controller.rb",
        "apps/provisioner/db/migrate/20261215050000_add_archive_and_snapshot_fields_to_managed_sandboxes.rb",
        "apps/provisioner/test/integration/archive_lru_and_thresholds_test.rb"
      ],
      note: "SandboxLifecycleService implements archive threshold reaping, LRU disk-pressure eviction of suspended sandboxes without touching running sandboxes, explicit archive, durable hosted-harness transcript preservation prior to cleanup, workspace/harness-state deletion, and pinned snapshot release."
    ),
    Rule.new(
      id: "PROV-SNAPSHOT-SCRIPTS",
      spec: "spec/3_provisioner.md#snapshots",
      sentences: [
        "A project names up to three optional workspace files, by default `.agents/setup`, `.agents/services.yaml`, and `.agents/resume` in its primary repository, or overrides them in its project configuration:",
        "**Setup** does finite, repeatable work for a fresh workspace: installing dependencies, building, migrating, seeding.",
        "It must be safe to run again on a workspace it already prepared.",
        "**Services** declaratively defines long-running background processes—such as databases, dev servers, and workers—that stay alive and inspectable across sandbox start and wake.",
        "On Linux sandboxes, the runtime backs these declarations with a standard Linux process supervisor inside the sandbox so agents and operators inspect and restart them with standard tools rather than a custom CLI.",
        "Services carry no per-service secret injection and open no automatic previews; sandboxes use their existing brokered grants and previews remain explicitly requested on demand.",
        "**Resume** does imperative work a disk cannot keep, every time a sandbox starts from a snapshot or wakes, such as anything that needs the sandbox's own identity."
      ],
      status: :implemented,
      files: ["runtime/src/scripts.rs", "runtime/src/snapshot.rs"],
      note: "runtime/src/scripts.rs defines DEFAULT_SETUP_PATH, DEFAULT_RESUME_PATH, DEFAULT_SERVICES_PATH and executes them on snapshot build and sandbox start/wake."
    ),
    Rule.new(
      id: "PROV-SNAPSHOT-CATALOG-OVERRIDE",
      spec: "spec/3_provisioner.md#snapshots",
      sentences: [
        "Checked-in `.agents/setup` and `.agents/resume` in the repository are preferred; for external repositories an operator cannot commit to, `setup` and `resume` may be declared in the project's catalog directory (`projects/<slug>/setup`, `projects/<slug>/resume`, or inline in `projects/<slug>/project.yml`) instead, using simple override (repo script when present, otherwise catalog script) with no hidden mutable setup state stored in the provisioner."
      ],
      status: :implemented,
      files: [
        "lib/agent_plane_shared/template_catalog.rb",
        "apps/broker/app/models/sandbox_lease.rb",
        "apps/provisioner/app/services/sandbox_lease.rb",
        "runtime/src/lease.rs",
        "runtime/src/scripts.rs",
        "runtime/src/snapshot.rs",
        "runtime/src/workspace.rs",
        "runtime/tests/setup_override_test.rs"
      ],
      note: "Repo .agents/setup and .agents/resume take precedence; projects.yml setup/resume fallbacks are signed into broker leases and executed in-guest without polluting /workspace/repo."
    ),
    Rule.new(
      id: "PROV-SANDBOX-MCP-INSTRUCTIONS",
      spec: "spec/3_provisioner.md#sandbox-compute-tools",
      sentences: [
        "In its MCP `initialize` `instructions`, the sandbox capability advertises the session's active `network` policy, `granted` and `requestable` compute bounds, allowed features, snapshot status (warm project snapshot or bare base image), and how to unblock via `requestable` or (when granted) [`propose_catalog_change`](6_capabilities.md#catalog-change-proposals).",
        "Because sandbox-less sessions do not connect to the sandbox capability, they pay zero prompt overhead."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/controllers/mcp_controller.rb",
        "apps/provisioner/app/controllers/sandbox_mcp_controller.rb",
        "apps/provisioner/app/services/sandbox_mcp_service.rb",
        "apps/provisioner/test/integration/sandbox_instructions_and_setup_test.rb"
      ],
      note: "Provisioner /mcp/sandbox initialize returns instructions advertising active network policy, granted/requestable bounds, features, snapshot status, and conditional unblock guidance."
    ),
    Rule.new(
      id: "PROV-SNAPSHOT-BUILD",
      spec: "spec/3_provisioner.md#snapshots",
      sentences: [
        "The provisioner builds a snapshot as a standalone sandbox in the project, launched with the template the project names for snapshot builds.",
        "The sandbox starts from the project's newest snapshot for that runtime, or from the runtime's base when there is none, checks out the default branches, runs setup, and closes its identity.",
        "Only then does the provisioner save its disk, ensuring nothing left on the snapshot disk grants access to any capability.",
        "A build that fails leaves the newest snapshot in place.",
        "Clients ask the dispatcher for a build, for example after a push to a default branch or on a schedule."
      ],
      status: :implemented,
      files: ["runtime/src/snapshot.rs", "runtime/src/base.rs"],
      note: "Snapshot build from base/newest snapshot, atomic promotion on success, and identity-free saved disk implemented in runtime/src/snapshot.rs."
    ),
    Rule.new(
      id: "PROV-SNAPSHOT-ISOLATION-AND-GC",
      spec: "spec/3_provisioner.md#snapshots",
      sentences: [
        "A snapshot belongs to one project and starts sandboxes only in that project.",
        "A sandbox keeps the snapshot it started from until it is archived or ends; a newer snapshot never changes a running or suspended sandbox.",
        "The provisioner garbage-collects a superseded snapshot only when it is not the newest for its project and runtime and no running or suspended sandbox started from it remains."
      ],
      status: :implemented,
      files: ["runtime/src/snapshot.rs"],
      note: "Per-project snapshot isolation, immutable clone binding, and reference-safe GC implemented in runtime/src/snapshot.rs."
    ),
    Rule.new(
      id: "PROV-COMPUTE-SURFACE-ABSTRACTION",
      spec: "spec/3_provisioner.md#compute-surfaces-and-placement",
      sentences: [
        "The provisioner manages one or more compute surfaces and dispatches all sandbox and hosted harness operations through a single compute surface contract.",
        "A compute surface may be a local single-machine host (such as an Apple Silicon MacBook running `smolvm` with zero cluster, namespace, or node-pool configuration, enrolled locally or remotely), an existing external cluster scheduler (such as Nomad or Kubernetes) that also runs non-agent workloads, or an elastic cloud provider.",
        "A compute surface advertises which contract operations it implements—so a surface may serve sandboxes only, hosted harnesses only, or both—and a session's hosted harness and its sandboxes may be placed on different surfaces."
      ],
      status: :implemented,
      files: [
        "apps/provisioner/app/services/compute_surface.rb",
        "apps/provisioner/app/services/compute_surface_registry.rb",
        "apps/provisioner/app/services/surface_placement_service.rb",
        "apps/provisioner/app/services/surface_sandbox_dispatcher.rb",
        "apps/provisioner/app/controllers/surfaces_controller.rb",
        "apps/provisioner/test/integration/surface_live_dispatch_and_reconciliation_test.rb"
      ],
      note: "DB-backed ComputeSurfaceRegistry, operation-based ComputeSurface, SurfacePlacementService, and live dispatch through SurfaceSandboxDispatcher and SandboxMcpService."
    ),
    Rule.new(
      id: "PROV-HARNESS-SANDBOX-VM-SEPARATION",
      spec: "spec/3_provisioner.md#compute-surfaces-and-placement",
      sentences: [
        "A hosted harness never shares a VM with a sandbox: on a compute surface that runs both, every sandbox runs in its own VM or microVM, and the harness runs outside all of them."
      ],
      status: :implemented,
      files: ["runtime/src/machine.rs", "runtime/src/harness/docker.rs", "runtime/src/harness.rs"],
      note: "Every sandbox runs in its own smolvm microVM; hosted harnesses run in separate microVMs or loopback-only Docker containers."
    ),
    Rule.new(
      id: "PROV-NOMAD-NAMESPACES-AND-ACL",
      spec: "spec/3_provisioner.md#nomad-compute-surface",
      sentences: [
        "Continuing control-plane services run in the `services` namespace; ephemeral sandboxes and hosted harnesses are dispatched into the `sandboxes` namespace on their configured node pool, with the placement ACL token restricted solely to `sandboxes` and denied on `services` and `system`."
      ],
      status: :implemented,
      files: ["ap/src/existing.rs", "apps/broker/app/services/nomad_dispatch.rb", "runtime/src/nomad.rs"],
      note: "Control plane runs in `services`; ephemeral workloads dispatch into `sandboxes` with a sandboxes-only Nomad ACL token."
    ),
    Rule.new(
      id: "PROV-NOMAD-DYNAMIC-RESOURCES",
      spec: "spec/3_provisioner.md#nomad-compute-surface",
      sentences: [
        "Per-template CPU and memory requests are honored across enrolled cluster hosts rather than pinned to a single fixed profile, and the access broker reserves and releases the exact requested resources."
      ],
      status: :implemented,
      files: [
        "runtime/src/nomad_resources.rs",
        "runtime/src/nomad.rs",
        "runtime/tests/nomad_dynamic_resources_test.rs"
      ],
      note: "Dynamic Nomad dispatch metadata computes cpu_mhz, memory_mb, cpus, and memory_mib from verified Broker leases while preserving existing dispatch keys."
    ),
    Rule.new(
      id: "PROV-NOMAD-INDEPENDENT-ALLOCATIONS",
      spec: "spec/3_provisioner.md#nomad-compute-surface",
      sentences: [
        "Running sandboxes and hosted harnesses live in independent Nomad allocations, so control-plane restarts and rolling upgrades (`max_parallel = 1`, health checks, `auto_revert`) never interrupt live workloads."
      ],
      status: :implemented,
      files: ["apps/broker/app/services/nomad_dispatch.rb", "ap/src/existing.rs"],
      note: "Sandboxes and hosted harnesses dispatch as independent parameterized batch allocations in `sandboxes`."
    ),
    Rule.new(
      id: "PROV-SURFACE-CAPABILITIES-AND-FILTERING",
      spec: "spec/3_provisioner.md#per-request-placement-and-overflow",
      sentences: [
        "Each compute surface declares its static capabilities—advertised contract operations, supported sandbox runtimes, OS and architecture, features (such as GPUs, Xcode, or browsers), resource limits, and tier (`owned` or `elastic`).",
        "The provisioner does not reimplement cluster scheduling, historical resource learning, or global capacity tracking across heterogeneous surfaces; compute surfaces handle lazy allocation (requests versus limits) and bin-packing natively.",
        "Compute the request's required contract operations dynamically (for example `place_harness` for a hosted harness; `create`, `state`, `exec_bounded`, and `terminate` for a one-shot sandbox; adding `read_file` and `write_file` for an interactive workspace; and `egress_policy`, `snapshot`, `suspend`/`wake`, or `preview_tunnel` when requested) and filter compute surfaces by those operations together with the request's hard requirements (sandbox runtime, resources, features, OS/architecture, tier, and any compute surfaces the template explicitly requires).",
        "Order qualifying surfaces by policy: by default `owned` before `elastic`, or in catalog-backed deployments by an optional hermetic Starlark rule (`rank_surfaces`) evaluated by the access broker when authorizing the candidate surface list.",
        "Ask each candidate surface in order to place that specific request.",
        "A template that requires specific compute surfaces or `tier: owned` keeps its sandboxes and hosted harnesses on them.",
        "To keep a compartment on its own hardware, an operator restricts every template the compartment allows to `tier: owned` or names that hardware's compute surfaces explicitly."
      ],
      status: :implemented,
      files: [
        "apps/provisioner/app/services/compute_surface.rb",
        "apps/provisioner/app/services/compute_surface_contract.rb",
        "apps/provisioner/app/services/surface_placement_service.rb",
        "apps/broker/app/services/surface_placement_authorizer.rb",
        "crates/ap-catalog/src/starlark_policy.rs",
        "apps/broker/test/integration/surface_placement_and_starlark_ranking_test.rb"
      ],
      note: "Dynamic per-request operation derivation, tier: owned filtering, and Broker-evaluated Starlark rank_surfaces policy implemented and tested."
    ),
    Rule.new(
      id: "PROV-OVERFLOW-AND-QUEUEING",
      spec: "spec/3_provisioner.md#per-request-placement-and-overflow",
      sentences: [
        "If a surface has no capacity or is unreachable (for example, an offline laptop), follow the fallback policy: try the next candidate surface (for example, spilling from an `owned` cluster to an `elastic` cloud surface), queue the request by priority until a qualifying surface can take it (releasing the reservation cleanly if cancelled while queued), or fail immediately."
      ],
      status: :todo,
      note: "Multi-surface fallback on capacity/unreachable, priority queueing, and fail-fast policy."
    ),
    Rule.new(
      id: "PROV-SURFACE-CONTRACT",
      spec: "spec/3_provisioner.md#compute-surface-contract",
      sentences: [
        "Every compute surface—whether built-in (local `smolvm`, Nomad, Kubernetes) or an out-of-process JSON-RPC plugin (such as `exe.dev`, Modal, Fly, or Daytona)—implements the same compute surface API and statically advertises which operations it supports.",
        "Both standalone provisioner MCP invocations and broker-authorized workloads dispatch through this contract rather than bypassing it to a single host runtime.",
        "Per-request placement filters surfaces by the operations a request requires and treats unadvertised operations as unsupported.",
        "The provisioner owns per-request placement, durable surface-to-sandbox mapping, crash-recovery and lease-expiry reconciliation (probing `state` and retrying idempotent `terminate` before releasing reservations), workspace preparation (repository checkout, `.agents/setup`, `.agents/resume`, and `artifacts` capture) over the sandbox primitives, and atomic snapshot publication and garbage collection.",
        "Each compute surface owns isolation, resource enforcement, independent lease-deadline enforcement (`expires_at`), provider credentials (never stored in or passed through the provisioner), and its advertised operations.",
        "Every compute surface reports failures as structured errors carrying a reason code, safe message, corrective action, and optional retry delay—never credentials, prompts, or raw upstream bodies."
      ],
      status: :implemented,
      files: [
        "apps/provisioner/app/services/compute_surface_contract.rb",
        "apps/provisioner/app/services/compute_surface.rb",
        "apps/provisioner/app/services/compute_surface_adapter.rb",
        "apps/provisioner/app/services/json_rpc_surface_plugin_driver.rb",
        "apps/provisioner/app/services/surface_sandbox_dispatcher.rb",
        "apps/provisioner/app/services/surface_reconciler_service.rb",
        "apps/provisioner/app/services/surface_snapshot_service.rb",
        "apps/provisioner/test/integration/surface_live_dispatch_and_reconciliation_test.rb",
        "apps/provisioner/test/integration/surface_snapshots_and_lifecycle_test.rb"
      ],
      note: "Full Provisioner compute surface contract wired for standalone MCP and signed leases, with per-op timeouts, orphan reconciliation, atomic snapshot publication/GC, and suspend/wake/egress."
    ),
    Rule.new(
      id: "PROV-SANDBOX-COMPUTE-TOOLS-API",
      spec: "spec/3_provisioner.md#sandbox-compute-tools",
      sentences: [
        "Every sandbox—whether a session's default interactive workspace or an additional one-shot sandbox—is managed and used through the single sandbox capability API provided by the provisioner and authorized by the access broker.",
        "Start an interactive or one-shot sandbox (`command`, `ref`, optional `name`, `features`, `resources`, `priority`, `artifacts`, `supersede_key`, and `wait_seconds` to return inline if fast).",
        "If `supersede_key` is set, cancels any older queued or running sandbox in the same session with that key.",
        "List active and recent sandboxes belonging to the calling session (optionally filtered by state).",
        "Cancel or destroy a queued or running sandbox and close its identity.",
        "Run a command inside an interactive sandbox via its sandbox endpoint.",
        "Read a file from an interactive sandbox workspace via its sandbox endpoint.",
        "Write or edit a file in an interactive sandbox workspace via its sandbox endpoint.",
        "Block until one or more sandboxes reach a terminal state (`finished`, `failed`, `cancelled`) so agents never poll.",
        "Read live or completed output from a sandbox, with optional `tail`/`offset` and `until` pattern matching.",
        "Read a file captured from a sandbox's declared `artifacts` before teardown."
      ],
      status: :implemented,
      files: [
        "apps/provisioner/app/services/sandbox_mcp_service.rb",
        "apps/provisioner/test/integration/sandbox_mcp_test.rb",
        "test/e2e/unified_sandbox_capability_e2e_test.rb"
      ],
      note: "SandboxMcpService exposes all 9 unified sandbox capability tools (create_sandbox with supersede_key/wait_seconds, list_sandboxes, cancel_sandbox, exec, read_file, write_file, wait_sandbox, sandbox_logs with tail/offset/until, and read_sandbox_artifact)."
    )
  ])
end

by_sentence = Hash.new { |h, k| h[k] = [] }
ProvisionerSteps::RULES.each_value do |rule|
  rule.sentences.each { |sentence| by_sentence[sentence] << rule.id }
end

steps(-> { {} }) do
  by_sentence.each do |sentence, ids|
    sensor(SpecRules.escape_cucumber(sentence)) do |_state, *slots|
      ids.each { |id| SpecRules.verify!(id) }
      if slots.empty?
        nil
      elsif slots.size == 1 && slots.first.is_a?(Array) && slots.first.first.is_a?(Array)
        slots.first.drop(1)
      else
        slots.size == 1 ? slots.first : slots
      end
    end
  end
end
