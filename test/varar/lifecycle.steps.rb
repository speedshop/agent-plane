# frozen_string_literal: true

require_relative "spec_rules"

# Traceability and implementation status for spec/7_session-lifecycle.md.
# spec/7_session-lifecycle.md itself stays untouched; status lives here.
module LifecycleSteps
  Rule = SpecRules::Rule

  RULES = SpecRules.register([
    Rule.new(
      id: "LIFECYCLE-STANDALONE-COMMAND",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "A standalone command is not a session.",
        "The dispatcher submits the authenticated launch to the broker for one [sandbox operation](6_capabilities.md#capability-providers), records the command result and closes the sandbox identity when the sandbox ends or fails to start.",
        "No harness, model or transcript is created."
      ],
      status: :implemented,
      files: [
        "ap/src/client.rs",
        "apps/broker/app/services/sandbox_launch.rb",
        "apps/broker/app/services/sandbox_cancellation.rb",
        "runtime/src/engine.rs"
      ],
      note: "Implemented via ap run / ap cancel, SandboxLaunch, and runtime engine."
    ),
    Rule.new(
      id: "LIFECYCLE-START-OR-FOLLOWUP",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "For a session, all placement and lifecycle requests below go through the broker:",
        "A client asks the [dispatcher](2_dispatcher.md) to start a session, or a session schedules a follow-up."
      ],
      status: :someday,
      note: "Client-initiated hosted session start is implemented (apps/dispatcher/app/services/hosted_launch.rb); follow-up session scheduling is todo."
    ),
    Rule.new(
      id: "LIFECYCLE-LAUNCH-VERIFY-AND-DEFERRED-WORKSPACE",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "The dispatcher submits the launch to the [access broker](6_capabilities.md#who-grants) for verification and a session identity.",
        "Only if the launch specifies an eager sandbox does the broker reserve compute, open a sandbox identity and request placement; a deferred workspace materializes on demand on the first sandbox tool call."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/services/hosted_launch.rb",
        "apps/broker/app/services/harness_launch.rb",
        "apps/broker/app/services/workspace_demand.rb",
        "runtime/src/harness/demand.rs"
      ],
      note: "HostedLaunch submits verified launches to Broker and supports on-demand workspace materialization."
    ),
    Rule.new(
      id: "LIFECYCLE-HOSTED-HARNESS-PLACEMENT",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "The dispatcher requests [harness](4_harness.md) placement."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/services/hosted_launch.rb",
        "apps/broker/app/services/harness_launch.rb",
        "runtime/src/harness.rs"
      ],
      note: "Dispatcher requests hosted harness placement through Broker and Provisioner."
    ),
    Rule.new(
      id: "LIFECYCLE-STARTUP-FAILURE-CLEANUP",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "If startup fails, close the identities opened and release the resources acquired, including any sandbox started before the harness failed."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/services/hosted_launch.rb",
        "apps/dispatcher/app/services/session_lifecycle_service.rb",
        "apps/dispatcher/app/services/broker_client.rb",
        "apps/dispatcher/app/controllers/sessions_controller.rb",
        "apps/dispatcher/test/integration/lifecycle_recovery_suspend_cleanup_test.rb"
      ],
      note: "HostedLaunch.start_with_rollback! and SessionLifecycleService.rollback_startup! close opened session and sandbox identities via Broker and notify Provisioner to release any eager sandbox when harness startup fails."
    ),
    Rule.new(
      id: "LIFECYCLE-STATE-HOOK-UPDATES",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "The state hook reports each invocation's state, and the dispatcher updates subscribed clients (and sends notifications where configured)."
      ],
      status: :implemented,
      tags: [:every_harness],
      files: [
        "apps/dispatcher/app/controllers/session_state_hooks_controller.rb",
        "apps/dispatcher/app/controllers/session_states_controller.rb",
        "apps/dispatcher/app/services/state_hook_service.rb",
        "apps/dispatcher/app/services/notification_dispatcher.rb",
        "apps/dispatcher/app/controllers/session_events_controller.rb",
        "apps/dispatcher/test/integration/session_api_and_identity_lifecycle_test.rb"
      ],
      note: "POST /v1/sessions/:id/state_hooks (and /state) persist invocation state via StateHookService, emit state_change SessionEvents for subscribed SSE clients, and dispatch non-blocking HTTP/ntfy notifications via NotificationDispatcher when DISPATCHER_NOTIFY_URL is configured."
    ),
    Rule.new(
      id: "LIFECYCLE-ENCRYPTED-TRANSCRIPT-SAVE",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "The transcript is saved encrypted at rest outside the harness host after every invocation at the latest."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/models/session_transcript.rb",
        "apps/dispatcher/app/services/transcript_cipher.rb",
        "apps/dispatcher/app/models/session_event.rb",
        "apps/dispatcher/app/services/invocation_bridge.rb",
        "apps/dispatcher/app/controllers/session_invocations_controller.rb",
        "apps/dispatcher/test/integration/lifecycle_recovery_suspend_cleanup_test.rb"
      ],
      note: "SessionTranscript encrypts entries with AES-256-GCM in off-host Dispatcher storage on invocation submission and automatically persists completion, failure, and cancellation entries after every invocation."
    ),
    Rule.new(
      id: "LIFECYCLE-CLIENT-ATTACH-AND-WATCH",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "A [client](1_client.md) attaches through the dispatcher or watches through the session API."
      ],
      status: :implemented,
      files: ["apps/dispatcher/app/services/pane_exchange.rb", "runtime/src/harness/pane.rs"],
      note: "Hosted pane attach and session API inspection implemented through Dispatcher."
    ),
    Rule.new(
      id: "LIFECYCLE-ADDITIONAL-SANDBOX-MCP",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "A session with a sandbox compute grant uses the [provisioner's sandbox compute tools](3_provisioner.md#sandbox-compute-tools) through the MCP gateway for both its default workspace and any additional sandboxes against its [compute grant](6_capabilities.md#leases).",
        "When `create_sandbox` is authorized, the access broker mints a child sandbox identity parented to the session's identity (automatically invalidated if the session ends or is revoked) and checks out the requested Git ref or an ephemeral scratch workspace snapshot.",
        "The sandbox capability enforces any `supersede_key`, reports completion, failure, and captured artifacts to the session, and closes the sandbox identity when the resource is released."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/session_identity_revocation.rb",
        "apps/provisioner/app/services/sandbox_mcp_service.rb",
        "apps/provisioner/app/services/scratch_git_store.rb",
        "apps/provisioner/app/services/artifact_store.rb",
        "test/e2e/unified_sandbox_capability_e2e_test.rb"
      ],
      note: "Unified /mcp/sandbox API, parented child sandbox identities with session revocation cascade, supersede_key, ephemeral scratch Git snapshots, and pre-teardown artifact capture are implemented and E2E-tested."
    ),
    Rule.new(
      id: "LIFECYCLE-SANDBOX-RECOVERY",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "If a sandbox is lost, the dispatcher closes its identity, reports any interrupted command as failed and notifies the caller.",
        "It never silently repeats a command.",
        "If the session still needs the workspace, the dispatcher waits for closure confirmation and requests a fresh reservation and identity with the same sandbox grants, starting from the project's newest snapshot (or a preserved disk belonging strictly to the same session).",
        "The harness keeps running and uses the replacement endpoint once ready."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/services/session_lifecycle_service.rb",
        "apps/dispatcher/app/controllers/sessions_controller.rb",
        "apps/dispatcher/app/services/broker_client.rb",
        "apps/dispatcher/test/integration/lifecycle_recovery_suspend_cleanup_test.rb"
      ],
      note: "SessionLifecycleService.recover_sandbox! (POST /v1/sessions/:id/sandbox/recover) waits for broker identity closure confirmation, fails interrupted invocations without retry, rejects cross-session preserved disks, provisions a replacement sandbox from newest snapshot or same-session disk, and keeps the hosted harness running."
    ),
    Rule.new(
      id: "LIFECYCLE-HARNESS-RECOVERY-AND-HANDOFF",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "If a hosted harness is lost, restarts, or is handed off in place to another harness, the dispatcher closes the old session identity, waits for closure confirmation, validates `allowed_harnesses` and the project's inference policy, opens a fresh session identity on the same session, and places the new harness resuming from the transcript and existing sandbox endpoint."
      ],
      status: :implemented,
      tags: [:every_harness],
      files: [
        "apps/dispatcher/app/services/session_lifecycle_service.rb",
        "apps/dispatcher/app/controllers/sessions_controller.rb",
        "apps/dispatcher/app/models/hosted_placement.rb",
        "apps/dispatcher/test/integration/lifecycle_recovery_suspend_cleanup_test.rb",
        "apps/dispatcher/test/integration/handoff_fork_and_transcripts_test.rb"
      ],
      note: "SessionLifecycleService.recover_or_handoff_harness! (POST /v1/sessions/:id/recover and /handoff) validates allowed_harnesses and inference policy, closes the old session identity waiting for closure confirmation, opens a fresh session identity on the same session, and resumes from the encrypted transcript and existing sandbox endpoint."
    ),
    Rule.new(
      id: "LIFECYCLE-SANDBOX-SUSPEND-AND-WAKE",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "**Suspend and wake (separate head and hands policies):** Sandboxes and hosted harnesses suspend independently:",
        "**Sandbox (hands):** When a sandbox has no running command, no active invocation and no tool activity for longer than its configured sandbox idle-suspend threshold—even if a client pane is still attached to the harness—the dispatcher closes that sandbox's identity (refused within one minute) and requests that the provisioner suspend it.",
        "Where the sandbox runtime supports suspend, the provisioner stops the sandbox while keeping its disk on the compute surface with no live identity on disk, freeing CPU and memory.",
        "On the next invocation or tool call, the dispatcher opens a fresh sandbox identity and requests that the provisioner wake the sandbox from its saved disk, run the project's resume script, and reopen the sandbox endpoint."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/services/session_lifecycle_service.rb",
        "apps/dispatcher/app/controllers/sessions_controller.rb",
        "apps/dispatcher/app/controllers/session_invocations_controller.rb",
        "apps/provisioner/app/services/sandbox_lifecycle_service.rb",
        "apps/dispatcher/test/integration/lifecycle_recovery_suspend_cleanup_test.rb"
      ],
      note: "Independent sandbox idle-suspend closes the sandbox identity and suspends via Provisioner even while a client pane is attached, preserving disk without live identity; next invocation or tool activity wakes from saved disk, runs .agents/resume, and reopens the sandbox endpoint."
    ),
    Rule.new(
      id: "LIFECYCLE-HARNESS-SUSPEND-AND-WAKE",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "**Hosted harness (head):** A hosted harness stays running while a client pane is attached to it.",
        "Once no client is attached and the session has been idle past its configured harness idle-suspend threshold, the dispatcher closes the session's identity and requests that the provisioner stop the hosted harness while keeping its conversation state on disk.",
        "On the next invocation or attach request, the dispatcher opens a fresh session identity and restarts the hosted harness from its saved conversation state and transcript."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/services/session_lifecycle_service.rb",
        "apps/dispatcher/app/models/hosted_placement.rb",
        "apps/dispatcher/app/controllers/sessions_controller.rb",
        "apps/dispatcher/app/controllers/session_invocations_controller.rb",
        "apps/dispatcher/test/integration/lifecycle_recovery_suspend_cleanup_test.rb"
      ],
      note: "Hosted harnesses track attached_clients_count, stay running while any client pane is attached, suspend when detached past harness_idle_suspend_seconds with identity closed and state preserved, and restart with a fresh session identity on next invocation or attach."
    ),
    Rule.new(
      id: "LIFECYCLE-ARCHIVE-AND-LRU-EVICTION",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "**Archive and disk reclamation:** A suspended sandbox (and its session's harness state) is archived when it stays suspended past its configured archive threshold, when its compute surface crosses its configured disk-usage threshold (evicting the least-recently-used suspended sandboxes first without touching running sandboxes), or when a client archives the session explicitly.",
        "Archiving deletes the sandbox's disk and saved harness state (releasing any snapshot the sandbox pinned for garbage collection) while keeping the session record and durable transcript readable."
      ],
      status: :implemented,
      files: [
        "apps/provisioner/app/services/sandbox_lifecycle_service.rb",
        "apps/provisioner/app/controllers/managed_sandboxes_controller.rb",
        "apps/provisioner/db/migrate/20261215050000_add_archive_and_snapshot_fields_to_managed_sandboxes.rb",
        "apps/provisioner/test/integration/archive_lru_and_thresholds_test.rb",
        "apps/dispatcher/app/models/hosted_placement.rb",
        "apps/dispatcher/app/controllers/sessions_controller.rb",
        "apps/dispatcher/test/integration/archive_and_reinvocation_policy_test.rb"
      ],
      note: "SandboxLifecycleService implements idle-archive sweep (reap_archive!), LRU disk-pressure eviction of suspended sandboxes only (evict_for_disk_pressure!), disk/harness-state cleanup, and pinned snapshot release; Dispatcher POST /v1/sessions/:id/archive archives explicitly while keeping session and encrypted transcript readable."
    ),
    Rule.new(
      id: "LIFECYCLE-ARCHIVED-SESSION-REINVOCATION",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "Sending a new invocation to an archived session is either refused or resumes from the transcript with a fresh sandbox only if configured."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/services/lifecycle_thresholds.rb",
        "apps/dispatcher/app/models/hosted_placement.rb",
        "apps/dispatcher/app/controllers/session_invocations_controller.rb",
        "apps/dispatcher/test/integration/archive_and_reinvocation_policy_test.rb"
      ],
      note: "SessionInvocationsController enforces archived_session_reinvocation_policy (default refuse with 409 session_archived; resume from durable encrypted transcript with a fresh sandbox when configured via template or plane policy)."
    ),
    Rule.new(
      id: "LIFECYCLE-CONFIGURABLE-THRESHOLDS",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "All lifecycle thresholds—sandbox idle-suspend timeout, harness idle-suspend timeout, archive timeout, and per-surface disk high-water mark—are operator-configurable, with plane defaults that may be overridden per template or compute surface."
      ],
      status: :implemented,
      files: [
        "apps/provisioner/app/services/lifecycle_thresholds.rb",
        "apps/provisioner/app/services/compute_surface.rb",
        "apps/provisioner/test/integration/archive_lru_and_thresholds_test.rb",
        "apps/dispatcher/app/services/lifecycle_thresholds.rb",
        "apps/dispatcher/app/services/template_catalog.rb",
        "apps/dispatcher/test/integration/archive_and_reinvocation_policy_test.rb"
      ],
      note: "LifecycleThresholds resolves plane env defaults (SANDBOX_IDLE_SUSPEND_SECONDS, HARNESS_IDLE_SUSPEND_SECONDS, ARCHIVE_AFTER_SECONDS, DISK_HIGH_WATER_PERCENT, ARCHIVED_SESSION_REINVOCATION_POLICY) with per-template (TemplateCatalog lifecycle:) and per-surface (ComputeSurface) overrides."
    ),
    Rule.new(
      id: "LIFECYCLE-SESSION-END-CLEANUP",
      spec: "spec/7_session-lifecycle.md#session-lifecycle",
      sentences: [
        "A session ends when a client or the session itself ends it.",
        "The dispatcher then closes the session's identity and all of its sandboxes' identities (refused within one minute), and the provisioner preserves the durable transcript and releases and deletes the sandboxes and hosted harness."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/services/session_lifecycle_service.rb",
        "apps/dispatcher/app/controllers/sessions_controller.rb",
        "apps/provisioner/app/services/sandbox_mcp_service.rb",
        "apps/provisioner/app/services/sandbox_lifecycle_service.rb",
        "apps/dispatcher/test/integration/lifecycle_recovery_suspend_cleanup_test.rb",
        "apps/provisioner/test/integration/session_end_cleanup_test.rb"
      ],
      note: "DELETE /v1/sessions/:id and POST /v1/sessions/:id/end (client- or session-initiated) close session and sandbox identities via Broker, notify Provisioner to preserve the durable transcript and delete workspace/harness state, and keep the encrypted transcript readable."
    )
  ])
end

by_sentence = Hash.new { |h, k| h[k] = [] }
LifecycleSteps::RULES.each_value do |rule|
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
