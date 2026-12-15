# frozen_string_literal: true

require_relative "spec_rules"

# Traceability and implementation status for spec/2_dispatcher.md.
# spec/2_dispatcher.md itself stays untouched; status lives here.
module DispatcherSteps
  Rule = SpecRules::Rule

  RULES = SpecRules.register([
    Rule.new(
      id: "DISP-SESSION-SANDBOX-REGISTRY",
      spec: "spec/2_dispatcher.md#dispatcher",
      sentences: [
        "The session and sandbox registry: every session and sandbox, its state, harness and where it runs, project, repositories, sandbox runtime, compute surface, cost/usage, and what started it: an operator and their client, or another session."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/models/hosted_placement.rb",
        "apps/dispatcher/app/models/sandbox_operation.rb",
        "apps/dispatcher/app/models/session_usage.rb",
        "apps/dispatcher/app/controllers/sessions_controller.rb",
        "apps/dispatcher/app/controllers/sandboxes_controller.rb",
        "apps/dispatcher/app/controllers/session_usages_controller.rb",
        "apps/dispatcher/test/integration/session_sandbox_registry_test.rb"
      ],
      note: "Session and sandbox registry in apps/dispatcher records and exposes state, harness and harness_host, project, repositories, sandbox_runtime, compute_surface, cumulative usage/cost_usd (reported by Broker or operator), and starter metadata (operator/client or parent session)."
    ),
    Rule.new(
      id: "DISP-SESSION-API",
      spec: "spec/2_dispatcher.md#dispatcher",
      sentences: [
        "The session API: start, list, inspect, submit and cancel structured invocations, stream transcript events over SSE or WebSocket, read the transcript, get an attach handle, suspend, archive, end.",
        "A client may also start, list, inspect, and cancel standalone sandboxes in a project without starting a session or harness, and ask for a new [snapshot](3_provisioner.md#snapshots) of a project."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/config/routes.rb",
        "apps/dispatcher/app/controllers/sessions_controller.rb",
        "apps/dispatcher/app/controllers/session_invocations_controller.rb",
        "apps/dispatcher/app/controllers/session_events_controller.rb",
        "apps/dispatcher/app/controllers/session_transcripts_controller.rb",
        "apps/dispatcher/app/controllers/sandboxes_controller.rb",
        "apps/dispatcher/app/controllers/project_snapshots_controller.rb",
        "apps/dispatcher/test/integration/session_api_and_identity_lifecycle_test.rb"
      ],
      note: "Complete session API (start, list, inspect, structured invocations & cancel, SSE event stream, encrypted transcript read, attach handle, suspend, archive, end), standalone sandbox API, and project snapshot trigger endpoints (/v1/projects/:id/snapshots and /v1/snapshots)."
    ),
    Rule.new(
      id: "DISP-PROJECT-MODEL",
      spec: "spec/2_dispatcher.md#dispatcher",
      sentences: [
        "Each project belongs to one compartment, carries its own repositories, inference policy, default template, setup, services, and resume configuration, and the template its snapshots are built with, and tracks its associated sessions and sandboxes.",
        "A project is declared in the template catalog or created from a [project rule](#launching-by-repository).",
        "A declared `scratch` project and compartment with an explicit inference policy handles launches that require no repository."
      ],
      status: :implemented,
      files: ["apps/dispatcher/app/models/project.rb", "apps/dispatcher/app/controllers/projects_controller.rb", "apps/dispatcher/app/services/template_catalog.rb"],
      note: "Needs multi-project/compartment registry and declared `scratch` project in Dispatcher."
    ),
    Rule.new(
      id: "DISP-TEMPLATE-CATALOG",
      spec: "spec/2_dispatcher.md#dispatcher",
      sentences: [
        "The template catalog (a stand-alone Git repository loaded at a reviewed revision shared with the access broker).",
        "A template may be reusable across projects—scoping its workspace and grants to the launch's project and repositories—or pinned to specific projects or compartments.",
        "Templates supply instructions (`AGENTS.md`) and skills uniformly to every supported harness on its harness host, inside a read-only path readable within the harness's confinement boundary.",
        "Templates are validated by plane-wide rules (including checking that every model in a template's model set is available on an allowed route and that its default model is in its model set)."
      ],
      status: :implemented,
      files: ["apps/dispatcher/app/services/template_catalog.rb", "apps/dispatcher/app/controllers/projects_controller.rb"],
      tags: [:every_harness],
      note: "Needs Git template catalog loader, uniform read-only AGENTS.md/skills delivery, and plane-wide template validation."
    ),
    Rule.new(
      id: "DISP-STATE-HOOKS",
      spec: "spec/2_dispatcher.md#dispatcher",
      sentences: [
        "State hooks and client updates: per-harness state hooks report invocation transitions (`running`, `needs input`, `needs approval`, `finished`, `failed`) to the dispatcher, which persists session state and publishes updates to subscribed clients (and notifications out where configured)."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/controllers/session_states_controller.rb",
        "apps/dispatcher/app/models/session_state.rb",
        "test/e2e/story_a_t3_e2e_test.rb"
      ],
      tags: [:every_harness],
      note: "Per-harness state hooks persisted and readable via /v1/sessions/:id/state."
    ),
    Rule.new(
      id: "DISP-DURABLE-TRANSCRIPTS",
      spec: "spec/2_dispatcher.md#dispatcher",
      sentences: [
        "Durable transcripts: session transcripts are persisted encrypted at rest apart from any harness host or sandbox, backed up to storage that no session, dispatcher, or other untrusted component can delete or overwrite, and remain readable after compute resources are archived, ended, or repaved."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/controllers/session_transcripts_controller.rb",
        "apps/dispatcher/app/models/transcript_entry.rb",
        "test/e2e/story_a_t3_e2e_test.rb"
      ],
      note: "AES-256-GCM encrypted off-host transcripts persisted in Dispatcher via /v1/sessions/:id/transcript."
    ),
    Rule.new(
      id: "DISP-ACCESS-REQUEST-STATE",
      spec: "spec/2_dispatcher.md#dispatcher",
      sentences: [
        "The state of its sessions' access requests, as the access broker reports them.",
        "An invocation waiting on one is in `needs approval`."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/db/migrate/20261215080000_create_session_access_requests.rb",
        "apps/dispatcher/app/models/session_access_request.rb",
        "apps/dispatcher/app/controllers/session_access_requests_controller.rb",
        "apps/dispatcher/app/services/state_hook_service.rb",
        "apps/dispatcher/app/models/hosted_placement.rb",
        "apps/dispatcher/test/integration/access_request_state_sync_test.rb"
      ],
      note: "Dispatcher syncs broker-reported access-request states via /v1/sessions/:id/access_requests, transitions waiting invocations to needs_approval with approval_url in SSE events and GET /v1/sessions/:id, and transitions cleanly back to running/failed on resolution."
    ),
    Rule.new(
      id: "DISP-INVOCATION-TUNNELING",
      spec: "spec/2_dispatcher.md#dispatcher",
      sentences: [
        "Tunnels and adapts clients to send and receive results of invocations to their harnesses."
      ],
      status: :implemented,
      files: ["apps/dispatcher/app/services/invocation_bridge.rb", "apps/dispatcher/app/controllers/session_invocations_controller.rb"],
      tags: [:every_harness],
      note: "InvocationBridge in apps/dispatcher tunnels structured invocations from clients to harness adapters."
    ),
    Rule.new(
      id: "DISP-IDENTITY-LIFECYCLE",
      spec: "spec/2_dispatcher.md#dispatcher",
      sentences: [
        "The dispatcher is the only component that knows which session or sandbox is about to start, so at launch it forwards the authenticated launch and policy reference to the [access broker](6_capabilities.md#who-grants), which verifies them, opens only the required identities and issues their grants.",
        "For an additional or standalone sandbox, it opens a separate sandbox identity with the template's sandbox grants (or a narrower subset).",
        "It closes each sandbox's identity when that sandbox suspends, ends, or fails to start, and closes the session's identity and all of its sandboxes' identities when the session suspends, ends, or fails to launch.",
        "When a harness or sandbox wakes or is replaced, it opens a new identity only after the access broker confirms the old one is closed."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/services/hosted_launch.rb",
        "apps/dispatcher/app/services/session_lifecycle_service.rb",
        "apps/dispatcher/app/controllers/sessions_controller.rb",
        "apps/dispatcher/app/controllers/session_sandboxes_controller.rb",
        "apps/dispatcher/app/controllers/sandboxes_controller.rb",
        "apps/dispatcher/app/models/sandbox_operation.rb",
        "apps/dispatcher/test/integration/session_api_and_identity_lifecycle_test.rb"
      ],
      note: "Dispatcher forwards verified launches to Broker, tracks separate identities and narrower template grants for additional/standalone sandboxes, closes individual sandbox identities on suspend/end/start-failure and session + all sandbox identities on session suspend/end/launch-failure, and refuses to open wake/replacement identities until Broker confirms old identity closure."
    ),
    Rule.new(
      id: "DISP-INTERCOM-SCOPING",
      spec: "spec/2_dispatcher.md#dispatcher",
      sentences: [
        "Intercom state and discovery scoped strictly to a single project, so sessions in any other project or compartment cannot read or post to that intercom."
      ],
      status: :someday,
      note: "Deferred (Someday/Maybe): project-scoped intercom."
    ),
    Rule.new(
      id: "DISP-CAPABILITY-OPERATIONS",
      spec: "spec/2_dispatcher.md#dispatcher",
      sentences: [
        "It requests [capability operations](6_capabilities.md#capability-providers) through the broker, records their results and coordinates cleanup.",
        "It never hands a provider a whole launch."
      ],
      status: :implemented,
      files: ["apps/dispatcher/app/services/broker_client.rb", "apps/dispatcher/app/services/hosted_launch.rb", "apps/dispatcher/app/services/sandbox_launch.rb"],
      note: "Dispatcher submits scoped capability operations through apps/broker and never hands launches directly to Provisioner."
    ),
    Rule.new(
      id: "DISP-PANE-TUNNEL",
      spec: "spec/2_dispatcher.md#dispatcher",
      sentences: [
        "When a terminal client asks to attach, it returns an attach handle and tunnels the connection to that one pane.",
        "No client reaches a harness host any other way."
      ],
      status: :implemented,
      files: ["apps/dispatcher/app/services/pane_exchange.rb", "ap/src/client/pane.rs", "runtime/src/harness/pane.rs"],
      note: "Dispatcher exchanges Broker-signed pane tokens and tunnels terminal clients strictly to the session's pane."
    ),
    Rule.new(
      id: "DISP-LAUNCH-RESOLVE-PROJECT",
      spec: "spec/2_dispatcher.md#launching-by-repository",
      sentences: [
        "A client starts a session with as little as a repository and a prompt.",
        "**Project.** A declared project that holds the repository.",
        "Otherwise, the first project rule in the template catalog that matches the repository's owner and, if the rule names one, its visibility.",
        "The dispatcher creates a project from that rule, in the rule's compartment, with the rule's inference policy and default template, and keeps it in the project list.",
        "A repository that matches no rule is refused, so a repository never reaches a compartment that an operator did not choose for it."
      ],
      status: :implemented,
      files: ["apps/dispatcher/app/controllers/projects_controller.rb", "apps/dispatcher/app/services/template_catalog.rb", "apps/dispatcher/test/integration/compartment_isolation_test.rb"],
      note: "Dispatcher resolves repositories against declared projects and project_rules and refuses unmatched repositories fail-closed."
    ),
    Rule.new(
      id: "DISP-LAUNCH-RESOLVE-TEMPLATE",
      spec: "spec/2_dispatcher.md#launching-by-repository",
      sentences: [
        "**Template.** The launch's template if it names one, otherwise the project's default template.",
        "The usual rules still apply: the template must be allowed in the project's compartment."
      ],
      status: :implemented,
      files: ["apps/dispatcher/app/services/template_catalog.rb", "apps/dispatcher/app/services/hosted_launch.rb", "apps/dispatcher/test/integration/compartment_isolation_test.rb"],
      note: "Template resolution enforces allowed_compartments and allowed_projects allowlists across dispatcher and broker."
    ),
    Rule.new(
      id: "DISP-LAUNCH-RESOLVE-MODEL-ROUTE",
      spec: "spec/2_dispatcher.md#launching-by-repository",
      sentences: [
        "**Model and route (session launches only).** The dispatcher uses the project's `inference_policy` unless it is `unrestricted`, in which case it uses the template's policy.",
        "An omitted policy defaults to `unrestricted`.",
        "The selected model (including the default) must belong to the template's model set, and its route must accept the effective policy and permit the selected harness via `allowed_harnesses`.",
        "A route that lists `inference_policies` accepts only those policies; a missing or empty list imposes no restriction.",
        "The dispatcher refuses the launch if any check fails."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/services/template_catalog.rb",
        "apps/dispatcher/app/services/hosted_launch.rb",
        "apps/dispatcher/app/controllers/models_controller.rb",
        "test/e2e/story_a_t3_e2e_test.rb"
      ],
      tags: [:every_harness],
      note: "Dispatcher resolves effective inference_policy, validates template model_set and route allowed_harnesses, and refuses invalid launches."
    ),
    Rule.new(
      id: "DISP-FOLLOWUP-AND-INTERCOM-ISOLATION",
      spec: "spec/2_dispatcher.md#launching-by-repository",
      sentences: [
        "With the corresponding toolkit and grant, a session can reach the dispatcher as an MCP tool (through the capabilities layer, not directly), to schedule a follow-up session.",
        "A follow-up session gets its own template's granted scope and new identities, in the scheduling session's compartment, and records the same operator as who started it.",
        "It inherits zero privileges, credentials, or temporary approved grants from the session that scheduled it and cannot override its template's grants or target another compartment.",
        "The same holds for anything a session asks of another over the intercom."
      ],
      status: :someday,
      note: "Deferred (Someday/Maybe): follow-up sessions via MCP and intercom."
    )
  ])
end

by_sentence = Hash.new { |h, k| h[k] = [] }
DispatcherSteps::RULES.each_value do |rule|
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
