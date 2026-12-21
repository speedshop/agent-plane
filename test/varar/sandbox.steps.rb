# frozen_string_literal: true

require_relative "spec_rules"

module SandboxSteps
  Rule = SpecRules::Rule

  RULES = SpecRules.register([
    Rule.new(
      id: "SANDBOX-PROJECT-AND-SESSION-OWNERSHIP",
      spec: "spec/5_sandbox.md#sandbox",
      sentences: [
        "Every sandbox belongs to a project, and optionally to a session."
      ],
      status: :implemented,
      files: ["apps/broker/app/services/sandbox_launch.rb", "apps/broker/app/services/workspace_demand.rb"],
      note: "Standalone sandboxes belong to a project; session workspaces belong to both a project and a session."
    ),
    Rule.new(
      id: "SANDBOX-COMMAND-VS-LIFETIME",
      spec: "spec/5_sandbox.md#sandbox",
      sentences: [
        "A command finishing and a sandbox ending are separate events.",
        "A launch can request cleanup when a command exits, or keep the workspace for later commands within its authorized lifetime."
      ],
      status: :implemented,
      files: ["runtime/src/engine.rs", "runtime/src/workspace.rs", "apps/broker/app/services/sandbox_launch.rb"],
      note: "Standalone runs clean up on exit while session sandboxes keep their workspace alive across tool calls."
    ),
    Rule.new(
      id: "SANDBOX-MULTI-SANDBOX-PER-SESSION",
      spec: "spec/5_sandbox.md#sandbox",
      sentences: [
        "A session may use several sandboxes, for example to edit code and run tests in parallel, each with its own sandbox identity and lease."
      ],
      status: :someday,
      note: "Deferred (Someday/Maybe): multiple concurrent sandboxes per session."
    ),
    Rule.new(
      id: "SANDBOX-STANDALONE-API-APP",
      spec: "spec/5_sandbox.md#sandbox",
      sentences: [
        "An API client may launch an app directly in a project without a session."
      ],
      status: :someday,
      note: "Deferred (Someday/Maybe): standalone app launches by an API client without a session."
    ),
    Rule.new(
      id: "SANDBOX-SNAPSHOT-OR-PREPARED-BASE",
      spec: "spec/5_sandbox.md#sandbox",
      sentences: [
        "Every sandbox in a project starts from that project's newest [snapshot](3_provisioner.md#snapshots) for its sandbox runtime (or from a sealed prepared base when no snapshot exists), so dependencies and builds are already in its workspace."
      ],
      status: :implemented,
      files: [
        "runtime/src/base.rs",
        "runtime/src/snapshot.rs",
        "runtime/src/scripts.rs",
        "runtime/src/workspace.rs",
        "runtime/tests/setup_override_test.rs"
      ],
      note: "Per-project snapshots and sealed prepared base start with repo-first .agents/setup or projects.yml setup fallback implemented."
    ),
    Rule.new(
      id: "SANDBOX-DEFERRED-WORKSPACE",
      spec: "spec/5_sandbox.md#sandbox",
      sentences: [
        "Hosted sessions authorized for workspace tools may also launch with a deferred workspace—starting inference before any sandbox exists and waiting for on-demand placement on the first workspace tool call—while sessions without workspace authority receive no workspace tools."
      ],
      status: :implemented,
      files: ["runtime/src/harness/demand.rs", "apps/broker/app/services/workspace_demand.rb"],
      note: "Hosted harnesses support on-demand workspace materialization via demand.rs and WorkspaceDemand."
    ),
    Rule.new(
      id: "SANDBOX-GIT-ONLY-HANDOFF",
      spec: "spec/5_sandbox.md#sandbox",
      sentences: [
        "Workspace handoff between sandboxes happens only via Git: an additional sandbox checks out a repository ref through its git sandbox grant rather than mounting or copying another sandbox's filesystem.",
        "To run a sandbox against uncommitted edits without polluting upstream remotes or requiring upstream push grants, a session may snapshot its current workspace as a detached Git tree pushed to a plane-internal ephemeral Git store scoped to that session (explicitly or automatically when `create_sandbox` omits `ref`)."
      ],
      status: :implemented,
      files: [
        "apps/provisioner/app/services/scratch_git_store.rb",
        "apps/provisioner/app/services/sandbox_mcp_service.rb",
        "apps/provisioner/test/integration/sandbox_mcp_test.rb",
        "test/e2e/unified_sandbox_capability_e2e_test.rb"
      ],
      note: "Session-scoped ephemeral scratch Git store snapshots uncommitted workspace edits as detached Git trees without touching upstream remotes and checks them out in isolated child sandboxes."
    ),
    Rule.new(
      id: "SANDBOX-ISOLATION-BOUNDARY",
      spec: "spec/5_sandbox.md#sandbox",
      sentences: [
        "Every runtime keeps a sandbox out of other sandboxes' filesystems and processes (including other sandboxes belonging to the same session), out of every harness host, and out of the compute surface's own files and credentials."
      ],
      status: :implemented,
      files: [
        "runtime/src/machine.rs",
        "runtime/src/harness/docker.rs",
        "harnesses/guest/src/container.rs",
        "apps/provisioner/app/services/sandbox_isolation_runner.rb",
        "apps/provisioner/app/services/sandbox_mcp_service.rb",
        "apps/provisioner/app/services/sandbox_service_manager.rb",
        "apps/provisioner/app/services/sandbox_lifecycle_service.rb",
        "apps/provisioner/test/integration/sandbox_isolation_boundary_test.rb",
        "apps/provisioner/test/integration/spec_contradictions_test.rb"
      ],
      note: "All untrusted sandbox commands, hooks, and services run strictly inside isolated runtime/OS/container sandboxes (smolvm/bwrap/seatbelt/docker) with stripped env, network isolation, and fail-closed enforcement."
    ),
    Rule.new(
      id: "SANDBOX-DISABLE-OUTBOUND-NETWORK",
      spec: "spec/5_sandbox.md#sandbox",
      sentences: [
        "By default, a sandbox has no direct outbound network access so only explicitly granted brokered endpoints remain reachable; a template may opt in via `grants.sandbox.granted.network` (`none`, `public`, a list of public hosts/wildcards, or `{public, private, deny}`)."
      ],
      status: :implemented,
      files: [
        "lib/agent_plane_shared/template_catalog.rb",
        "apps/broker/app/models/sandbox_lease.rb",
        "apps/provisioner/app/services/sandbox_lease.rb",
        "runtime/src/lease.rs",
        "runtime/src/workspace.rs",
        "runtime/src/machine.rs"
      ],
      note: "Sandboxes default to zero direct outbound network; templates opt in via grants.sandbox.*.network signed into the broker lease and enforced by smolvm flags."
    ),
    Rule.new(
      id: "SANDBOX-UNIFIED-API",
      spec: "spec/5_sandbox.md#sandbox-endpoint",
      sentences: [
        "Every sandbox—whether a session's default interactive workspace or an additional one-shot sandbox—is managed and used through the [provisioner's sandbox compute tools](3_provisioner.md#sandbox-compute-tools) reached via the MCP gateway and authorized by the access broker under the session's compute grant."
      ],
      status: :implemented,
      files: [
        "apps/provisioner/app/controllers/sandbox_mcp_controller.rb",
        "apps/provisioner/app/services/sandbox_mcp_service.rb",
        "apps/broker/app/controllers/mcp_controller.rb",
        "gateways/mcp/mcp.go",
        "test/e2e/unified_sandbox_capability_e2e_test.rb"
      ],
      note: "All 9 unified sandbox compute tools (interactive and one-shot) are served at provisioner /mcp/sandbox via gateways/mcp and authorized by Access Broker."
    ),
    Rule.new(
      id: "SANDBOX-ENDPOINT-ISOLATION",
      spec: "spec/5_sandbox.md#sandbox-endpoint",
      sentences: [
        "Under the hood, a running sandbox is reached only through its authenticated sandbox endpoint, which runs a command, reads a file, or writes a file in the workspace, and returns the result.",
        "It accepts calls only from its session's identity (or broker-authorized sandbox capability token).",
        "A sandbox cannot call the harness, the dispatcher, or the gateways, and it cannot read the harness's context."
      ],
      status: :implemented,
      files: [
        "runtime/src/workspace.rs",
        "harnesses/guest/src/sandbox_tool.rs",
        "apps/provisioner/test/integration/spec_contradictions_test.rb"
      ],
      note: "CONTRADICTION: Provisioner SandboxCapabilityToken falls back to hardcoded 'dev-sandbox-capability-secret' when PROVISIONER_SANDBOX_CAPABILITY_SECRET is unset."
    ),
    Rule.new(
      id: "SANDBOX-OPERATOR-CAPABILITY-API",
      spec: "spec/5_sandbox.md#sandbox-endpoint",
      sentences: [
        "Authenticated operator clients reach a session's running sandbox directly through the MCP gateway's sandbox compute tools (`read_file`, `write_file`, and `exec`) with a broker-issued operator token, rather than through client-specific workspace or Git routes in the dispatcher."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/controllers/mcp_controller.rb",
        "apps/broker/test/integration/operator_sandbox_mcp_token_test.rb",
        "apps/provisioner/app/services/sandbox_mcp_service.rb",
        "apps/provisioner/test/integration/sandbox_mcp_runtime_fallback_test.rb",
        "runtime/src/workspace.rs"
      ],
      note: "Operator clients mint a sandbox-scoped MCP token via Broker POST /v1/mcp/operator_tokens and call read_file/write_file/exec directly through gateways/mcp -> Provisioner /mcp/sandbox -> runtime /v1/sandboxes/:id/tools."
    ),
    Rule.new(
      id: "SANDBOX-ARTIFACT-RETURN",
      spec: "spec/5_sandbox.md#artifact-return",
      sentences: [
        "A `create_sandbox` call may declare `artifacts` (a list of path globs such as `tmp/screenshots/**` or `junit.xml`).",
        "Right before the provisioner tears down a sandbox—whether its command passed or failed—it copies matching files (within an operator-configured size cap) into durable plane storage keyed by sandbox ID and records their manifest on the sandbox result.",
        "The harness inspects captured files through `read_sandbox_artifact`, treating them as untrusted data without ever mounting or sharing filesystems between sandboxes."
      ],
      status: :implemented,
      files: [
        "apps/provisioner/app/services/artifact_store.rb",
        "apps/provisioner/app/models/sandbox_artifact.rb",
        "apps/provisioner/app/services/sandbox_mcp_service.rb",
        "test/e2e/unified_sandbox_capability_e2e_test.rb"
      ],
      note: "Provisioner captures declared artifacts globs before teardown on both pass and fail within operator size caps and exposes read_sandbox_artifact as untrusted data."
    ),
    Rule.new(
      id: "SANDBOX-SEPARATE-IDENTITY",
      spec: "spec/5_sandbox.md#sandbox-identity",
      sentences: [
        "Each sandbox has its own identity, apart from any session's."
      ],
      status: :implemented,
      files: ["runtime/src/workspace.rs", "apps/broker/app/services/sandbox_launch.rb"],
      note: "Each sandbox receives its own workspace_token/lease distinct from the session's harness identity."
    ),
    Rule.new(
      id: "SANDBOX-GRANTS-AND-STAND-INS",
      spec: "spec/5_sandbox.md#sandbox-identity",
      sentences: [
        "It holds only the grants the template marks as sandbox grants (or a narrower subset for an additional or standalone sandbox), for what must happen inside the sandbox:",
        "the git remote, for the sandbox's repositories",
        "upstream APIs that tools in the sandbox call themselves, such as the GitHub API for `gh`, through a stand-in backed by a repo-scoped or dynamically minted credential",
        "dynamic secrets that tools in the sandbox use directly, such as a database login for a test suite"
      ],
      status: :implemented,
      files: ["apps/broker/app/models/stand_in.rb", "apps/broker/app/controllers/stand_ins_controller.rb", "apps/broker/app/services/sandbox_launch.rb"],
      note: "Sandbox receives brokered stand-ins for template-declared grants; StandIn model handles minted tokens for github_app connections and enforces unscoped token restrictions."
    ),
    Rule.new(
      id: "SANDBOX-STANDALONE-NO-SESSION-GRANTS",
      spec: "spec/5_sandbox.md#sandbox-identity",
      sentences: [
        "An app running without a session uses these same sandbox grants.",
        "It receives no session identity or session grants."
      ],
      status: :someday,
      note: "Deferred (Someday/Maybe): standalone app launches without a session."
    ),
    Rule.new(
      id: "SANDBOX-NO-GATEWAYS-OR-REQUESTS",
      spec: "spec/5_sandbox.md#sandbox-identity",
      sentences: [
        "A sandbox identity files no access requests and reaches neither gateway."
      ],
      status: :implemented,
      files: ["runtime/src/workspace.rs", "harnesses/guest/src/sandbox_tool.rs"],
      note: "Sandbox tokens are not accepted by model/MCP gateways or Dispatcher."
    ),
    Rule.new(
      id: "SANDBOX-SUSPEND-WAKE-AND-DISPOSABILITY",
      spec: "spec/5_sandbox.md#sandbox-identity",
      sentences: [
        "The sandbox is disposable.",
        "A sandbox may be suspended (stopped with its workspace disk preserved on the compute surface and no live identity) and woken on demand; its workspace is deleted when the sandbox is archived or ends.",
        "Unpushed workspace changes are lost with it unless pushed through its git grant or captured as declared artifacts, and the transcript or the command output reported to the dispatcher says what happened in it."
      ],
      status: :implemented,
      files: [
        "apps/provisioner/app/models/managed_sandbox.rb",
        "apps/provisioner/app/services/sandbox_lifecycle_service.rb",
        "apps/provisioner/app/services/sandbox_mcp_service.rb",
        "apps/provisioner/app/controllers/managed_sandboxes_controller.rb",
        "apps/provisioner/test/integration/sandbox_suspend_wake_test.rb"
      ],
      note: "Interactive sandboxes support suspend (preserved workspace disk, no live identity), transparent wake on next tool call, idle reaping, and archive workspace reclamation."
    ),
    Rule.new(
      id: "SANDBOX-COMMIT-IDENTITY",
      spec: "spec/5_sandbox.md#commit-identity",
      sentences: [
        "A project or project rule may declare `git_author` (`Name <email>`).",
        "When present, the runtime configures Git inside the sandbox with that author identity, splits the committer identity to the compartment's configured GitHub App committer when one is present, and leaves Git unconfigured when neither the project nor its matching rule declares `git_author`.",
        "When a workspace belongs to a session with a known harness and model, the runtime installs a Git `prepare-commit-msg` hook that appends a `Co-authored-by:` trailer corresponding to that model and harness unless the commit message already attributes that provider."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/git_identity.rb",
        "lib/agent_plane_shared/template_catalog.rb",
        "apps/broker/app/models/sandbox_lease.rb",
        "apps/provisioner/app/services/sandbox_lease.rb",
        "runtime/src/lease.rs",
        "runtime/src/workspace.rs",
        "runtime/src/scripts.rs"
      ],
      note: "Broker resolves project/rule git_author, compartment GitHub App git_committer, and session model/harness co_author into signed workspace leases; runtime configures split author/committer and prepare-commit-msg hook at guest boot."
    ),
    Rule.new(
      id: "SANDBOX-PREVIEW-TUNNELS",
      spec: "spec/5_sandbox.md#preview-tunnels",
      sentences: [
        "An operator can expose a port running inside a sandbox through an authenticated preview tunnel (`ap preview start`, `ap preview list`, `ap preview revoke`).",
        "The preview gateway terminates browser connections over a reverse mTLS HTTP/2 tunnel from the sandbox's compute host, requires an operator-signed Ed25519 challenge-response login (`ap preview login`) before setting a browser session cookie, enforces periodic broker liveness pulses, and stops forwarding immediately on revocation or sandbox exit."
      ],
      status: :implemented,
      files: [
        "gateways/preview/main.go",
        "apps/broker/app/controllers/previews_controller.rb",
        "runtime/src/preview.rs",
        "ap/src/client/preview.rs"
      ],
      note: "Implemented end-to-end across gateways/preview, apps/broker, runtime/src/preview.rs, and ap CLI."
    ),
    Rule.new(
      id: "SANDBOX-PREVIEW-ORIGIN-AND-REVOCATION",
      spec: "spec/5_sandbox.md#preview-tunnels",
      sentences: [
        "Because preview URLs serve untrusted sandbox content, the preview gateway runs on loopback on a single machine or behind an operator-managed HTTPS reverse proxy on a dedicated wildcard domain (for example `*.preview.example.com`)—never on the same root domain or origin as the access broker's operator interface or the dispatcher.",
        "Revoking an operator, a device, or a preview tunnel stops forwarding and invalidates active preview browser sessions within one minute."
      ],
      status: :todo,
      files: [
        "gateways/preview/browser.go",
        "gateways/preview/browser_test.go",
        "apps/broker/app/services/preview_launch.rb"
      ],
      note: "Dedicated preview origin binding and per-tunnel revocation exist; operator/device revocation invalidating active preview browser sessions within 1 minute still needs multi-operator revocation wiring."
    )
  ])
end

by_sentence = Hash.new { |h, k| h[k] = [] }
SandboxSteps::RULES.each_value do |rule|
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
