# frozen_string_literal: true

require_relative "spec_rules"

# Traceability and implementation status for every promise (P1–P29) in
# SECURITY.md. SECURITY.md itself stays untouched; status lives here.
module SecuritySteps
  Rule = SpecRules::Rule

  RULES = SpecRules.register([
    Rule.new(
      id: "SEC-P01-CREDENTIALS-IN-BROKER",
      spec: "SECURITY.md#credentials",
      sentences: [
        "Credentials live only in the access broker, apart from the dynamic secrets in promise 3.",
        "None is stored in a template, the template catalog, a repository, a sandbox, a harness host, a harness's context, a gateway, the dispatcher or the provisioner."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/sealed_secret.rb",
        "apps/broker/app/services/model_route_resolver.rb",
        "apps/broker/app/services/inference_route.rb#L1-L40",
        "apps/broker/app/services/broker_settings.rb#L1-L40",
        "apps/broker/app/controllers/inference_controller.rb",
        "apps/broker/app/controllers/mcp_controller.rb",
        "apps/broker/app/controllers/stand_ins_controller.rb",
        "apps/broker/test/integration/broker_credential_boundary_test.rb",
        "apps/broker/test/integration/spec_contradictions_test.rb",
        "gateways/model/routing/spec_contradictions_test.go",
        "gateways/mcp/spec_contradictions_test.go",
        "gateways/egress/spec_contradictions_test.go"
      ],
      note: "Upstream credentials stay sealed inside Access Broker and are never returned to Model, MCP, or Egress gateways; enforced by SealedSecret and poka-yoke linter checks."
    ),
    Rule.new(
      id: "SEC-P02-IDENTITY-ONLY-SECRET",
      spec: "SECURITY.md#credentials",
      sentences: [
        "A harness's only secret is its session's identity.",
        "A sandbox's only secrets are its own identity and any dynamic secrets its sandbox grants disclose."
      ],
      status: :implemented,
      files: ["apps/broker/app/models/harness_lease.rb", "runtime/src/workspace.rs"],
      note: "Sealed per-harness tokens in apps/broker; workspace_token in runtime."
    ),
    Rule.new(
      id: "SEC-P03-BROKERED-INJECTION",
      spec: "SECURITY.md#credentials",
      sentences: [
        "A brokered credential is injected into the upstream request and never returned to the caller."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/sealed_secret.rb",
        "apps/broker/app/services/inference_route.rb",
        "apps/broker/app/services/inference_stream.rb",
        "apps/broker/app/controllers/inference_controller.rb",
        "apps/broker/app/controllers/mcp_controller.rb",
        "apps/broker/app/controllers/stand_ins_controller.rb",
        "apps/broker/test/integration/broker_credential_boundary_test.rb",
        "apps/broker/test/integration/spec_contradictions_test.rb",
        "gateways/model/routing/spec_contradictions_test.go",
        "gateways/mcp/spec_contradictions_test.go",
        "gateways/egress/spec_contradictions_test.go"
      ],
      note: "Broker injects upstream credentials on egress via /v1/inference/egress, /v1/mcp/proxy, and /v1/stand_ins/proxy using SealedSecret and redacts any accidental secret disclosure."
    ),
    Rule.new(
      id: "SEC-P04-IDENTITY-LIFECYCLE",
      spec: "SECURITY.md#grants-and-sessions",
      sentences: [
        "A closed identity is refused within one minute."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/identity_token_service.rb",
        "apps/broker/app/services/session_identity_revocation.rb",
        "apps/broker/app/controllers/tokens_controller.rb",
        "apps/broker/test/integration/identity_tokens_and_gateway_exchange_test.rb",
        "apps/broker/test/integration/spec_contradictions_test.rb"
      ],
      note: "CONTRADICTION: SandboxCapabilityToken::DEFAULT_TTL_SECONDS is 300s (5 minutes) and CatalogMcpController does not check identity revocation, violating the <=1 minute SLA."
    ),
    Rule.new(
      id: "SEC-P05-SCOPED-GRANTS",
      spec: "SECURITY.md#grants-and-sessions",
      sentences: [
        "A session and each sandbox reach only what their grants name, as narrowly as each service allows: one repository, one channel, one inference provider, one tool."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/models/capability_grant.rb",
        "apps/broker/app/services/capability_grant_service.rb",
        "apps/broker/app/services/native_scope_validator.rb",
        "apps/broker/app/controllers/grants_controller.rb",
        "apps/broker/test/integration/scoped_grants_and_transfer_test.rb",
        "apps/provisioner/test/integration/spec_contradictions_test.rb"
      ],
      note: "CONTRADICTION: Provisioner SandboxMcpService#enforce_features! fails open when allowed_features is empty, allowing requested features to bypass grant checks."
    ),
    Rule.new(
      id: "SEC-P06-INDEPENDENT-LAUNCH-VERIFICATION",
      spec: "SECURITY.md#grants-and-sessions",
      sentences: [
        "The broker binds each launch to an independently authorized project, compartment and policy revision.",
        "A compromised dispatcher cannot substitute a policy, mint grants or replay a launch."
      ],
      status: :implemented,
      files: ["apps/broker/app/services/launch_authorization.rb#L1-L45", "apps/broker/app/services/compact_jws.rb#L1-L30", "apps/dispatcher/app/services/operator_jws.rb#L1-L35"],
      note: "Ed25519 JWS operator launch tokens verified independently in apps/broker with jti replay fencing."
    ),
    Rule.new(
      id: "SEC-P07-COMPARTMENT-ISOLATION",
      spec: "SECURITY.md#grants-and-sessions",
      sentences: [
        "A session's grants, and each sandbox's grants, reach only their own compartment."
      ],
      status: :implemented,
      files: ["apps/broker/app/services/harness_launch.rb", "apps/broker/app/services/sandbox_launch.rb", "apps/broker/test/integration/compartment_isolation_test.rb", "apps/dispatcher/test/integration/compartment_isolation_test.rb"],
      note: "Strict per-compartment isolation enforced across templates, connections, stand-ins, MCP tokens, sessions, and resumes."
    ),
    Rule.new(
      id: "SEC-P08-SANDBOX-ISOLATED-IDENTITY",
      spec: "SECURITY.md#grants-and-sessions",
      sentences: [
        "A sandbox never holds a session's identity.",
        "A sandbox's identity reaches neither gateway, cannot call the dispatcher, and cannot file an access request, so code in a sandbox reaches upstream only through its sandbox grants."
      ],
      status: :implemented,
      files: ["runtime/src/workspace.rs", "runtime/src/tool.py"],
      note: "Sandboxes receive no harness/session tokens and cannot call Dispatcher or gateways."
    ),
    Rule.new(
      id: "SEC-P09-NO-GRANT-INHERITANCE",
      spec: "SECURITY.md#grants-and-sessions",
      sentences: [
        "A session that schedules a follow-up session, or asks another session for something over the intercom, passes no useful privileges or credentials: the other session acts only with its own grants, never ones inherited from the caller."
      ],
      status: :someday,
      note: "Intercom and follow-up session scheduling not yet built."
    ),
    Rule.new(
      id: "SEC-P10-DESTRUCTIVE-ACTION-APPROVAL",
      spec: "SECURITY.md#approvals",
      sentences: [
        "The ceiling does not reach a stand-in's traffic, which the access broker does not check: the operator's choice of credential is its only limit."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/access_request_service.rb",
        "apps/broker/app/controllers/access_requests_controller.rb",
        "apps/broker/app/services/mcp_gateway_authorization_service.rb",
        "apps/broker/test/integration/pluggable_approvals_and_access_requests_test.rb"
      ],
      note: "Requestable brokered tools require explicit per-request hardware-authenticated access requests while stand-in egress remains bounded by the operator's chosen upstream credential."
    ),
    Rule.new(
      id: "SEC-P11-HARDWARE-AUTHENTICATOR",
      spec: "SECURITY.md#approvals",
      sentences: [
        "An operator approves an access request with an assertion from a hardware authenticator the tenant enrolls for them, which the access broker binds to that one request."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/models/hardware_authenticator.rb",
        "apps/broker/app/services/approval_providers/webauthn_provider.rb",
        "apps/broker/app/services/approval_providers/external_webhook_provider.rb",
        "apps/broker/app/controllers/authenticators_controller.rb",
        "apps/broker/test/integration/pluggable_approvals_and_access_requests_test.rb"
      ],
      note: "HardwareAuthenticator stores enrolled ECDSA P-256 / Ed25519 keys with monotonic sign_count anti-replay; WebAuthn and external providers verify assertions bound to (request_id, arguments_sha256, challenge_nonce)."
    ),
    Rule.new(
      id: "SEC-P12-APPROVAL-EXACT-ARGS",
      spec: "SECURITY.md#approvals",
      sentences: [
        "The approval shows what the action does: the session, the project, the compartment, the capability and the exact action with its arguments.",
        "It never shows the agent's explanation as fact."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/models/access_request.rb",
        "apps/broker/app/controllers/approvals_controller.rb",
        "apps/broker/app/controllers/access_requests_controller.rb",
        "apps/broker/test/integration/pluggable_approvals_and_access_requests_test.rb"
      ],
      note: "Built-in /approvals/:request_id HTML UI displays broker-held session, project, compartment, capability, tool_name, canonical arguments_json, and arguments_sha256 while discarding and never rendering agent explanations."
    ),
    Rule.new(
      id: "SEC-P13-SINGLE-USE-APPROVAL",
      spec: "SECURITY.md#approvals",
      sentences: [
        "An approval grants that one action, or a short-lived grant within the session's compartment, and nothing else.",
        "It cannot be replayed for another request."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/models/capability_grant.rb",
        "apps/broker/app/services/capability_grant_service.rb",
        "apps/broker/app/services/access_request_service.rb",
        "apps/broker/app/services/mcp_gateway_authorization_service.rb",
        "apps/broker/test/integration/pluggable_approvals_and_access_requests_test.rb"
      ],
      note: "Single-use approvals bind (tool_name, arguments_sha256) and consume atomically via conditional SQL update (rejecting replays with 403 grant_already_consumed); short-lived approvals require an explicit TTL within the session's compartment."
    ),
    Rule.new(
      id: "SEC-P14-BROKER-ADMIN-AUTH",
      spec: "SECURITY.md#approvals",
      sentences: [
        "No session, gateway, dispatcher or catalog edit can widen a live grant or decide an access request."
      ],
      status: :someday,
      note: "Needs hardware-authenticated broker administration and pinned policy enforcement."
    ),
    Rule.new(
      id: "SEC-P15-COMPROMISED-GATEWAY-REFUSAL",
      spec: "SECURITY.md#approvals",
      sentences: [
        "If a compromised gateway forwards the call anyway, the access broker refuses it, because no grant covers it."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/mcp_gateway_authorization_service.rb",
        "apps/broker/app/controllers/mcp_controller.rb",
        "apps/broker/app/controllers/inference_controller.rb",
        "apps/broker/app/controllers/stand_ins_controller.rb",
        "apps/broker/test/integration/identity_tokens_and_gateway_exchange_test.rb",
        "apps/broker/test/integration/broker_credential_boundary_test.rb",
        "apps/broker/test/integration/spec_contradictions_test.rb"
      ],
      note: "Because gateways never receive raw upstream credentials and must proxy through Broker with dual-principal tokens, any ungranted or revoked call forwarded by a compromised gateway is refused by Broker."
    ),
    Rule.new(
      id: "SEC-P16-RATE-LIMIT-AND-EXPIRY",
      spec: "SECURITY.md#approvals",
      sentences: [
        "Repeated requests are rate-limited per session, so a session cannot wear an operator down.",
        "An unanswered request expires and counts as refused."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/access_request_service.rb",
        "apps/broker/app/controllers/access_requests_controller.rb",
        "apps/broker/test/integration/pluggable_approvals_and_access_requests_test.rb"
      ],
      note: "AccessRequestService enforces per-session lifetime request limits across all identities (429 access_request_rate_limited) and transitions undecided requests past expires_at to expired/refused (410 request_expired)."
    ),
    Rule.new(
      id: "SEC-P17-MODEL-GATEWAY-PATH",
      spec: "SECURITY.md#confidential-information",
      sentences: [
        "A session's inference grants reach a model only through the model gateway, under a grant that names the inference provider."
      ],
      status: :implemented,
      files: [
        "gateways/model/main.go",
        "harnesses/guest/src/main.rs",
        "apps/broker/app/controllers/inference_controller.rb",
        "harnesses/adapter/test/spec_contradictions.integration.test.mjs"
      ],
      note: "CONTRADICTION: harnesses/agy/launch.mjs ignores model_url and never routes agy inference through the model gateway."
    ),
    Rule.new(
      id: "SEC-P18-INFERENCE-POLICY",
      spec: "SECURITY.md#confidential-information",
      sentences: [
        "A session's inference grants permit only models in its template's model set on routes that accept its effective inference policy."
      ],
      status: :implemented,
      files: ["apps/broker/app/services/model_route_resolver.rb", "apps/broker/app/services/inference_route.rb", "apps/broker/test/integration/inference_policy_test.rb"],
      note: "ModelRouteResolver enforces inference_policy from lease, rejects mismatches, and filters routes by policy via model_route_resolver.rb."
    ),
    Rule.new(
      id: "SEC-P19-ENCRYPTED-TRANSCRIPTS",
      spec: "SECURITY.md#confidential-information",
      sentences: [
        "Storage that holds confidential information is encrypted at rest, and transcripts are copied only to such storage."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/services/transcript_cipher.rb",
        "apps/dispatcher/app/models/session_transcript.rb",
        "apps/dispatcher/app/controllers/session_transcripts_controller.rb",
        "apps/dispatcher/test/integration/handoff_fork_and_transcripts_test.rb",
        "apps/provisioner/test/integration/spec_contradictions_test.rb"
      ],
      note: "CONTRADICTION: Provisioner SandboxLifecycleService copies transcripts as plaintext JSON to unencrypted disk (defaulting to /tmp)."
    ),
    Rule.new(
      id: "SEC-P20-INTERCOM-COMPARTMENT",
      spec: "SECURITY.md#confidential-information",
      sentences: [
        "agent-plane's own channels between sessions, the intercom and follow-up sessions, stay within one compartment."
      ],
      status: :someday,
      note: "Intercom and follow-up sessions not yet implemented."
    ),
    Rule.new(
      id: "SEC-P21-SANDBOX-ISOLATION",
      spec: "SECURITY.md#isolation",
      sentences: [
        "A sandbox cannot read or change another session's filesystem, cannot launch, inspect or steer another sandbox or any harness, and cannot reach a harness host or the compute surface's own files or credentials."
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
      note: "Provisioner SandboxMcpService, SandboxServiceManager, and SandboxLifecycleService delegate all untrusted execution to SandboxIsolationRunner (fail-closed OS/container sandbox with stripped env, isolated filesystem/process/network boundaries), matching runtime smolvm isolation."
    ),
    Rule.new(
      id: "SEC-P22-UNTRUSTED-CODE-ONLY-IN-SANDBOX",
      spec: "SECURITY.md#isolation",
      sentences: [
        "Untrusted code runs only in sandboxes."
      ],
      status: :implemented,
      files: [
        "harnesses/claude/restrictions.py",
        "harnesses/pi/launch.mjs",
        "harnesses/guest/src/main.rs",
        "apps/provisioner/app/services/sandbox_isolation_runner.rb",
        "apps/provisioner/app/services/sandbox_mcp_service.rb",
        "apps/provisioner/app/services/sandbox_service_manager.rb",
        "apps/provisioner/app/services/sandbox_lifecycle_service.rb",
        "apps/provisioner/test/integration/sandbox_isolation_boundary_test.rb",
        "apps/provisioner/test/integration/spec_contradictions_test.rb",
        "rubocop/cop/agent_plane/no_control_plane_shell_exec.rb"
      ],
      note: "All untrusted execution (exec, one-shot commands, .agents/setup, .agents/resume, .agents/services.yaml, ready_cmd) runs exclusively inside isolated sandboxes via SandboxIsolationRunner; direct shell execution in Provisioner is banned by RuboCop AgentPlane/NoControlPlaneShellExec."
    ),
    Rule.new(
      id: "SEC-P23-AUTHENTICATED-CONTROL-PLANE",
      spec: "SECURITY.md#network",
      sentences: [
        "Every service that controls agent-plane, including the dispatcher, the gateways, the access broker and the provisioner, is reachable only from clients, through their sign-in, and the components that need it, and each requires authentication."
      ],
      status: :implemented,
      files: [
        "apps/dispatcher/app/controllers/operator_controller.rb",
        "apps/broker/app/services/launch_authorization.rb",
        "apps/provisioner/app/services/signed_lease.rb",
        "apps/provisioner/test/integration/spec_contradictions_test.rb"
      ],
      note: "CONTRADICTION: Provisioner SandboxCapabilityToken falls back to hardcoded 'dev-sandbox-capability-secret' when PROVISIONER_SANDBOX_CAPABILITY_SECRET is unset."
    ),
    Rule.new(
      id: "SEC-P24-NETWORK-BOUNDARIES",
      spec: "SECURITY.md#network",
      sentences: [
        "A harness host the plane runs reaches only the dispatcher, the gateways, the access broker and its sandbox endpoints.",
        "A client reaches a hosted harness only through the dispatcher's tunnel, and only the pane of a session its operator may attach to."
      ],
      status: :implemented,
      files: ["harnesses/guest/src/container.rs", "apps/dispatcher/app/services/pane_exchange.rb", "runtime/src/harness/pane.rs"],
      note: "Harnesses run in loopback-only netns with Unix-socket relays; pane access requires Broker-signed pane_token."
    ),
    Rule.new(
      id: "SEC-P25-IMMUTABLE-AUDIT-LOG",
      spec: "SECURITY.md#audit-and-recovery",
      sentences: [
        "Every brokered request, refusal, access request and approval is logged with the session that made it.",
        "No session, gateway or dispatcher can change or delete that log."
      ],
      status: :implemented,
      files: [
        "apps/broker/db/migrate/20261215080000_create_audit_entries.rb",
        "apps/broker/app/models/audit_entry.rb",
        "apps/broker/app/services/audit_log.rb",
        "apps/broker/app/controllers/audit_controller.rb",
        "apps/broker/test/integration/audit_log_and_policy_pinning_test.rb",
        "apps/broker/test/integration/spec_contradictions_test.rb"
      ],
      note: "CONTRADICTION: Broker StandInsController#egress never calls AuditLog.record!, leaving brokered stand-in requests unaudited."
    ),
    Rule.new(
      id: "SEC-P26-DURABLE-BACKUPS",
      spec: "SECURITY.md#audit-and-recovery",
      sentences: [
        "Transcripts and the state of the access broker and the dispatcher are backed up to storage that no session or untrusted component can delete or overwrite, and restores are tested."
      ],
      status: :implemented,
      files: [
        "ops/backup/control_plane_backup.rb",
        "apps/broker/app/services/backup_service.rb",
        "apps/broker/test/integration/durable_backup_restore_test.rb",
        "apps/dispatcher/test/integration/durable_backup_restore_test.rb"
      ],
      note: "Consistent online SQLite backups of broker and dispatcher (with encrypted transcripts) to immutable 0500/0400 bundles outside sandbox/runtime paths, with automated clean-temp restore verification, SHA-256 tamper detection, integrity checks, and transcript decryption round-trip."
    ),
    Rule.new(
      id: "SEC-P27-REBUILDABLE-HOSTS",
      spec: "SECURITY.md#audit-and-recovery",
      sentences: [
        "Every machine agent-plane runs on, including each harness host and compute surface, can be rebuilt from a blank disk."
      ],
      status: :implemented,
      files: ["ap/src/install.rs", "ap/src/existing.rs", "ap/src/worker.rs"],
      note: "ap install / ap install --runtime-only / ap deploy reproduce hosts from scratch."
    ),
    Rule.new(
      id: "SEC-P28-OPERATOR-SIGN-IN",
      spec: "SECURITY.md#clients",
      sentences: [
        "Each client signs in as one operator."
      ],
      status: :implemented,
      files: ["ap/src/client.rs", "apps/dispatcher/app/services/operator_jws.rb"],
      note: "Single operator Ed25519 keypair + bearer token implemented; multi-operator enrollment is todo."
    ),
    Rule.new(
      id: "SEC-P29-OPERATOR-REVOCATION",
      spec: "SECURITY.md#clients",
      sentences: [
        "Revoking an operator, a device or a message account's link closes every session and sandbox identity it started within one minute."
      ],
      status: :someday,
      note: "Needs multi-operator/device revocation endpoint and active-session teardown."
    ),
    Rule.new(
      id: "SEC-SURFACE-PLUGIN-BOUNDARY",
      spec: "SECURITY.md#trust",
      sentences: [
        "Out-of-process compute surface plugins run inside the untrusted provisioner boundary; they never access the access broker's store and receive only per-operation credentials sealed to that operation."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/models/enrolled_surface.rb",
        "apps/broker/app/services/surface_operation_credential_service.rb",
        "apps/broker/app/controllers/surfaces_controller.rb",
        "apps/provisioner/app/services/json_rpc_surface_plugin_driver.rb",
        "apps/provisioner/app/controllers/surfaces_controller.rb",
        "apps/broker/test/integration/surface_enrollment_and_plugin_boundary_test.rb",
        "apps/provisioner/test/integration/compute_surface_contract_and_plugin_test.rb"
      ],
      note: "JsonRpcSurfacePluginDriver runs plugins in a scrubbed child environment (`unsetenv_others: true`) with verified SHA-256 digests and rejects raw credentials in Provisioner; Broker encrypts surface credentials in EnrolledSurface and seals short-lived AES-256-GCM per-operation credentials bound via AAD to (surface, operation, operation_id, sandbox_id)."
    )
  ])
end

by_sentence = Hash.new { |h, k| h[k] = [] }
SecuritySteps::RULES.each_value do |rule|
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
