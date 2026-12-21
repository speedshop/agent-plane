# frozen_string_literal: true

require_relative "spec_rules"

module CapabilitiesSteps
  Rule = SpecRules::Rule

  RULES = SpecRules.register([
    Rule.new(
      id: "CAP-BROKER-MEDIATED-PROVIDERS",
      spec: "spec/6_capabilities.md#capability-providers",
      sentences: [
        "The dispatcher requests operations through the broker, not a privileged provider API.",
        "The broker checks the caller, action and scope, reserves capacity where required and forwards only the authorized operation to the provider.",
        "Results and resource handles return to the dispatcher.",
        "A handle identifies a resource; it is not authority to operate on it."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/sandbox_launch.rb",
        "apps/broker/app/services/harness_launch.rb",
        "apps/dispatcher/test/integration/spec_contradictions_test.rb"
      ],
      note: "CONTRADICTION: Dispatcher SessionLifecycleService and SessionsController POST directly to DISPATCHER_PROVISIONER_URL instead of mediating lifecycle ops through Broker."
    ),
    Rule.new(
      id: "CAP-HOSTED-HARNESS-SERVICE-GRANT",
      spec: "spec/6_capabilities.md#capability-providers",
      sentences: [
        "Starting or recovering a hosted harness uses the dispatcher's service grant bound to a verified hosted session, not a grant available to the agent.",
        "It permits one current harness for that session, not arbitrary code execution."
      ],
      status: :implemented,
      files: ["apps/dispatcher/app/services/hosted_launch.rb", "apps/broker/app/services/harness_launch.rb"],
      note: "Hosted harness placement is authorized through Broker's HarnessLaunch service bound to the verified session."
    ),
    Rule.new(
      id: "CAP-SANDBOX-COMPUTE-GRANT",
      spec: "spec/6_capabilities.md#capability-providers",
      sentences: [
        "Starting or waking a session sandbox draws on the session's compute grant, even when the dispatcher arranges the initial allocation before the harness starts.",
        "Standalone work uses its own verified launch."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/sandbox_launch.rb",
        "apps/broker/app/services/workspace_demand.rb"
      ],
      note: "Session workspaces draw from session compute capacity; standalone ap run uses its own verified launch."
    ),
    Rule.new(
      id: "CAP-CLEANUP-SERVICE-GRANTS",
      spec: "spec/6_capabilities.md#capability-providers",
      sentences: [
        "Service grants for suspension, cancellation and cleanup are confined to the recorded resources.",
        "They survive session closure for cleanup but cannot start work.",
        "Retries cannot duplicate resources."
      ],
      status: :implemented,
      files: ["apps/broker/app/services/sandbox_cancellation.rb"],
      note: "Cancellation operates on recorded operation IDs with idempotent capacity release."
    ),
    Rule.new(
      id: "CAP-MCP-SANDBOX-COMPUTE-TOOL",
      spec: "spec/6_capabilities.md#capability-providers",
      sentences: [
        "Sandbox compute is a capability provided by the [provisioner](3_provisioner.md#sandbox-compute-tools) and reached through the MCP gateway under the calling session's compute grant.",
        "When the broker authorizes sandbox creation for a session, it mints the new sandbox's identity parented to that session's identity (within the template's sandbox grants or a narrower subset), so closing or revoking the session automatically invalidates every sandbox identity it spawned."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/models/mcp_token.rb",
        "apps/broker/app/services/sandbox_capability_token.rb",
        "apps/broker/app/services/session_identity_revocation.rb",
        "apps/broker/app/controllers/sandboxes_controller.rb",
        "apps/broker/app/controllers/sessions_controller.rb",
        "apps/provisioner/app/controllers/sandbox_mcp_controller.rb",
        "gateways/mcp/mcp.go",
        "test/e2e/unified_sandbox_capability_e2e_test.rb"
      ],
      note: "Provisioner exposes /mcp/sandbox behind gateways/mcp authorized by Access Broker with signed SandboxCapabilityToken and parented child sandbox identity cascade revocation."
    ),
    Rule.new(
      id: "CAP-PROVIDER-OWNERSHIP-AND-DIRECT-ENDPOINT",
      spec: "spec/6_capabilities.md#capability-providers",
      sentences: [
        "The provider owns placement, artifact capture, and resource state.",
        "The broker owns authorization, not scheduling."
      ],
      status: :implemented,
      files: [
        "apps/provisioner/app/services/signed_lease.rb",
        "apps/provisioner/app/services/sandbox_mcp_service.rb",
        "apps/provisioner/app/services/artifact_store.rb",
        "runtime/src/workspace.rs"
      ],
      note: "Provisioner owns placement, pre-teardown artifact capture, and sandbox state via /mcp/sandbox; Access Broker owns authorization and identity lifecycle."
    ),
    Rule.new(
      id: "CAP-SESSION-IDENTITY",
      spec: "spec/6_capabilities.md#identities",
      sentences: [
        "Each session has its own identity, and each sandbox has its own identity, which the access broker issues when the dispatcher opens them:",
        "The session's identity, held by its harness.",
        "It reaches only the gateways, endpoints and tools allowed by its grants and configuration."
      ],
      status: :implemented,
      files: ["apps/broker/app/models/harness_lease.rb", "apps/broker/app/services/harness_launch.rb"],
      note: "Broker issues per-session harness leases and per-sandbox tokens."
    ),
    Rule.new(
      id: "CAP-SANDBOX-IDENTITY-GRANTS",
      spec: "spec/6_capabilities.md#identities",
      sentences: [
        "A sandbox's identity, held by that sandbox (whether attached to a session or standalone).",
        "It holds only the template's sandbox grants (or a narrower subset): the git remote, upstream APIs that tools in the sandbox call themselves, and dynamic secrets that tools in the sandbox use directly."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/models/capability_grant.rb",
        "apps/broker/app/services/capability_grant_service.rb",
        "apps/broker/app/controllers/grants_controller.rb",
        "apps/broker/app/models/pinned_session_policy.rb",
        "apps/broker/app/models/stand_in.rb",
        "apps/broker/app/models/dynamic_secret.rb",
        "apps/broker/test/integration/scoped_grants_and_transfer_test.rb"
      ],
      note: "CapabilityGrantService#issue_sandbox_grants! issues attached or standalone sandbox identities strictly within template sandbox grants (git remote, upstream API stand-ins, dynamic secrets) or a narrower subset, rejecting escalation and session-only grants with 403 grant_escalation_forbidden."
    ),
    Rule.new(
      id: "CAP-IDENTITY-SHORT-LIVED-TOKENS",
      spec: "spec/6_capabilities.md#identities",
      sentences: [
        "An identity proves who is asking and permits nothing by itself; its grants do.",
        "It is still a secret: whoever holds it can do whatever its grants allow until it is closed.",
        "An identity lasts as long as its holder; the tokens it presents are short-lived and renewed."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/models/identity_token.rb",
        "apps/broker/app/services/identity_token_service.rb",
        "apps/broker/app/controllers/tokens_controller.rb",
        "apps/broker/test/integration/identity_tokens_and_gateway_exchange_test.rb"
      ],
      note: "IdentityTokenService issues short-lived (<=60s) renewable identity tokens; an identity proves caller identity only and permits nothing without explicit grants."
    ),
    Rule.new(
      id: "CAP-NO-DEFAULT-CREDENTIALS",
      spec: "spec/6_capabilities.md#identities",
      sentences: [
        "Neither the harness nor the sandbox holds a credential unless a grant discloses one.",
        "A sandbox has the network access its template allows, unrestricted by default."
      ],
      status: :implemented,
      files: ["apps/broker/app/services/inference_route.rb", "runtime/src/workspace.rs"],
      note: "Upstream API credentials stay in apps/broker; sandboxes run with standard network access and no raw keys."
    ),
    Rule.new(
      id: "CAP-GATEWAY-TOKEN-EXCHANGE",
      spec: "spec/6_capabilities.md#identities",
      sentences: [
        "Services, such as the gateways, have identities too.",
        "A token for an identity is valid only at the service it was issued for.",
        "When a gateway acts for a session, it exchanges the session's token for a broker token naming both the session and the gateway, and the broker requires both to be allowed.",
        "A gateway can act only for sessions currently calling it, and only until their tokens expire."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/models/service_identity.rb",
        "apps/broker/app/models/identity_token.rb",
        "apps/broker/app/services/identity_token_service.rb",
        "apps/broker/app/controllers/tokens_controller.rb",
        "apps/broker/app/controllers/inference_controller.rb",
        "apps/broker/app/controllers/mcp_controller.rb",
        "apps/broker/test/integration/identity_tokens_and_gateway_exchange_test.rb",
        "apps/broker/test/integration/broker_credential_boundary_test.rb",
        "gateways/model/routing/routing.go",
        "gateways/model/routing/spec_contradictions_test.go",
        "gateways/mcp/mcp.go",
        "gateways/mcp/spec_contradictions_test.go"
      ],
      note: "MCP gateway requires a registered ap_svc_ ServiceIdentity and exchanges caller tokens via POST /v1/tokens/exchange for dual-principal broker tokens; Model gateway exchanges ap_id_ session tokens via /v1/tokens/exchange and rejects unauthenticated session/harness headers."
    ),
    Rule.new(
      id: "CAP-BROKER-HOLDS-CREDENTIALS",
      spec: "spec/6_capabilities.md#access-broker",
      sentences: [
        "The access broker holds every credential, issues and closes identities, and keeps grants and access requests.",
        "No credential is stored in a template, a catalog, or a repository."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/sealed_secret.rb",
        "apps/broker/app/services/model_route_resolver.rb",
        "apps/broker/app/services/inference_route.rb",
        "apps/broker/app/controllers/inference_controller.rb",
        "apps/broker/app/controllers/mcp_controller.rb",
        "apps/broker/app/controllers/stand_ins_controller.rb",
        "apps/broker/test/integration/broker_credential_boundary_test.rb",
        "apps/broker/test/integration/spec_contradictions_test.rb"
      ],
      note: "All upstream credentials remain sealed inside Access Broker via SealedSecret and are never returned to Model, MCP, or Egress gateways."
    ),
    Rule.new(
      id: "CAP-BROKER-CREDENTIAL-INJECTION",
      spec: "spec/6_capabilities.md#access-broker",
      sentences: [
        "It uses credentials on an identity's behalf, within that identity's grants, by injecting them into upstream requests.",
        "Traffic that does not go through the broker still reaches the network, without credentials."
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
        "apps/broker/test/integration/spec_contradictions_test.rb"
      ],
      note: "Broker injects upstream credentials on egress via /v1/inference/egress, /v1/mcp/proxy, and /v1/stand_ins/proxy using SealedSecret and redacts accidental secret disclosure."
    ),
    Rule.new(
      id: "CAP-IDENTITY-CLOSE-ONE-MINUTE",
      spec: "spec/6_capabilities.md#access-broker",
      sentences: [
        "Closing an identity ends its access within one minute."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/identity_token_service.rb",
        "apps/broker/app/services/session_identity_revocation.rb",
        "apps/broker/app/controllers/tokens_controller.rb",
        "apps/broker/test/integration/identity_tokens_and_gateway_exchange_test.rb",
        "apps/broker/test/integration/spec_contradictions_test.rb"
      ],
      note: "CONTRADICTION: SandboxCapabilityToken::DEFAULT_TTL_SECONDS is 300s (5 min) without revocation checks in CatalogMcpController, violating the 1-minute identity closure SLA."
    ),
    Rule.new(
      id: "CAP-IMMUTABLE-AUDIT-LOG",
      spec: "spec/6_capabilities.md#access-broker",
      sentences: [
        "The broker records every brokered request, refusal, access request, and decision in an append-only, hash-chained audit log attributed to the session that made it, which no compromised gateway or dispatcher can update or delete, and which never records raw credentials."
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
      note: "CONTRADICTION: StandInsController#egress never calls AuditLog.record!, leaving brokered stand-in requests unlogged."
    ),
    Rule.new(
      id: "CAP-HARDWARE-AUTH-AND-REVOCATION",
      spec: "spec/6_capabilities.md#access-broker",
      sentences: [
        "The access broker keeps the minimal self-contained registry of operators, enrolled devices/keys, and WebAuthn hardware authenticators.",
        "Enrolling or revoking a hardware authenticator in the access broker requires a fresh hardware authenticator assertion directly in the broker.",
        "Revoking an operator or device causes the dispatcher to end all running sessions started by that key and causes the broker to reject new launches and close all of its session and sandbox identities within one minute."
      ],
      status: :todo,
      note: "Needs self-contained broker operator/device/passkey registry, WebAuthn/FIDO2 authenticator enrollment, and 1-minute operator/device revocation teardown."
    ),
    Rule.new(
      id: "CAP-SCOPED-GRANTS-AND-LIFETIME",
      spec: "spec/6_capabilities.md#grants-stand-ins-and-minted-credentials",
      sentences: [
        "A grant names one capability and its scope as narrowly as the service allows, such as one repository, one MCP toolkit tool set, a read-only database role, or one inference provider.",
        "It may expire.",
        "A sandbox's grants end within one minute of that sandbox ending (or its session ending), and a session's grants end within one minute of the session ending.",
        "When a harness or sandbox is replaced, its grants move to its new identity, including grants from approved access requests."
      ],
      status: :implemented,
      files: [
        "apps/broker/db/migrate/20261215100000_create_capability_grants.rb",
        "apps/broker/app/models/capability_grant.rb",
        "apps/broker/app/services/capability_grant_service.rb",
        "apps/broker/app/services/session_identity_revocation.rb",
        "apps/broker/app/services/identity_token_service.rb",
        "apps/broker/app/controllers/grants_controller.rb",
        "apps/broker/app/controllers/sessions_controller.rb",
        "apps/broker/test/integration/scoped_grants_and_transfer_test.rb"
      ],
      note: "First-class CapabilityGrant model enforces narrow per-capability scoping and expiry, unified <=60s revocation on sandbox/session end, and grant transfer (including approved_access_request grants) on harness or sandbox replacement."
    ),
    Rule.new(
      id: "CAP-SANDBOX-STAND-INS",
      spec: "spec/6_capabilities.md#grants-stand-ins-and-minted-credentials",
      sentences: [
        "For credentialed access a grant is normally brokered: the credential stays with the access broker, and the template references a named connection in the project's compartment (backed by OAuth, a GitHub App installation, or a static token).",
        "A brokered sandbox grant in `grants.env` maps an environment variable name to a connection; the sandbox then gets a stand-in there, such as `GH_TOKEN`, so tools such as `git` and `gh` work unchanged.",
        "The sandbox's upstream traffic for that capability passes through the broker, which verifies the active sandbox identity, swaps the stand-in for the real credential on egress, and records the request.",
        "A stand-in grant does not invent a custom HTTP action vocabulary or path parser in the broker: the upstream credential's own scope is its limit."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/models/stand_in.rb",
        "apps/broker/app/controllers/stand_ins_controller.rb",
        "apps/broker/test/integration/broker_credential_boundary_test.rb",
        "apps/broker/test/integration/spec_contradictions_test.rb",
        "gateways/egress/egress.go",
        "gateways/egress/spec_contradictions_test.go"
      ],
      note: "Egress gateway proxies stand-in requests through Broker POST /v1/stand_ins/proxy; Broker verifies sandbox identity/attestation, injects real credentials on egress via SealedSecret, never returns raw secrets, and records AuditLog entries."
    ),
    Rule.new(
      id: "CAP-MINTED-DOWNSCOPED-CREDENTIALS",
      spec: "spec/6_capabilities.md#grants-stand-ins-and-minted-credentials",
      sentences: [
        "**Minted downscoped credentials:** For providers that support ephemeral downscoped minting (such as a GitHub App or AWS STS role), a template may declare the provider's own native permission block (for example, GitHub `repositories` and `permissions: { contents: write, pull_requests: write }`).",
        "At sandbox launch, the broker mints a short-lived token scoped strictly to that native block and the project's compartment, hides it behind a stand-in, and revokes it within one minute of sandbox termination."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/github_app_minter.rb",
        "apps/broker/app/models/stand_in.rb",
        "apps/broker/db/migrate/20261214000400_add_secret_and_minted_token_columns.rb",
        "apps/broker/test/integration/spec_contradictions_test.rb"
      ],
      note: "CONTRADICTION: IdentityTokenService#close_identity! uses StandIn.where(...).update_all instead of StandIn.revoke_sandbox!, skipping upstream GithubAppMinter.revoke!."
    ),
    Rule.new(
      id: "CAP-SCOPED-STATIC-CREDENTIALS-INTROSPECTION",
      spec: "spec/6_capabilities.md#grants-stand-ins-and-minted-credentials",
      sentences: [
        "**Scoped static credentials with introspection:** For providers offering scoped static tokens (such as fine-grained GitHub PATs, JMAP tokens, Sentry, or Datadog), the operator registers a narrowly scoped credential in the broker.",
        "`ap doctor` calls optional provider introspection endpoints to flag expired, missing, or over-privileged scopes, and `ap credential plan <template>` outputs the minimal provider-native permission block required by a template."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/models/registered_credential.rb",
        "apps/broker/app/services/credential_introspector.rb",
        "apps/broker/app/services/credential_planner.rb",
        "apps/broker/app/controllers/credentials_controller.rb",
        "apps/broker/test/integration/native_scopes_and_credentials_test.rb",
        "ap/src/doctor.rs",
        "ap/tests/credentials_cli.rs"
      ],
      note: "Broker registers encrypted scoped static credentials, introspects optional provider endpoints for expired/missing/over-privileged scopes, and plans minimal provider-native permission blocks; ap doctor and ap credential plan consume them with --json and local catalog fallback."
    ),
    Rule.new(
      id: "CAP-UNSCOPED-TOKENS-MCP-ONLY",
      spec: "spec/6_capabilities.md#grants-stand-ins-and-minted-credentials",
      sentences: [
        "**Unscoped personal tokens (MCP-only):** Capabilities whose upstream service offers only all-or-nothing personal tokens with no upstream scoping are refused as sandbox stand-ins and must be exposed only through the MCP gateway, where native MCP tool names bound every call."
      ],
      status: :implemented,
      files: ["apps/broker/app/models/stand_in.rb", "apps/broker/app/controllers/stand_ins_controller.rb"],
      note: "StandIn raises UnscopedTokenDisallowed when connection.unscoped_for_sandbox? is true; unscoped personal tokens are confined to the MCP gateway."
    ),
    Rule.new(
      id: "CAP-DYNAMIC-AND-STATIC-SECRETS",
      spec: "spec/6_capabilities.md#grants-stand-ins-and-minted-credentials",
      sentences: [
        "A grant may instead disclose a dynamic secret, such as a database login the broker creates for the session and deletes when the grant ends.",
        "Only an operator, working directly in the broker, discloses a static credential."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/models/dynamic_secret.rb",
        "apps/broker/app/models/registered_credential.rb",
        "apps/broker/app/controllers/credentials_controller.rb",
        "apps/broker/app/services/session_identity_revocation.rb",
        "apps/broker/test/integration/native_scopes_and_credentials_test.rb"
      ],
      note: "Broker issues session-scoped dynamic secrets and deletes/revokes them on explicit revoke or session close; POST /v1/credentials/:name/disclose enforces operator-only disclosure (rejecting dispatcher/gateway/session/sandbox tokens with 403 operator_only_disclosure)."
    ),
    Rule.new(
      id: "CAP-GRANT-POLICY-EVALUATION",
      spec: "spec/6_capabilities.md#grant-policies",
      sentences: [
        "A blank template grants nothing—no inference, no sandbox, no network, no MCP toolkits, and no plane capabilities.",
        "Every capability is opt-in: a template declares a grant policy classifying each tool or capability as `granted`, `requestable`, or `forbidden` (omitted).",
        "The policy is not a grant: it describes what the broker may issue.",
        "`grants.<capability>.granted` is the scope granted at launch.",
        "`requestable` describes the scope of an exception, not extra authority at launch.",
        "Anything omitted is `forbidden`.",
        "Entries under `grants.env` (or marked `sandbox: true`) give access to the sandbox identity, which cannot file access requests; the broker rejects `requestable` on those entries.",
        "**Granted:** an active grant covers the whole use, including outstanding reservations.",
        "Allow it.",
        "**Requestable:** the proposed use fits `requestable`.",
        "Refuse the use and offer an access request.",
        "**Forbidden:** refuse both the use and any access request for it.",
        "A direct filing gets the same check; no operator prompt is sent."
      ],
      status: :todo,
      files: [
        "apps/broker/test/integration/spec_contradictions_test.rb"
      ],
      note: "Unwired GrantPolicy and POST /v1/policies/evaluate removed; runtime enforcement lives in CapabilityGrantService and PinnedSessionPolicy."
    ),
    Rule.new(
      id: "CAP-NATIVE-SCOPE-DIMENSIONS",
      spec: "spec/6_capabilities.md#grant-policies",
      sentences: [
        "Each capability defines its scope dimensions using the upstream's native names (such as native MCP tool names or compute dimensions).",
        "The broker rejects unsupported constraints rather than ignoring them.",
        "It never combines a tool or action from one scope with a resource from another.",
        "A stand-in or disclosed secret cannot promise finer control than the underlying credential allows."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/native_scope_validator.rb",
        "apps/broker/app/controllers/policies_controller.rb",
        "apps/broker/app/controllers/credentials_controller.rb",
        "apps/broker/test/integration/native_scopes_and_credentials_test.rb"
      ],
      note: "NativeScopeValidator enforces canonical native scope dimensions per capability kind, rejects unsupported constraints (422 unsupported_scope_constraint), prevents cross-scope mixing (422 cross_scope_mixing), and rejects promises finer than underlying static credentials (422 coarse_credential)."
    ),
    Rule.new(
      id: "CAP-INDEPENDENT-CATALOG-REVISION",
      spec: "spec/6_capabilities.md#who-grants",
      sentences: [
        "The broker obtains the current reviewed catalog revision independently of the dispatcher.",
        "It refuses unknown or superseded revisions for new launches.",
        "The dispatcher supplies a reference, never a list of grants."
      ],
      status: :implemented,
      files: ["lib/agent_plane_shared/template_catalog.rb", "apps/broker/app/services/launch_authorization.rb", "apps/broker/app/services/harness_launch.rb"],
      note: "Needs independent Git template catalog fetch and revision enforcement in apps/broker."
    ),
    Rule.new(
      id: "CAP-ED25519-LAUNCH-VERIFICATION",
      spec: "spec/6_capabilities.md#who-grants",
      sentences: [
        "Before opening identities the broker verifies the initiating operator and the requested project, compartment and template.",
        "It requires evidence independent of the dispatcher: a single-use broker-minted launch ticket (issued at the broker's private operator ingress from local socket, private-network/edge identity, or `HttpOnly` browser session), a single-use Ed25519-signed launch from an enrolled CLI or API client, or a broker-authorized follow-up bound to those choices.",
        "The broker consumes the launch authorization once; missing or mismatched bindings fail closed."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/launch_authorization.rb",
        "lib/agent_plane_shared/compact_jws.rb",
        "apps/dispatcher/app/services/operator_jws.rb"
      ],
      note: "Broker independently verifies single-use Ed25519 JWS operator launch tokens with jti replay fencing; broker operator ingress for minting launch tickets from local socket / private-network identity / HttpOnly cookie is tracked by CLI-FLAT-MULTIPLAYER-SILENT-AUTH."
    ),
    Rule.new(
      id: "CAP-FOLLOWUP-AND-REPO-ONLY-LAUNCH-BINDING",
      spec: "spec/6_capabilities.md#who-grants",
      sentences: [
        "A follow-up stays in the caller's compartment.",
        "For repository-only launches the broker checks the declared project or first matching project rule and default template in that revision."
      ],
      status: :someday,
      note: "Needs compartment-bound follow-up authorization and project-rule resolution for repo-only launches."
    ),
    Rule.new(
      id: "CAP-INFERENCE-POLICY-RESOLUTION",
      spec: "spec/6_capabilities.md#who-grants",
      sentences: [
        "The broker resolves reusable policies against the verified project and repositories and derives the effective inference policy from the verified project and template.",
        "It grants inference only for models in the template's model set on routes that accept that policy and permit the selected harness via `allowed_harnesses`."
      ],
      status: :implemented,
      files: [
        "lib/agent_plane_shared/template_catalog.rb",
        "apps/broker/app/services/broker_settings.rb",
        "apps/broker/app/services/harness_launch.rb",
        "test/e2e/story_a_t3_e2e_test.rb"
      ],
      tags: [:every_harness],
      note: "Broker independently derives effective inference_policy and enforces template model_set and route allowed_harnesses."
    ),
    Rule.new(
      id: "CAP-PINNED-POLICY-REVISION",
      spec: "spec/6_capabilities.md#who-grants",
      sentences: [
        "The broker pins the resolved policy revision to the session, issues its `granted` scope and assigns only the template's sandbox grants or a narrower subset to each sandbox.",
        "Waking or replacing an identity does not refresh the policy, restore spent approvals or reset reservations.",
        "A catalog edit affects new launches only."
      ],
      status: :implemented,
      files: [
        "apps/broker/db/migrate/20261215080001_create_pinned_session_policies.rb",
        "apps/broker/app/models/pinned_session_policy.rb",
        "apps/broker/app/services/harness_launch.rb",
        "apps/broker/app/services/sandbox_launch.rb",
        "apps/broker/app/controllers/sessions_controller.rb",
        "apps/broker/app/controllers/sandboxes_controller.rb",
        "apps/broker/test/integration/audit_log_and_policy_pinning_test.rb",
        "apps/broker/test/integration/spec_contradictions_test.rb"
      ],
      note: "CONTRADICTION: Catalog reload causes InferenceCall to raise SupersededRevision (403) and ModelRouteResolver reads the live catalog, breaking inference for already-running sessions."
    ),
    Rule.new(
      id: "CAP-PROPOSE-CATALOG-CHANGE",
      spec: "spec/6_capabilities.md#catalog-change-proposals",
      sentences: [
        "With the `propose_catalog_change` capability granted, a session may submit a structured diff scoped strictly to its own project's `setup`/`resume` in its catalog project directory or its own template's `grants.sandbox` (such as `network` or compute bounds).",
        "A proposal never self-applies or widens a live grant; it surfaces to the operator for approval (in GUI clients or `ap proposals`).",
        "On operator approval, the plane commits the change to the catalog Git repository, atomically reloads the access broker and dispatcher, queues a fresh project snapshot build when `setup` changed, and lets the session start a new sandbox under the updated revision."
      ],
      status: :implemented,
      files: [
        "lib/agent_plane_shared/template_catalog.rb",
        "apps/broker/app/models/catalog_proposal.rb",
        "apps/broker/app/services/catalog_proposal_service.rb",
        "apps/broker/app/controllers/catalog_proposals_controller.rb",
        "apps/broker/app/controllers/catalog_mcp_controller.rb",
        "apps/broker/app/models/mcp_token.rb",
        "apps/broker/test/integration/catalog_proposals_test.rb",
        "ap/src/proposals.rs",
        "ap/tests/proposals_cli.rs"
      ],
      note: "Grantable propose_catalog_change capability with strict project/template scoping, /mcp/catalog JSON-RPC tool, operator approval queue in Broker and ap proposals CLI, Git catalog commit + atomic reload, and snapshot rebuild queuing on setup changes."
    ),
    Rule.new(
      id: "CAP-SIGNED-COMPUTE-LEASES",
      spec: "spec/6_capabilities.md#leases",
      sentences: [
        "For reusable capacity the broker checks and reserves all dimensions atomically before authorizing work.",
        "The broker persists the reservation before returning authorization.",
        "A lease binds one operation to its session, grant, exact scope and expiry, signed by the broker's Ed25519 key and independently verified by both the provisioner and compute host runtime.",
        "Retries with the same operation ID and arguments return the existing lease or its terminal status.",
        "Reusing that ID with different arguments is refused.",
        "Queued and starting operations count too.",
        "Identity rotation does not create a second pool."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/sandbox_launch.rb",
        "lib/agent_plane_shared/compact_jws.rb",
        "apps/provisioner/app/services/signed_lease.rb",
        "runtime/src/lease.rs"
      ],
      note: "Atomic capacity reservation and Ed25519-signed leases verified by Provisioner and runtime."
    ),
    Rule.new(
      id: "CAP-LEASE-CONCURRENT-LIMITS-AND-EXCEPTIONS",
      spec: "spec/6_capabilities.md#leases",
      sentences: [
        "Quantities in `requestable` are maximum concurrent totals, not increments.",
        "An approval for 8 vCPU raises the total to 8, not 10.",
        "The broker counts all outstanding leases against the proposed total, never adds overlapping limits, and checks each new allocation against one covering scope.",
        "If committed capacity already exceeds the granted limits, new reservations must fit an active exception.",
        "An exception cannot extend the lifetime of existing work.",
        "A lease cannot outlive its grant; renewal requires a fresh check."
      ],
      status: :someday,
      note: "Needs requestable compute exception accounting and lease renewal checks."
    ),
    Rule.new(
      id: "CAP-LEASE-RELEASE-AND-REVOCATION",
      spec: "spec/6_capabilities.md#leases",
      sentences: [
        "The broker releases capacity on confirmed failure, suspension or termination, or at expiry.",
        "A response timeout alone is not proof of termination.",
        "Without independent confirmation the reservation counts until expiry.",
        "Revocation or session end invalidates authorization immediately; the provisioner must stop the work.",
        "Waking requires a new reservation.",
        "The broker records reservations and releases alongside grant decisions."
      ],
      status: :implemented,
      files: ["apps/broker/app/services/sandbox_launch.rb", "apps/broker/app/services/sandbox_cancellation.rb"],
      note: "Capacity is held until confirmed terminal status or lease expiry."
    ),
    Rule.new(
      id: "CAP-PROVIDER-LEASE-ENFORCEMENT",
      spec: "spec/6_capabilities.md#leases",
      sentences: [
        "A hard physical limit requires the resource provider to enforce one allocation per valid lease and stop it at expiry."
      ],
      status: :implemented,
      files: [
        "apps/provisioner/app/services/signed_lease.rb",
        "runtime/src/lease.rs",
        "apps/provisioner/test/integration/spec_contradictions_test.rb"
      ],
      note: "CONTRADICTION: Provisioner ManagedSandboxesController#wake wakes a ManagedSandbox without verifying a signed broker compute lease."
    ),
    Rule.new(
      id: "CAP-ACCESS-REQUEST-FILING",
      spec: "spec/6_capabilities.md#access-requests",
      sentences: [
        "Every approval is an access request.",
        "A session's identity files one directly with the access broker when it needs a grant it does not hold, including a single use of one tool.",
        "Only `requestable` uses qualify.",
        "Neither the gateways nor the dispatcher decide approvals."
      ],
      status: :implemented,
      files: [
        "apps/broker/db/migrate/20261215110000_create_access_requests_and_hardware_authenticators.rb",
        "apps/broker/app/models/access_request.rb",
        "apps/broker/app/services/access_request_service.rb",
        "apps/broker/app/controllers/access_requests_controller.rb",
        "apps/broker/test/integration/pluggable_approvals_and_access_requests_test.rb"
      ],
      note: "Session identities file access requests directly via POST /v1/access_requests for pinned requestable uses only; sandbox identities, gateways, and dispatcher are refused from filing/deciding approvals."
    ),
    Rule.new(
      id: "CAP-ACCESS-REQUEST-OPERATOR-UI",
      spec: "spec/6_capabilities.md#access-requests",
      sentences: [
        "A person decides each request through a pluggable approval provider configured on the access broker, never inside a client's UI or iframe.",
        "The built-in default provider is the access broker's own HTTPS WebAuthn operator interface; operators may also plug in external providers (such as a native iOS/macOS Secure Enclave app, Okta Verify, Duo, or enterprise PAM) that return a cryptographically verified decision bound to the request ID and canonical arguments digest.",
        "The broker may return the approval URL to the calling client (and optionally send a notification) so the operator can open it directly, while the approval provider displays the session, project, compartment, capability, and exact tool name and arguments as the broker holds them—never displaying the agent's explanation as fact.",
        "Approving always requires a hardware authenticator's assertion bound to that one request; if a capability does not warrant a hardware assertion, it belongs in `granted` rather than `requestable`.",
        "An approved grant goes to the session's identity, never the sandbox's."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/models/hardware_authenticator.rb",
        "apps/broker/app/services/approval_providers/base.rb",
        "apps/broker/app/services/approval_providers/webauthn_provider.rb",
        "apps/broker/app/services/approval_providers/external_webhook_provider.rb",
        "apps/broker/app/services/approval_providers/registry.rb",
        "apps/broker/app/controllers/approvals_controller.rb",
        "apps/broker/app/controllers/authenticators_controller.rb",
        "apps/broker/test/integration/pluggable_approvals_and_access_requests_test.rb"
      ],
      note: "Pluggable ApprovalProviders (built-in HTTPS WebAuthn UI at /approvals/:request_id with X-Frame-Options: DENY and CSP frame-ancestors 'none', plus ExternalWebhookProvider for Secure Enclave/Okta/Duo/PAM) enforce hardware authenticator assertions bound to (request_id, arguments_sha256, nonce), display only broker-held canonical arguments, and issue grants strictly to the session identity."
    ),
    Rule.new(
      id: "CAP-ACCESS-REQUEST-ISSUANCE",
      spec: "spec/6_capabilities.md#access-requests",
      sentences: [
        "At approval the broker rechecks the pinned `requestable` scope.",
        "It issues only the exact approved tool call (consumed atomically on execution) or a short-lived grant within that scope and project.",
        "Every approved grant expires, unless it is for a single use."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/models/capability_grant.rb",
        "apps/broker/app/services/capability_grant_service.rb",
        "apps/broker/app/services/access_request_service.rb",
        "apps/broker/app/services/mcp_gateway_authorization_service.rb",
        "apps/broker/test/integration/pluggable_approvals_and_access_requests_test.rb"
      ],
      note: "AccessRequestService#decide! rechecks pinned requestable scope on approval and issues either an atomically single-use exact-(tool_name, arguments_sha256) CapabilityGrant or an expiring short-lived CapabilityGrant within scope and project."
    ),
    Rule.new(
      id: "CAP-ACCESS-REQUEST-GUARDRAILS",
      spec: "spec/6_capabilities.md#access-requests",
      sentences: [
        "The broker rate-limits each session's requests, across all its identities over the session's life, so a session cannot wear an approver down.",
        "A request left undecided expires and counts as refused.",
        "It can no longer be approved.",
        "Approving never changes the template.",
        "If a compromised gateway forwards an unapproved call anyway, the access broker refuses it."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/access_request_service.rb",
        "apps/broker/app/services/mcp_gateway_authorization_service.rb",
        "apps/broker/app/controllers/access_requests_controller.rb",
        "apps/broker/test/integration/pluggable_approvals_and_access_requests_test.rb"
      ],
      note: "Per-session lifetime rate limiting across rotated identities (429 access_request_rate_limited), automatic expiry-as-refusal (410 request_expired), immutable pinned policy/templates, and fail-closed broker refusal of unapproved gateway calls."
    ),
    Rule.new(
      id: "CAP-MCP-CONFIG-DRIVEN-TOOLKITS",
      spec: "spec/6_capabilities.md#mcp-gateway",
      sentences: [
        "Toolkits decide which tools a session sees, and grants decide which native MCP tool names are `granted`, `requestable`, or `forbidden`.",
        "Any external SaaS or self-hosted Streamable HTTP MCP server is registered purely through template catalog configuration (upstream URL, toolkit slug, and named connection binding in the access broker)—with zero service-specific code or hardcoded allowlists inside agent-plane."
      ],
      status: :implemented,
      files: ["gateways/mcp/mcp.go", "apps/broker/app/models/mcp_token.rb", "test/e2e/mcp_gateway_and_cutover_e2e_test.rb"],
      note: "Config-driven Streamable HTTP MCP gateway (gateways/mcp) with per-toolkit routing and catalog configuration."
    ),
    Rule.new(
      id: "CAP-MCP-GATEWAY-ENFORCEMENT",
      spec: "spec/6_capabilities.md#mcp-gateway",
      sentences: [
        "The gateway holds no credentials and decides no approvals.",
        "Its upstream requests go through the access broker on the calling session's behalf, so a tool call beyond the session's grants is refused by the broker.",
        "Instead of returning the refusal, the gateway may hold the call while the session's access request is decided, then retry it.",
        "A session's token reaches only its template's toolkits and cannot manage the gateway."
      ],
      status: :implemented,
      files: [
        "gateways/mcp/mcp.go",
        "apps/broker/app/controllers/mcp_controller.rb",
        "apps/broker/app/services/mcp_gateway_authorization_service.rb",
        "apps/broker/app/services/oauth_connection_manager.rb",
        "apps/broker/test/integration/broker_credential_boundary_test.rb",
        "apps/broker/test/integration/spec_contradictions_test.rb",
        "gateways/mcp/spec_contradictions_test.go",
        "test/e2e/mcp_gateway_and_cutover_e2e_test.rb"
      ],
      note: "MCP gateway holds no upstream credentials, exchanges caller tokens for dual-principal broker tokens, and proxies all upstream MCP traffic through Broker POST /v1/mcp/proxy where Broker enforces grants and injects credentials via SealedSecret."
    ),
    Rule.new(
      id: "CAP-MCP-SCHEMA-VALIDATION",
      spec: "spec/6_capabilities.md#mcp-gateway",
      sentences: [
        "`ap doctor` and template catalog validation check every tool name in a template's `granted` and `requestable` lists against the MCP server's live `tools/list` schema, flagging unknown or drifted tool names before a session launches.",
        "`ap credential plan <template>` can scaffold a starter read-only tool allowlist from `tools/list`."
      ],
      status: :implemented,
      files: ["ap/src/doctor.rs", "ap/src/admin.rs", "ap/tests/doctor_and_plan.rs"],
      note: "ap doctor validates catalog and live MCP tools/list schemas; ap credential plan outputs minimal permissions and MCP allowlist scaffolds."
    ),
    Rule.new(
      id: "CAP-MODEL-GATEWAY-BUDGETS",
      spec: "spec/6_capabilities.md#model-gateway-and-model-routes",
      sentences: [
        "Inference routes through the model gateway, which tracks usage and enforces per-session token and dollar spend budgets (in addition to request limits) and reports cumulative session usage and cost to the dispatcher."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/models/inference_call.rb",
        "apps/broker/app/models/session_usage.rb",
        "apps/broker/app/services/model_pricing.rb",
        "apps/broker/app/services/inference_events.rb",
        "apps/broker/app/services/inference_stream.rb",
        "apps/broker/app/services/dispatcher_usage_reporter.rb",
        "apps/broker/app/controllers/inference_controller.rb",
        "apps/broker/app/controllers/sessions_controller.rb",
        "apps/broker/test/integration/model_gateway_budgets_test.rb"
      ],
      note: "Broker tracks cumulative per-session tokens and microdollar cost via SessionUsage and ModelPricing, enforces request, token, and dollar spend budgets on exchange/consume with structured 429 responses, and reports usage to Dispatcher."
    ),
    Rule.new(
      id: "CAP-MODEL-GATEWAY-BROKERED-EGRESS",
      spec: "spec/6_capabilities.md#model-gateway-and-model-routes",
      sentences: [
        "The model gateway holds no provider credential or subscription login.",
        "It reaches inference providers through the access broker on the calling session's behalf, injecting credentials on egress and redacting accidental key disclosure."
      ],
      status: :implemented,
      files: [
        "gateways/model/model.go",
        "gateways/model/routing/routing.go",
        "apps/broker/app/controllers/inference_controller.rb",
        "apps/broker/app/services/model_route_resolver.rb",
        "apps/broker/app/services/inference_route.rb",
        "apps/broker/app/services/inference_stream.rb",
        "apps/broker/test/integration/broker_credential_boundary_test.rb",
        "apps/broker/test/integration/spec_contradictions_test.rb",
        "gateways/model/routing/spec_contradictions_test.go"
      ],
      note: "Model gateway never receives raw auth_header and proxies /v1/route/* through Broker POST /v1/inference/egress (and /v1/harnesses/* through /v1/inference/*), where Broker injects credentials via SealedSecret and redacts accidental secret disclosure."
    ),
    Rule.new(
      id: "CAP-MODEL-ROUTE-API-AND-MULTI-HARNESS",
      spec: "spec/6_capabilities.md#model-route-types-and-allowed_harnesses",
      sentences: [
        "Operators define model routes in the catalog, declaring each route's `inference_provider`, `tags` (such as `subscription`, `usa-no-train`, or `hipaa-baa`), and `allowed_harnesses`:",
        "**API-key routes:** open to any harness through the model gateway with protocol translation and live model discovery.",
        "**Multi-harness subscription routes (such as ChatGPT):** permitted for the harnesses listed in `allowed_harnesses` (such as `pi` and `codex`) through the model gateway, with the access broker injecting the OAuth credential on egress."
      ],
      status: :implemented,
      files: ["apps/broker/app/models/model_route.rb", "apps/broker/app/services/model_route_resolver.rb", "apps/broker/app/controllers/model_routes_controller.rb", "gateways/model/model.go"],
      tags: [:every_harness],
      note: "ModelRoute supports api_key and subscription billings with allowed_harnesses enforcement; ModelRouteResolver selects by harness and model_id."
    ),
    Rule.new(
      id: "CAP-MODEL-ROUTE-FIRST-PARTY-PASSTHROUGH",
      spec: "spec/6_capabilities.md#model-route-types-and-allowed_harnesses",
      sentences: [
        "**First-party pass-through subscription routes (such as Claude):** pinned to `allowed_harnesses: [claude]`.",
        "The official harness presents only its session identity and sends its native protocol through the model gateway in pass-through mode (without protocol rewriting), while the access broker injects the OAuth credential on egress and enforces budgets, revocation, and usage logging.",
        "Any other harness attempting to use the route is rejected."
      ],
      status: :implemented,
      files: ["apps/broker/app/services/model_route_resolver.rb", "apps/broker/app/models/model_route.rb"],
      tags: [:every_harness],
      note: "FIRST_PARTY_PASSTHROUGH_PROVIDERS (claude, claude-code, anthropic) pin routes via auth_mode=first_party_passthrough; other harnesses are rejected by ModelRouteResolver."
    ),
    Rule.new(
      id: "CAP-MODEL-ROUTE-HOST-AUTH",
      spec: "spec/6_capabilities.md#model-route-types-and-allowed_harnesses",
      sentences: [
        "**First-party host-authenticated subscription routes (such as agy):** pinned to `allowed_harnesses: [agy]`.",
        "The official harness runs on its harness host with its subscription auth isolated from the sandbox and from other compartments' credentials (an explicit accepted risk), reporting usage and events through the harness adapter, while any other harness attempting to use the route is rejected."
      ],
      status: :implemented,
      files: ["apps/broker/app/services/model_route_resolver.rb", "apps/broker/app/models/model_route.rb"],
      tags: [:every_harness],
      note: "HOST_AUTH_PROVIDERS (agy) use auth_mode=host_auth; no egress credential injection, harness host handles auth isolation; other harnesses are rejected."
    ),
    Rule.new(
      id: "CAP-TEMPLATE-COMPOSITION-AND-STARLARK-RULES",
      spec: "spec/6_capabilities.md#template-composition-starlark-rules-and-dynamic-model-discovery",
      sentences: [
        "Templates share a single YAML schema; any block (such as `grants.inference`, `grants.sandbox`, or `grants.mcp`) may stay inline or be extracted into a reusable file via `$include` (or `extends`).",
        "Operators enforce static template guardrails and runtime model filters using hermetic, zero-I/O **Starlark** rules executed in a sandboxed evaluator.",
        "Static template rules (`check_template`) run on catalog load, CI, `ap catalog check`, `propose_catalog_change` dry-runs, and session launch, failing closed with the violating rule and field."
      ],
      status: :implemented,
      files: [
        "crates/ap-catalog/src/starlark_policy.rs",
        "ap/src/catalog.rs",
        "ap/tests/catalog_check_cli.rs",
        "lib/agent_plane_shared/starlark_policy_evaluator.rb",
        "lib/agent_plane_shared/template_catalog.rb",
        "apps/broker/app/services/catalog_proposal_service.rb",
        "apps/broker/app/controllers/catalog_proposals_controller.rb",
        "apps/broker/app/controllers/catalog_mcp_controller.rb",
        "apps/broker/app/controllers/placements_controller.rb",
        "apps/broker/test/integration/starlark_rules_and_includes_test.rb",
        "lib/agent_plane_shared/template_catalog.rb"
      ],
      note: "Single-schema YAML $include/extends composition with strict path confinement and cycle detection across Broker, Dispatcher, and ap; hermetic zero-I/O Starlark evaluator (check_template and filter_models) enforced on catalog load, ap catalog check [--json], propose_catalog_change dry-runs (422 policy_violation), and session launch."
    ),
    Rule.new(
      id: "CAP-MODEL-ROUTE-PRIORITY-AND-POLICY",
      spec: "spec/6_capabilities.md#template-composition-starlark-rules-and-dynamic-model-discovery",
      sentences: [
        "Route preference belongs to the template: a template lists its permitted `grants.inference.routes` in explicit order, and the first route in that list serving the requested model (and permitting the harness) wins.",
        "On transient rate limits or exhaustion (`429`), the plane retries that route with exponential backoff and jitter (honoring `Retry-After`)."
      ],
      status: :implemented,
      files: [
        "apps/broker/app/services/model_route_resolver.rb",
        "apps/broker/app/services/rate_limit_retry.rb",
        "apps/broker/app/services/inference_stream.rb",
        "lib/agent_plane_shared/template_catalog.rb",
        "apps/broker/app/models/inference_call.rb",
        "apps/broker/app/controllers/inference_controller.rb",
        "apps/broker/test/integration/ordered_routes_and_rate_limit_retry_test.rb",
        "lib/agent_plane_shared/template_catalog.rb",
        "gateways/model/routing/spec_contradictions_test.go"
      ],
      note: "CONTRADICTION: Model gateway /v1/route/* fails over to the next route on HTTP 429 instead of retrying the winning route with backoff and jitter."
    ),
    Rule.new(
      id: "CAP-DYNAMIC-MODEL-DISCOVERY",
      spec: "spec/6_capabilities.md#template-composition-starlark-rules-and-dynamic-model-discovery",
      sentences: [
        "Neither harnesses, GUI clients, nor the template catalog ship a hardcoded model list.",
        "The access broker discovers live model IDs dynamically from upstream provider endpoints for API-key routes and from sibling provider discovery and cached `models.dev` provider catalogs for subscription, host-authenticated, and non-API-key routes.",
        "The dispatcher enriches discovered models with cached `models.dev` metadata (reasoning effort levels, context limits, modalities, release dates, pricing) without hiding newly released models absent from `models.dev`, and applies the template's Starlark `filter_models` rules.",
        "`ap models preview <template>` live-resolves a template against the gateway and shows the exact models and winning routes available right now."
      ],
      status: :implemented,
      files: [
        "lib/agent_plane_shared/models_dev_catalog.rb",
        "lib/agent_plane_shared/starlark_policy_evaluator.rb",
        "lib/agent_plane_shared/template_catalog.rb",
        "apps/dispatcher/app/controllers/models_controller.rb",
        "apps/dispatcher/config/routes.rb",
        "apps/dispatcher/test/integration/models_dev_and_starlark_preview_test.rb",
        "ap/src/models.rs",
        "ap/src/main.rs",
        "ap/tests/models_preview_cli.rs",
        "test/e2e/story_a_t3_e2e_test.rb"
      ],
      tags: [:every_harness],
      note: "Dispatcher discovers live models from broker/gateway, optionally enriches them via cached ModelsDevCatalog (never hiding day-0 models absent from models.dev), applies hermetic Starlark filter_models rules, exposes GET /v1/models/preview with explain=true, and ap models preview <template> renders the live table and exclusions."
    )
  ])
end

by_sentence = Hash.new { |h, k| h[k] = [] }
CapabilitiesSteps::RULES.each_value do |rule|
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
