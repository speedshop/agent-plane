# Capabilities

A capability is a service or resource an identity can use through a grant, such as a GitHub repository, an inference provider or sandbox compute. The capabilities layer gives sessions that access without putting credentials in the harness or the sandbox.

This includes:

1. Credentials, identities, grants, leases and access requests, through the access broker.
2. LLM inference, through a model gateway.
3. MCP servers, through an MCP gateway.
4. Sandbox compute and hosted harness placement, through the provisioner.

## Capability providers

A capability names what can be used; a provider implements it. The dispatcher requests operations through the broker, not a privileged provider API. The broker checks the caller, action and scope, reserves capacity where required and forwards only the authorized operation to the provider. Results and resource handles return to the dispatcher. A handle identifies a resource; it is not authority to operate on it.

For example, a chatbot needs only harness placement. A coding session with a workspace also needs sandbox compute. The broker checks each operation separately:

- Starting or recovering a hosted harness uses the dispatcher's service grant bound to a verified hosted session, not a grant available to the agent. It permits one current harness for that session, not arbitrary code execution.
- Starting or waking a session sandbox draws on the session's compute grant, even when the dispatcher arranges the initial allocation before the harness starts. Standalone work uses its own verified launch.
- Service grants for suspension, cancellation and cleanup are confined to the recorded resources. They survive session closure for cleanup but cannot start work. Retries cannot duplicate resources.

Sandbox compute is a capability provided by the [provisioner](3_provisioner.md#sandbox-compute-tools) and reached through the MCP gateway under the calling session's compute grant. When the broker authorizes sandbox creation for a session, it mints the new sandbox's identity parented to that session's identity (within the template's sandbox grants or a narrower subset), so closing or revoking the session automatically invalidates every sandbox identity it spawned.

The provider owns placement, artifact capture, and resource state. The broker owns authorization, not scheduling.

## Identities

Each session has its own identity, and each sandbox has its own identity, which the access broker issues when the dispatcher opens them:

- The session's identity, held by its harness. It reaches only the gateways, endpoints and tools allowed by its grants and configuration.
- A sandbox's identity, held by that sandbox (whether attached to a session or standalone). It holds only the template's sandbox grants (or a narrower subset): the git remote, upstream APIs that tools in the sandbox call themselves, and dynamic secrets that tools in the sandbox use directly.

An identity proves who is asking and permits nothing by itself; its grants do. It is still a secret: whoever holds it can do whatever its grants allow until it is closed. An identity lasts as long as its holder; the tokens it presents are short-lived and renewed.

Neither the harness nor the sandbox holds a credential unless a grant discloses one. A sandbox has the network access its template allows, unrestricted by default.

Services, such as the gateways, have identities too.

A token for an identity is valid only at the service it was issued for. When a gateway acts for a session, it exchanges the session's token for a broker token naming both the session and the gateway, and the broker requires both to be allowed. A gateway can act only for sessions currently calling it, and only until their tokens expire.

## Access broker

The access broker holds every credential, issues and closes identities, and keeps grants and access requests. No credential is stored in a template, a catalog, or a repository.

It uses credentials on an identity's behalf, within that identity's grants, by injecting them into upstream requests. Traffic that does not go through the broker still reaches the network, without credentials.

Closing an identity ends its access within one minute.

The broker records every brokered request, refusal, access request, and decision in an append-only, hash-chained audit log attributed to the session that made it, which no compromised gateway or dispatcher can update or delete, and which never records raw credentials.

The access broker keeps the minimal self-contained registry of operators, enrolled devices/keys, and WebAuthn hardware authenticators. Enrolling or revoking a hardware authenticator in the access broker requires a fresh hardware authenticator assertion directly in the broker. Revoking an operator or device causes the dispatcher to end all running sessions started by that key and causes the broker to reject new launches and close all of its session and sandbox identities within one minute.

### Grants, stand-ins, and minted credentials

A grant names one capability and its scope as narrowly as the service allows, such as one repository, one MCP toolkit tool set, a read-only database role, or one inference provider. It may expire. A sandbox's grants end within one minute of that sandbox ending (or its session ending), and a session's grants end within one minute of the session ending. When a harness or sandbox is replaced, its grants move to its new identity, including grants from approved access requests.

For credentialed access a grant is normally brokered: the credential stays with the access broker, and the template references a named connection in the project's compartment (backed by OAuth, a GitHub App installation, or a static token). A brokered sandbox grant in `grants.env` maps an environment variable name to a connection; the sandbox then gets a stand-in there, such as `GH_TOKEN`, so tools such as `git` and `gh` work unchanged. The sandbox's upstream traffic for that capability passes through the broker, which verifies the active sandbox identity, swaps the stand-in for the real credential on egress, and records the request.

A stand-in grant does not invent a custom HTTP action vocabulary or path parser in the broker: the upstream credential's own scope is its limit. This works across three tiers:

1. **Minted downscoped credentials:** For providers that support ephemeral downscoped minting (such as a GitHub App or AWS STS role), a template may declare the provider's own native permission block (for example, GitHub `repositories` and `permissions: { contents: write, pull_requests: write }`). At sandbox launch, the broker mints a short-lived token scoped strictly to that native block and the project's compartment, hides it behind a stand-in, and revokes it within one minute of sandbox termination.
2. **Scoped static credentials with introspection:** For providers offering scoped static tokens (such as fine-grained GitHub PATs, JMAP tokens, Sentry, or Datadog), the operator registers a narrowly scoped credential in the broker. `ap doctor` calls optional provider introspection endpoints to flag expired, missing, or over-privileged scopes, and `ap credential plan <template>` outputs the minimal provider-native permission block required by a template.
3. **Unscoped personal tokens (MCP-only):** Capabilities whose upstream service offers only all-or-nothing personal tokens with no upstream scoping are refused as sandbox stand-ins and must be exposed only through the MCP gateway, where native MCP tool names bound every call.

A grant may instead disclose a dynamic secret, such as a database login the broker creates for the session and deletes when the grant ends. Only an operator, working directly in the broker, discloses a static credential.

### Grant policies

A blank template grants nothing—no inference, no sandbox, no network, no MCP toolkits, and no plane capabilities. Every capability is opt-in: a template declares a grant policy classifying each tool or capability as `granted`, `requestable`, or `forbidden` (omitted). The policy is not a grant: it describes what the broker may issue. For example:

```yaml
grants:
  sandbox:
    granted: {cpu: 2, memory: 4GiB, features: [linux], surfaces: [owned], max_concurrent: 2, network: none}
    requestable: {cpu: 16, memory: 32GiB, features: [linux, xcode, cuda], surfaces: [owned, elastic], max_concurrent: 8, network: public}
  env:
    GH_TOKEN:
      connection: acme-github
      repositories: [acme/web-app]
      permissions: {contents: write, pull_requests: write}
  mcp:
    sentry:
      connection: acme-sentry
      granted: [list_issues, get_issue]
      requestable: [resolve_issue]
    linear:
      connection: acme-linear
      granted: [list_issues]
      requestable: [create_issue]
```

`grants.<capability>.granted` is the scope granted at launch. `requestable` describes the scope of an exception, not extra authority at launch. Anything omitted is `forbidden`. Entries under `grants.env` (or marked `sandbox: true`) give access to the sandbox identity, which cannot file access requests; the broker rejects `requestable` on those entries. For each proposed use the broker checks, in order:

1. **Granted:** an active grant covers the whole use, including outstanding reservations. Allow it.
2. **Requestable:** the proposed use fits `requestable`. Refuse the use and offer an access request.
3. **Forbidden:** refuse both the use and any access request for it. A direct filing gets the same check; no operator prompt is sent.

Each capability defines its scope dimensions using the upstream's native names (such as native MCP tool names or compute dimensions). The broker rejects unsupported constraints rather than ignoring them. It never combines a tool or action from one scope with a resource from another. A stand-in or disclosed secret cannot promise finer control than the underlying credential allows.

### Who grants

The broker obtains the current reviewed catalog revision independently of the dispatcher. It refuses unknown or superseded revisions for new launches. The dispatcher supplies a reference, never a list of grants.

Before opening identities the broker verifies the initiating operator and the requested project, compartment and template. It requires evidence independent of the dispatcher: a single-use broker-minted launch ticket (issued at the broker's private operator ingress from local socket, private-network/edge identity, or `HttpOnly` browser session) or a single-use Ed25519-signed launch from an enrolled CLI or API client. For repository-only launches the broker checks the declared project or first matching project rule and default template in that revision. The broker consumes the launch authorization once; missing or mismatched bindings fail closed.

The broker resolves reusable policies against the verified project and repositories and derives the effective inference policy from the verified project and template. It grants inference only for models in the template's model set on routes that accept that policy and permit the selected harness via `allowed_harnesses`.

The broker pins the resolved policy revision to the session, issues its `granted` scope and assigns only the template's sandbox grants or a narrower subset to each sandbox. Waking or replacing an identity does not refresh the policy, restore spent approvals or reset reservations. A catalog edit affects new launches only.

### Catalog change proposals

With the `propose_catalog_change` capability granted, a session may submit a structured diff scoped strictly to its own project's `setup`/`resume` in its catalog project directory or its own template's `grants.sandbox` (such as `network` or compute bounds). A proposal never self-applies or widens a live grant; it surfaces to the operator for approval (in GUI clients or `ap proposals`). On operator approval, the plane commits the change to the catalog Git repository, atomically reloads the access broker and dispatcher, queues a fresh project snapshot build when `setup` changed, and lets the session start a new sandbox under the updated revision.

### Leases

For reusable capacity the broker checks and reserves all dimensions atomically before authorizing work. The broker persists the reservation before returning authorization. A lease binds one operation to its session, grant, exact scope and expiry, signed by the broker's Ed25519 key and independently verified by both the provisioner and compute host runtime. Retries with the same operation ID and arguments return the existing lease or its terminal status. Reusing that ID with different arguments is refused. Queued and starting operations count too. Identity rotation does not create a second pool.

Quantities in `requestable` are maximum concurrent totals, not increments. An approval for 8 vCPU raises the total to 8, not 10. The broker counts all outstanding leases against the proposed total, never adds overlapping limits, and checks each new allocation against one covering scope. If committed capacity already exceeds the granted limits, new reservations must fit an active exception. An exception cannot extend the lifetime of existing work. A lease cannot outlive its grant; renewal requires a fresh check.

The broker releases capacity on confirmed failure, suspension or termination, or at expiry. A response timeout alone is not proof of termination. Without independent confirmation the reservation counts until expiry. Revocation or session end invalidates authorization immediately; the provisioner must stop the work. Waking requires a new reservation. The broker records reservations and releases alongside grant decisions.

This bounds concurrent **authorizations** per session, not total spend or physical usage by a compromised provider. A hard physical limit requires the resource provider to enforce one allocation per valid lease and stop it at expiry. The broker does not choose hosts or track their free capacity.

### Access requests

Every approval is an access request. A session's identity files one directly with the access broker when it needs a grant it does not hold, including a single use of one tool. Only `requestable` uses qualify. Neither the gateways nor the dispatcher decide approvals.

- A person decides each request through a pluggable approval provider configured on the access broker, never inside a client's UI or iframe. The built-in default provider is the access broker's own HTTPS WebAuthn operator interface; operators may also plug in external providers (such as a native iOS/macOS Secure Enclave app, Okta Verify, Duo, or enterprise PAM) that return a cryptographically verified decision bound to the request ID and canonical arguments digest. The broker may return the approval URL to the calling client (and optionally send a notification) so the operator can open it directly, while the approval provider displays the session, project, compartment, capability, and exact tool name and arguments as the broker holds them—never displaying the agent's explanation as fact. Approving always requires a hardware authenticator's assertion bound to that one request; if a capability does not warrant a hardware assertion, it belongs in `granted` rather than `requestable`. An approved grant goes to the session's identity, never the sandbox's.
- At approval the broker rechecks the pinned `requestable` scope. It issues only the exact approved tool call (consumed atomically on execution) or a short-lived grant within that scope and project.
- Every approved grant expires, unless it is for a single use.
- The broker rate-limits each session's requests, across all its identities over the session's life, so a session cannot wear an approver down.
- A request left undecided expires and counts as refused. It can no longer be approved.
- Approving never changes the template. Adding a grant to a template is a separate, reviewed change to the template catalog.
- If a compromised gateway forwards an unapproved call anyway, the access broker refuses it.

## MCP gateway

The MCP gateway gives a session its tools. Toolkits decide which tools a session sees, and grants decide which native MCP tool names are `granted`, `requestable`, or `forbidden`.

Any external SaaS or self-hosted Streamable HTTP MCP server is registered purely through template catalog configuration (upstream URL, toolkit slug, and named connection binding in the access broker)—with zero service-specific code or hardcoded allowlists inside agent-plane.

The gateway holds no credentials and decides no approvals. Its upstream requests go through the access broker on the calling session's behalf, so a tool call beyond the session's grants is refused by the broker. Instead of returning the refusal, the gateway may hold the call while the session's access request is decided, then retry it. A session's token reaches only its template's toolkits and cannot manage the gateway.

For external MCP toolkits, the gateway enables **progressive disclosure** by default unless a template grant explicitly opts out (`exposure: direct` or `direct: true`). In progressive mode, `tools/list` returns compact gateway meta-tools (`search_tools`, `describe_tool`, `call_tool`, and `read_tool_output`) without eagerly dumping upstream tool schemas into harness context. Upstream `tools/list` schemas are fetched lazily, cached briefly per session and toolkit, and filtered through the broker's `allowed_tools` and `forbidden_tools` so forbidden or ungranted tools are never disclosed. On `call_tool`, the gateway unwraps the inner upstream tool name and forwards a normal `tools/call` through the access broker so grants, forbidden rules, requestable approvals, response redaction, and audit logging operate on the real upstream tool name. Plane-provided core toolkits (`sandbox`, `catalog`, `dispatcher`, `client`) default to direct exposure.

When any upstream MCP `tools/call` text response exceeds the gateway's inline threshold (below the lowest supported harness inline cap), the gateway caps the inline response, stores the full output in a session-scoped bounded ephemeral buffer with an opaque `output_id`, and returns a truncated preview with total size and paging instructions. Sessions page or search their own buffered outputs through the gateway's `read_tool_output` tool without relaxing harness host-filesystem confinement; cross-session or unknown `output_id` lookups are rejected.

`ap doctor` and template catalog validation check every tool name in a template's `granted` and `requestable` lists against the MCP server's live `tools/list` schema, flagging unknown or drifted tool names before a session launches. `ap credential plan <template>` can scaffold a starter read-only tool allowlist from `tools/list`.

## Model gateway and model routes

Inference routes through the model gateway, which tracks usage and enforces per-session token and dollar spend budgets (in addition to request limits) and reports cumulative session usage and cost to the dispatcher.

The model gateway holds no provider credential or subscription login. It reaches inference providers through the access broker on the calling session's behalf, injecting credentials on egress and redacting accidental key disclosure.

### Model route types and `allowed_harnesses`

Operators define model routes in the catalog, declaring each route's `inference_provider`, `tags` (such as `subscription`, `usa-no-train`, or `hipaa-baa`), and `allowed_harnesses`:

- **API-key routes:** open to any harness through the model gateway with protocol translation and live model discovery.
- **Multi-harness subscription routes (such as ChatGPT):** permitted for the harnesses listed in `allowed_harnesses` (such as `pi` and `codex`) through the model gateway, with the access broker injecting the OAuth credential on egress.
- **First-party pass-through subscription routes (such as Claude):** pinned to `allowed_harnesses: [claude]`. The official harness presents only its session identity and sends its native protocol through the model gateway in pass-through mode (without protocol rewriting), while the access broker injects the OAuth credential on egress and enforces budgets, revocation, and usage logging. Any other harness attempting to use the route is rejected.
- **First-party host-authenticated subscription routes (such as agy):** pinned to `allowed_harnesses: [agy]`. The official harness runs on its harness host with its subscription auth isolated from the sandbox and from other compartments' credentials (an explicit accepted risk), reporting usage and events through the harness adapter, while any other harness attempting to use the route is rejected.

### Template composition, Starlark rules, and dynamic model discovery

Templates share a single YAML schema; any block (such as `grants.inference`, `grants.sandbox`, or `grants.mcp`) may stay inline or be extracted into a reusable file via `$include` (or `extends`).

Operators enforce static template guardrails and runtime model filters using hermetic, zero-I/O **Starlark** rules executed in a sandboxed evaluator. Static template rules (`check_template`) run on catalog load, CI, `ap catalog check`, `propose_catalog_change` dry-runs, and session launch, failing closed with the violating rule and field.

Route preference belongs to the template: a template lists its permitted `grants.inference.routes` in explicit order, and the first route in that list serving the requested model (and permitting the harness) wins. On transient rate limits or exhaustion (`429`), the plane retries that route with exponential backoff and jitter (honoring `Retry-After`).

Neither harnesses, GUI clients, nor the template catalog ship a hardcoded model list. The access broker discovers live model IDs dynamically from upstream provider endpoints for API-key routes and from sibling provider discovery and cached `models.dev` provider catalogs for subscription, host-authenticated, and non-API-key routes. The dispatcher enriches discovered models with cached `models.dev` metadata (reasoning effort levels, context limits, modalities, release dates, pricing) without hiding newly released models absent from `models.dev`, and applies the template's Starlark `filter_models` rules. `ap models preview <template>` live-resolves a template against the gateway and shows the exact models and winning routes available right now.
