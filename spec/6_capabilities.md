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

All sandbox operations—creating, listing, cancelling, running commands, reading and writing files, waiting, streaming logs, and reading artifacts—belong to the single sandbox capability API reached through the MCP gateway and authorized by the access broker under the calling session's compute grant. A harness adapter may bind the session's default sandbox as the target for native `bash`, `read`, `write`, and `edit` tools, but every sandbox (initial, additional, interactive, or one-shot) uses the same API and grant model. When the broker authorizes sandbox creation for a session, it mints the new sandbox's identity parented to that session's identity (within the template's sandbox grants or a narrower subset), so closing or revoking the session automatically invalidates every sandbox identity it spawned, and reports lifecycle outcomes to the dispatcher for tracking.

The provider owns placement, artifact capture, and resource state. The broker owns authorization, not scheduling. Under the hood, the sandbox capability reaches running sandboxes over their authenticated sandbox endpoints.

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

Enrolling or revoking a hardware authenticator in the access broker requires a fresh hardware authenticator assertion directly in the broker. Revoking an operator or device causes the dispatcher to end all running sessions started by that key and causes the broker to reject new launches and close all of its session and sandbox identities within one minute.

### Grants, stand-ins, and minted credentials

A grant names one capability and its scope as narrowly as the service allows, such as one repository, one MCP toolkit tool set, a read-only database role, or one inference provider. It may expire. A sandbox's grants end within one minute of that sandbox ending (or its session ending), and a session's grants end within one minute of the session ending. When a harness or sandbox is replaced, its grants move to its new identity, including grants from approved access requests.

For credentialed access a grant is normally brokered: the credential stays with the access broker, and the template references a named connection in the project's compartment (backed by OAuth, a GitHub App installation, or a static token). A brokered sandbox grant in `grants.env` maps an environment variable name to a connection; the sandbox then gets a stand-in there, such as `GH_TOKEN`, so tools such as `git` and `gh` work unchanged. The sandbox's upstream traffic for that capability passes through the broker, which verifies the active sandbox identity, swaps the stand-in for the real credential on egress, and records the request.

A stand-in grant does not invent a custom HTTP action vocabulary or path parser in the broker: the upstream credential's own scope is its limit. This works across three tiers:

1. **Minted downscoped credentials:** For providers that support ephemeral downscoped minting (such as a GitHub App or AWS STS role), a template may declare the provider's own native permission block (for example, GitHub `repositories` and `permissions: { contents: write, pull_requests: write }`). At sandbox launch, the broker mints a short-lived token scoped strictly to that native block and the project's compartment, hides it behind a stand-in, and revokes it within one minute of sandbox termination.
2. **Scoped static credentials with introspection:** For providers offering scoped static tokens (such as fine-grained GitHub PATs, JMAP tokens, Sentry, or Datadog), the operator registers a narrowly scoped credential in the broker. `ap doctor` calls optional provider introspection endpoints to flag expired, missing, or over-privileged scopes, and `ap credential plan <template>` outputs the minimal provider-native permission block required by a template.
3. **Unscoped personal tokens (MCP-only):** Capabilities whose upstream service offers only all-or-nothing personal tokens with no upstream scoping are refused as sandbox stand-ins and must be exposed only through the MCP gateway, where native MCP tool names bound every call.

A grant may instead disclose a dynamic secret, such as a database login the broker creates for the session and deletes when the grant ends. Only an operator, working directly in the broker, discloses a static credential.

### Grant policies

A template declares a grant policy classifying each tool or capability as `granted`, `requestable`, or `forbidden` (omitted). The policy is not a grant: it describes what the broker may issue. For example:

```yaml
grants:
  sandbox:
    granted: {cpu: 2, memory: 4GiB, features: [linux], surfaces: [owned], max_concurrent: 2}
    requestable: {cpu: 16, memory: 32GiB, features: [linux, xcode, cuda], surfaces: [owned, elastic], max_concurrent: 8}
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

Before opening identities the broker verifies the initiating authority and its allowed project, compartment and template against broker-held launch permissions. It requires evidence independent of the dispatcher: a single-use Ed25519-signed launch from a client or a broker-authorized follow-up bound to those choices. A follow-up stays in the caller's compartment. For repository-only launches the broker checks the declared project or first matching project rule and default template in that revision. The broker consumes the launch authorization once; missing or mismatched bindings fail closed.

The broker resolves reusable policies against the verified project and repositories and derives the effective inference policy from the verified project and template. It grants inference only for models in the template's model set on routes that accept that policy and permit the selected harness via `allowed_harnesses`.

The broker pins the resolved policy revision to the session, issues its `granted` scope and assigns only the template's sandbox grants or a narrower subset to each sandbox. Waking or replacing an identity does not refresh the policy, restore spent approvals or reset reservations. A catalog edit affects new launches only.

### Leases

For reusable capacity the broker checks and reserves all dimensions atomically before authorizing work. The broker persists the reservation before returning authorization. A lease binds one operation to its session, grant, exact scope and expiry, signed by the broker's Ed25519 key and independently verified by both the provisioner and compute host runtime. Retries with the same operation ID and arguments return the existing lease or its terminal status. Reusing that ID with different arguments is refused. Queued and starting operations count too. Identity rotation does not create a second pool.

Quantities in `requestable` are maximum concurrent totals, not increments. An approval for 8 vCPU raises the total to 8, not 10. The broker counts all outstanding leases against the proposed total, never adds overlapping limits, and checks each new allocation against one covering scope. If committed capacity already exceeds the granted limits, new reservations must fit an active exception. An exception cannot extend the lifetime of existing work. A lease cannot outlive its grant; renewal requires a fresh check.

The broker releases capacity on confirmed failure, suspension or termination, or at expiry. A response timeout alone is not proof of termination. Without independent confirmation the reservation counts until expiry. Revocation or session end invalidates authorization immediately; the provisioner must stop the work. Waking requires a new reservation. The broker records reservations and releases alongside grant decisions.

This bounds concurrent **authorizations** per session, not total spend or physical usage by a compromised provider. A hard physical limit requires the resource provider to enforce one allocation per valid lease and stop it at expiry. The broker does not choose hosts or track their free capacity.

### Access requests

Every approval is an access request. A session's identity files one directly with the access broker when it needs a grant it does not hold, including a single use of one tool. Only `requestable` uses qualify. Neither the gateways nor the dispatcher decide approvals.

- A person decides each request in the access broker's own operator interface, never in a client. It displays the session, project, compartment, capability, and exact tool name and arguments as the broker holds them, and never displays the agent's explanation as fact. Approving takes their hardware authenticator's assertion, bound to that one request. An approved grant goes to the session's identity, never the sandbox's.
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

`ap doctor` and template catalog validation check every tool name in a template's `granted` and `requestable` lists against the MCP server's live `tools/list` schema, flagging unknown or drifted tool names before a session launches. `ap credential plan <template>` can scaffold a starter read-only tool allowlist from `tools/list`.

## Model gateway and model routes

Inference routes through the model gateway, which tracks usage and enforces per-session token and dollar spend budgets (in addition to request limits) and reports cumulative session usage and cost to the dispatcher.

The model gateway holds no provider credential or subscription login. It reaches inference providers through the access broker on the calling session's behalf, injecting credentials on egress and redacting accidental key disclosure.

### Model route types and `allowed_harnesses`

Each model route declares its `inference_provider`, `billing` (`api_key` or `subscription`), `inference_policies`, `allowed_harnesses`, and priority:

- **API-key routes:** open to any harness through the model gateway with protocol translation and live model discovery.
- **Multi-harness subscription routes (such as ChatGPT):** permitted for the harnesses listed in `allowed_harnesses` (such as `pi` and `codex`) through the model gateway, with the access broker injecting the OAuth credential on egress.
- **First-party pass-through subscription routes (such as Claude):** pinned to `allowed_harnesses: [claude]`. The official harness presents only its session identity and sends its native protocol through the model gateway in pass-through mode (without protocol rewriting), while the access broker injects the OAuth credential on egress and enforces budgets, revocation, and usage logging. Any other harness attempting to use the route is rejected.
- **First-party host-authenticated subscription routes (such as agy):** pinned to `allowed_harnesses: [agy]`. The official harness runs on its harness host with its subscription auth isolated from the sandbox and from other compartments' credentials (an explicit accepted risk), reporting usage and events through the harness adapter, while any other harness attempting to use the route is rejected.

### Route priority and dynamic model discovery

When multiple model routes serve the same model, the plane selects by explicit route priority (for example, preferring a flat-rate subscription route on `unrestricted` projects, falling back to an API-key route only when exhausted and fallback is enabled, and automatically filtering out subscription routes on `usa-no-train` projects).

Neither harnesses nor GUI clients ship a hardcoded model list. The dispatcher discovers available models dynamically from the model gateway (for API-key and ChatGPT routes) combined with configured first-party route metadata (for `claude` and `agy`) and catalog metadata (thinking levels, tags). When a GUI client opens a thread for a project and harness, the dispatcher returns the intersection of available models satisfying the project's inference policy, the template's model set, and `allowed_harnesses`.
