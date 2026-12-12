# Capabilities

A capability is an upstream service a session reaches with privileged access, such as Datadog, a GitHub repository, a staging database, or an inference provider. The capabilities layer gives sessions that access without putting credentials in the harness or the sandbox.

This includes:

1. Credentials, identities, grants and access requests, through the access broker.
2. LLM inference, through a model gateway.
3. MCP servers, through an MCP gateway.

## Identities

Each session has its own identity, and each sandbox has its own identity, which the access broker issues when the dispatcher opens them:

- The session's identity, held by its harness. It holds the template's grants and reaches the gateways, the sandbox endpoint and the dispatcher's MCP tool.
- A sandbox's identity, held by that sandbox (whether attached to a session or standalone). It holds only the template's sandbox grants (or a narrower subset): the git remote, upstream APIs that tools in the sandbox call themselves, and dynamic secrets that tools in the sandbox use directly.

An identity proves who is asking and permits nothing by itself; its grants do. It is still a secret: whoever holds it can do whatever its grants allow until it is closed. An identity lasts as long as its holder; the tokens it presents are short-lived and renewed.

Neither the harness nor the sandbox holds a credential unless a grant discloses one. A sandbox has the network access its template allows, unrestricted by default.

Services, such as the gateways, have identities too.

A token for an identity is valid only at the service it was issued for. When a gateway acts for a session, it exchanges the session's token for a broker token naming both the session and the gateway, and the broker requires both to be allowed. A gateway can act only for sessions currently calling it, and only until their tokens expire.

## Access broker

The access broker holds every credential, issues and closes identities, and keeps grants and access requests. No credential is stored in a template, a catalog, or a repository.

It uses credentials on an identity's behalf, within that identity's grants, by injecting them into upstream requests. It checks each request against the grants: the method and path, the tool, and the arguments where a grant names them. Traffic that does not go through the broker still reaches the network, without credentials.

Closing an identity ends its access within one minute.

The broker logs every brokered request, refusal, access request and decision with the identity behind it. No other component can change or delete that log.

### Grants

A grant names one capability, and the resources and actions on it, as narrowly as the service allows, such as one repository, one channel, a read-only database role, or one inference provider. It may expire. A sandbox's grants end within one minute of that sandbox ending (or its session ending), and a session's grants end within one minute of the session ending. When a harness or sandbox is replaced, its grants move to its new identity, including grants from approved access requests.

A grant is brokered: the credential stays with the access broker. A brokered sandbox grant may name an environment variable; the sandbox then gets a stand-in there, such as `GH_TOKEN`, so tools that expect a credential work unchanged. The sandbox's upstream traffic for that capability passes through the broker, which swaps the stand-in for the real credential and records the request. Such a grant names a capability and a credential, not resources or actions: the credential's own scope is its limit, so the operator scopes that credential to what the template needs. Finer limits are for the session's tools, through the gateways. A stand-in is bound to its sandbox's identity and ends with it. A grant may instead disclose a dynamic secret, such as a database login the broker creates for the session and deletes when the grant ends. Only an operator, working directly in the broker, discloses a static credential.

### Who grants

At launch, the dispatcher attaches the grants named in the session's template to the session's identity, and the sandbox grants to the sandbox's identity. The broker cannot read templates, so it trusts the dispatcher within a ceiling an operator gives it in the broker: brokered grants and disclosed dynamic secrets, and never a static credential, a service's grants, broker administration, or an action that must never happen without a person.

The ceiling is divided by compartment. The dispatcher opens each session's identities in its project's compartment, and the broker attaches only grants from that compartment (scoped to the launch's project and repositories when a template is reusable). The dispatcher attaches inference grants only for the inference providers that serve the session's template's model set.

A compromised dispatcher can use access through its sessions, which it could do anyway by steering them, but it cannot take a credential or create access beyond its ceiling. The ceiling covers every project, because the dispatcher already steers sessions in every project.

An operator manages the grants services hold, directly in the broker.

### Access requests

Every approval is an access request. A session's identity files one directly with the access broker when it needs a grant it does not hold, including a single use of one action. When the broker refuses an upstream request, it tells the session it can file one. Neither the gateways nor the dispatcher decide approvals.

- A person decides each request in the access broker's own operator interface, never in a client. It shows the request as the broker holds it, and they approve or reject the grant, not the agent's explanation, which is untrusted. Approving takes their hardware authenticator's assertion, bound to that one request. An approved grant goes to the session's identity, never the sandbox's.
- An approved grant may go beyond the dispatcher's ceiling, but only to the approved action, or a short-lived grant, within the session's project. Anything else is an operator change made in the broker, outside any session.
- Every approved grant expires, unless it is for a single use.
- The broker rate-limits each session's requests, across all its identities over the session's life, so a session cannot wear an approver down.
- A request left undecided expires and counts as rejected. It can no longer be approved.
- Approving never changes the template. Adding a grant to a template is a separate, reviewed change to the template catalog.
- The broker tells the dispatcher about each request and its outcome. The dispatcher's notification points the person to the broker's operator interface and approves nothing.

An action that must never happen without a person, such as merging, deploying, or deleting, stays outside the dispatcher's ceiling, so a session reaches it only through an access request. The same holds for dispatcher MCP requests that exceed a session's template bounds—such as requesting an additional or replacement sandbox with more CPU or memory, another sandbox runtime or feature, or a compute surface (including an `elastic` surface) the template does not allow. For those requests, the access broker shows the exact resource shape, compute surface or tier, and lifetime, and an approved grant authorizes only that sandbox request for its approved lifetime. The ceiling does not reach a stand-in grant, whose only limit is the credential the operator chose.

## MCP gateway

The MCP gateway gives a session its tools. Toolkits decide which tools a session sees, and grants decide what those tools can do. [Executor](https://executor.sh) is an example.

The gateway holds no credentials and decides no approvals. Its upstream requests go through the access broker on the calling session's behalf, so a tool call beyond the session's grants is refused by the broker. Instead of returning the refusal, the gateway may hold the call while the session's access request is decided, then retry it. A session's token reaches only its template's toolkits and cannot manage the gateway.

## Model gateway

Every model request passes through the model gateway, which tracks usage and enforces budgets per session, the same way for every harness and model route. LiteLLM is an example.

The template catalog lists the models the model gateway serves, each with its model route and its tags, and the gateway serves exactly that list. A template's model set selects from it.

The model gateway holds no provider credential or subscription login. It reaches inference providers through the access broker on the calling session's behalf, so the session's grants decide which inference providers it can reach.

## Git and Github

GitHub tools come from the MCP gateway, called by the harness. The git remote is a sandbox grant: the sandbox clones and pushes through the access broker, under a grant scoped to the session's repositories.

<!-- diagram: capabilities -->
```mermaid
erDiagram
    direction LR
    CLIENT_LAYER["Client layer"]
    DISPATCHER_LAYER["Dispatcher layer"]
    HARNESS_LAYER["Harness layer"]
    SANDBOX_LAYER["Sandbox layer"]
    CLIENT_LAYER }o--o{ ACCESS_REQUEST : "operator decides"
    DISPATCHER_LAYER ||--o{ IDENTITY : "session acts as, one at a time"
    DISPATCHER_LAYER |o--o{ ACCESS_REQUEST : "invocation waits in needs approval on"
    ACCESS_REQUEST |o--o| GRANT : "becomes when approved"
    DISPATCHER_LAYER ||--o{ IDENTITY : "dispatcher opens / closes with template grants"
    DISPATCHER_LAYER }o--|| MODEL : "template defaults to"
    DISPATCHER_LAYER }o--|{ MODEL : "template offers"
    DISPATCHER_LAYER }o--o{ TOOLKIT : "template references"
    HARNESS_LAYER }o--|| IDENTITY : "harness acts as its session's"
    HARNESS_LAYER }o--|| MCP_GATEWAY : "harness reaches tools through"
    HARNESS_LAYER }o--|| MODEL_GATEWAY : "harness reaches models through"
    MODEL }o--o{ HARNESS_LAYER : "runs through harness"
    MODEL }o--|| MODEL_ROUTE : "is reached via"
    SANDBOX_LAYER ||--|| IDENTITY : "sandbox acts as its own"
    SANDBOX_LAYER }o--|| ACCESS_BROKER : "sandbox sends upstream requests through"
    ACCESS_BROKER ||--o{ IDENTITY : "issues"
    ACCESS_BROKER ||--o{ GRANT : "enforces"
    ACCESS_BROKER ||--o{ ACCESS_REQUEST : "keeps for a person to decide"
    IDENTITY ||--o{ GRANT : "holds"
    IDENTITY ||--o{ ACCESS_REQUEST : "files if a session identity"
    GRANT }o--|| CAPABILITY : "names"
    MODEL_GATEWAY }o--o{ IDENTITY : "acts on behalf of"
    MODEL_GATEWAY }o--|| ACCESS_BROKER : "reaches inference providers through"
    MCP_GATEWAY ||--o{ TOOLKIT : "serves"
    MCP_GATEWAY }o--o{ IDENTITY : "acts on behalf of"
    MCP_GATEWAY }o--|| ACCESS_BROKER : "reaches tool services through"
    MCP_GATEWAY ||--|| DISPATCHER_LAYER : "exposes dispatcher as MCP tool"
    TOOLKIT }o--o{ CAPABILITY : "connects to"
    MODEL_ROUTE }o--|| MODEL_GATEWAY : "proxies through"
    MODEL_ROUTE }o--|| INFERENCE_PROVIDER : "serves via"
    GRANT { string resources string actions string expires "optional" string delivery "brokered or disclosed" }
    ACCESS_REQUEST { string state "pending, approved, rejected" string scope "grant or single use" string reason }
    IDENTITY { string holder "session, sandbox, or service" string compartment }
    MODEL_ROUTE { string billing "API key or subscription" }
    MODEL { string tags }
    classDef own fill:#fef3c7
    class GRANT,ACCESS_REQUEST,MCP_GATEWAY,MODEL_GATEWAY,ACCESS_BROKER,IDENTITY,TOOLKIT,CAPABILITY,MODEL_ROUTE,INFERENCE_PROVIDER,MODEL own
    classDef clientLayer fill:#fde2e4,stroke:#333,stroke-width:3px
    class CLIENT_LAYER clientLayer
    classDef dispatcherLayer fill:#dbeafe,stroke:#333,stroke-width:3px
    class DISPATCHER_LAYER dispatcherLayer
    classDef harnessLayer fill:#ede9fe,stroke:#333,stroke-width:3px
    class HARNESS_LAYER harnessLayer
    classDef sandboxLayer fill:#dcfce7,stroke:#333,stroke-width:3px
    class SANDBOX_LAYER sandboxLayer
```
<!-- /diagram -->
