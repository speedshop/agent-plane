# Dispatcher

The dispatcher is the one network entry point and the one source of truth about sessions and sandboxes.

It owns:

- The session and sandbox registry: every session and sandbox, its state, harness and where it runs, project, repositories, sandbox runtime, compute surface, cost/usage, and what started it: an operator and their client, or another session.
- The session API: start, list, inspect, send an invocation, read the transcript, get an attach handle, suspend, archive, end. A harness client starts a client-run session through the same API and gets back the session's identity and sandbox endpoint instead of an attach handle. A client may also start, list, inspect, and cancel standalone one-shot sandboxes in a project without starting a session or harness, and ask for a new [snapshot](3_provisioner.md#snapshots) of a project.
- The project list. Each project belongs to one compartment, carries its own repositories, default template, setup and resume scripts, and the template its snapshots are built with, and tracks its associated sessions and sandboxes. A project is declared in the template catalog or created from a [project rule](#launching-by-repository).
- The template catalog (a stand-alone Git repository). A template may be reusable across projects—scoping its workspace and grants to the launch's project and repositories—or pinned to specific projects or compartments. Templates are validated by a set of plane-wide rules (e.g. every model in a template's model set must be one the model gateway serves, and its default model must be in its model set). A launch may pick any model in its template's model set; the dispatcher refuses any other.
- Notifications out: finished, needs input, needs approval, failed—for invocations and for one-shot sandboxes. Goes to clients that support them, or to the session that requested a sandbox.
- The state of its sessions' access requests, as the access broker reports them. An invocation waiting on one is in needs approval.
- Tunnels and adapts clients to send and receive results of invocations to their harnesses.
- Session and sandbox identities. The dispatcher is the only component that knows which session or sandbox is about to start, so at launch it asks the access broker to open the session's identity with its template's grants, and the sandbox's identity with its template's sandbox grants, both within [the dispatcher's ceiling](6_capabilities.md#who-grants). For an additional or standalone sandbox, it opens a separate sandbox identity with the template's sandbox grants (or a narrower subset). It closes each sandbox's identity when that sandbox suspends, ends, or fails to start, and closes the session's identity and all of its sandboxes' identities when the session suspends, ends, or fails to launch. When a harness or sandbox wakes or is replaced, it opens a new identity only after the access broker confirms the old one is closed.
- Intercom state and discovery, similar to `pi-intercom`.

It hands each launch and standalone sandbox request, with its identities and model route, to the provisioner. When a terminal client asks to attach, it returns an attach handle and tunnels the connection to that one pane. No client reaches a harness host any other way.

## Launching by repository

A client starts a session with as little as a repository and a prompt. The dispatcher resolves the rest:

1. **Project.** A declared project that holds the repository. Otherwise, the first project rule in the template catalog that matches the repository's owner and, if the rule names one, its visibility. The dispatcher creates a project from that rule, in the rule's compartment, with the rule's default template, and keeps it in the project list. A repository that matches no rule is refused, so a repository never reaches a compartment that an operator did not choose for it.
2. **Template.** The launch's template if it names one, otherwise the project's default template. The usual rules still apply: the template must be allowed in the project's compartment.

A project is declared only when a rule's defaults are not enough, such as for several repositories, its own scripts, or a pinned template.

A session can reach the dispatcher as an MCP tool (through the capabilities layer, not directly), so it can schedule a follow-up session, request an additional one-shot sandbox (such as a larger or specialized sandbox for tests or builds), or request to replace its interactive sandbox (for example, moving from a small owned sandbox to a larger elastic sandbox). A follow-up session gets its own template's grants and new identities, in the scheduling session's compartment, and records the same operator as who started it. It inherits no grants from the session that scheduled it and cannot override its template's grants. The same holds for anything a session asks of another over the intercom.

Within the requesting session's template bounds (runtime policy, resource limits, allowed compute surfaces, and concurrency), the dispatcher fulfills an additional or replacement sandbox request directly. When a request exceeds those bounds—more CPU or memory, another sandbox runtime or feature, or a compute surface the template does not allow (such as an `elastic` surface)—it requires an operator-approved [access request](6_capabilities.md#access-requests) naming the exact resource shape, compute surface or tier, and lifetime. An approved request never changes the template, never widens sandbox grants, and stays in the session's compartment. Every additional or replacement sandbox gets its own sandbox identity with the template's sandbox grants (or a narrower subset) and checks out its code via Git. For an interactive sandbox replacement, the dispatcher closes the old sandbox's identity, waits until the access broker confirms it is closed, opens the new sandbox's identity, and hands the request to the provisioner; an additional one-shot sandbox notifies the session when it finishes or fails.

<!-- diagram: dispatcher -->
```mermaid
erDiagram
    direction LR
    CLIENT_LAYER["Client layer"]
    SANDBOX_LAYER["Sandbox layer"]
    CAPABILITIES_LAYER["Capabilities layer"]
    HARNESS_LAYER["Harness layer"]
    PROVISIONER_LAYER["Provisioner layer"]
    CLIENT_LAYER }o--o{ SESSION : "client watches / steers via attach handle"
    CLIENT_LAYER |o--o{ INVOCATION : "client sends / receives result"
    COMPARTMENT ||--|{ PROJECT : "groups"
    PROJECT ||--o{ SESSION : "contains"
    PROJECT ||--o{ SANDBOX_LAYER : "contains sandbox"
    PROJECT }o--o{ TEMPLATE : "uses"
    PROJECT ||--o| INTERCOM : "scopes"
    PROJECT_RULE }o--|| COMPARTMENT : "maps repositories to"
    PROJECT_RULE |o--o{ PROJECT : "creates"
    LAUNCH }o--|| PROJECT : "targets"
    LAUNCH }o--|| TEMPLATE : "built from"
    LAUNCH ||--|| SESSION : "starts"
    SESSION ||--o{ INVOCATION : "contains"
    SESSION ||--|| TRANSCRIPT : "recorded in"
    SESSION }o--o| INTERCOM : "talks over its project's"
    SESSION ||--o{ CAPABILITIES_LAYER : "acts as, one at a time identity"
    SESSION ||--o| HARNESS_LAYER : "is run by harness"
    SESSION |o--o{ SANDBOX_LAYER : "runs code in sandbox"
    INVOCATION |o--o{ CAPABILITIES_LAYER : "waits in needs approval on access request"
    DISPATCHER ||--o{ SESSION : "records state of"
    DISPATCHER ||--o{ SANDBOX_LAYER : "records state of sandbox"
    DISPATCHER ||--o{ INVOCATION : "records state of"
    DISPATCHER ||--o{ CAPABILITIES_LAYER : "opens / closes identity with template grants"
    DISPATCHER ||--|| PROVISIONER_LAYER : "hands launches and sandbox requests to provisioner"
    TEMPLATE }o--|| HARNESS_LAYER : "uses harness"
    TEMPLATE }o--|| SANDBOX_LAYER : "requires sandbox runtime"
    TEMPLATE }o--o{ PROVISIONER_LAYER : "may require compute surface"
    TEMPLATE }o--|| CAPABILITIES_LAYER : "defaults to model"
    TEMPLATE }o--|{ CAPABILITIES_LAYER : "offers model"
    TEMPLATE }o--o{ CAPABILITIES_LAYER : "references toolkit"
    PROVISIONER_LAYER ||--o{ TRANSCRIPT : "provisioner preserves"
    PROVISIONER_LAYER }o--|| PROJECT : "snapshot built for"
    HARNESS_LAYER }o--|| DISPATCHER : "state hook reports to"
    HARNESS_LAYER ||--o{ INVOCATION : "state hook reports state of"
    CAPABILITIES_LAYER ||--|| DISPATCHER : "mcp gateway exposes as MCP tool"
    COMPARTMENT { string name }
    PROJECT { string name string repositories string default_template string scripts "setup and resume, optional" string snapshot_template }
    SESSION { string state string cost_usage string started_by string harness_placement "hosted or client-run" }
    INVOCATION { string state "running, needs input, needs approval, finished, failed, cancelled" string result }
    TEMPLATE { string scope "reusable or project-pinned" string instructions string skills string grants string sandbox_grants string runtime_policy string compute_surfaces "optional" string model_set }
    PROJECT_RULE { string owner string visibility "optional" string default_template }
    LAUNCH { string overrides string prompt }
    classDef own fill:#dbeafe
    class DISPATCHER,COMPARTMENT,PROJECT,SESSION,INVOCATION,TEMPLATE,PROJECT_RULE,LAUNCH,INTERCOM,TRANSCRIPT own
    classDef clientLayer fill:#fde2e4,stroke:#333,stroke-width:3px
    class CLIENT_LAYER clientLayer
    classDef sandboxLayer fill:#dcfce7,stroke:#333,stroke-width:3px
    class SANDBOX_LAYER sandboxLayer
    classDef capabilitiesLayer fill:#fef3c7,stroke:#333,stroke-width:3px
    class CAPABILITIES_LAYER capabilitiesLayer
    classDef harnessLayer fill:#ede9fe,stroke:#333,stroke-width:3px
    class HARNESS_LAYER harnessLayer
    classDef provisionerLayer fill:#ffedd5,stroke:#333,stroke-width:3px
    class PROVISIONER_LAYER provisionerLayer
```
<!-- /diagram -->
