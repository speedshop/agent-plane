# Provisioner

The provisioner owns where sessions and sandboxes run. For each launch from the dispatcher, it:

1. chooses a compute surface for the sandbox
2. sets up a sandbox of the template's sandbox runtime there, with the sandbox's identity
3. prepares the workspace from the project's newest snapshot for that sandbox runtime (or from the runtime's base when no snapshot exists on that surface yet), checking out the requested refs through the sandbox's git grant, running the project's setup script again if any checked-out commit differs from the snapshot's (or if starting from base), then running its resume script
4. opens the sandbox endpoint
5. and, for a hosted session, places the harness on a harness host, on a compute surface the template allows, and starts it through the harness adapter, with the session's identity and the sandbox endpoint.

For a client-run session it stops after step 4, and the dispatcher returns the sandbox endpoint to the harness client.

For an additional or standalone one-shot sandbox request, it runs steps 1 through 3, executes the requested bounded command to completion, reports the sandbox's state (`queued`, `running`, `finished`, `failed`, `cancelled`) and output to the dispatcher, and cleans up the sandbox when it exits.

It stops, suspends, wakes, and deletes sandboxes and hosted harnesses independently and releases their resources. Suspend and wake are available where the sandbox runtime supports them: suspending a sandbox stops the sandbox to free CPU and memory while keeping its disk on the compute surface (without stopping an attached hosted harness); waking starts the sandbox from its saved disk, runs the project's resume script, and reopens the sandbox endpoint. A hosted harness stops on its own idle threshold once no client is attached, keeping its conversation state until woken or archived. When a suspended sandbox is archived—because it passed its configured archive threshold, because a compute surface crossed its configured disk-usage threshold (evicting least-recently-used suspended sandboxes first), or on explicit request—the provisioner deletes its disk and any saved harness state. Before cleanup it preserves the transcript of a hosted harness in durable storage. For a native runtime, cleanup releases resources allocated to the sandbox; it does not destroy the host.

## Snapshots

A snapshot is the saved disk of a sandbox after a project's setup script ran on the default branches of its repositories. It saves the cost of setup for every sandbox that starts from it. A project names two optional scripts, by default `.agents/setup` and `.agents/resume` in its primary repository, or overrides them in its project configuration:

- **Setup** does finite, repeatable work for a fresh workspace: installing dependencies, building, migrating, seeding. It must be safe to run again on a workspace it already prepared.
- **Resume** does what a disk cannot keep, every time a sandbox starts from a snapshot or wakes: starting databases and dev servers, and anything that needs the sandbox's own identity.

The provisioner builds a snapshot as a standalone one-shot sandbox in the project, launched with the template the project names for snapshot builds. The sandbox starts from the project's newest snapshot for that runtime, or from the runtime's base when there is none, checks out the default branches, runs setup, and closes its identity. Only then does the provisioner save its disk. A build that fails leaves the newest snapshot in place. Clients ask the dispatcher for a build, for example after a push to a default branch or on a schedule.

A snapshot belongs to one project and starts sandboxes only in that project. A sandbox keeps the snapshot it started from until it is archived or ends; a newer snapshot never changes a running or suspended sandbox. The provisioner deletes a snapshot only when it is not the newest for its project and runtime and no running or suspended sandbox started from it remains.

It does not know why a session or sandbox exists, and it leaves harness configuration to the harness adapter. Only the dispatcher calls it.

## Compute surfaces and placement

The provisioner manages several compute surfaces at once and implements the lifecycle operations for each supported sandbox runtime. A compute surface may be a single host, an external cluster scheduler (such as Nomad or Kubernetes) that also runs non-agent workloads, or an elastic cloud provider (such as Modal or Fly). A compute surface can run both sandboxes and hosted harnesses. A hosted harness never shares a VM with a sandbox: on a compute surface that runs both, every sandbox runs in its own VM or microVM, and the harness runs outside all of them.

Each compute surface declares its static capabilities—supported sandbox runtimes, OS and architecture, features (such as GPUs or browsers), and tier (`owned` or `elastic`). The provisioner does not reimplement cluster scheduling or track global capacity across heterogeneous surfaces. Instead, placement is a per-request check:

1. Filter compute surfaces by the request's hard requirements (sandbox runtime, resources, features, and the compute surfaces the template requires, if it names any) and order them by the template's preference.
2. Ask each candidate surface in order to place that specific request.
3. If a surface has no capacity for that specific request, follow the template's overflow policy: try the next candidate surface (for example, spilling from an `owned` homelab cluster to an `elastic` cloud surface) or queue the request by priority until a qualifying surface can take it.

A template that requires compute surfaces keeps its sandboxes and hosted harnesses on them. To keep a compartment on its own hardware, an operator names that hardware's compute surface in every template the compartment allows. When a session holds an operator-approved [access request](6_capabilities.md#access-requests) for a sandbox beyond its template's bounds, the provisioner uses the approved request's resource, feature, runtime, and compute-surface (or tier) requirements in step 1, and enforces the approved lifetime in addition to the surface's idle-suspend threshold—releasing the sandbox (or returning an interactive session to a default sandbox) when that lifetime expires.

<!-- diagram: provisioner -->
```mermaid
erDiagram
    direction LR
    DISPATCHER_LAYER["Dispatcher layer"]
    SANDBOX_LAYER["Sandbox layer"]
    HARNESS_LAYER["Harness layer"]
    DISPATCHER_LAYER ||--|| PROVISIONER : "dispatcher hands launches and sandbox requests to"
    DISPATCHER_LAYER }o--o{ COMPUTE_SURFACE : "template may require"
    PROVISIONER ||--o{ DISPATCHER_LAYER : "preserves transcript"
    PROVISIONER ||--o{ SANDBOX_LAYER : "places sandbox"
    PROVISIONER ||--o{ HARNESS_LAYER : "places hosted harnesses on harness host"
    PROVISIONER ||--|{ COMPUTE_SURFACE : "manages"
    PROVISIONER ||--o{ SNAPSHOT : "builds"
    SNAPSHOT }o--|| DISPATCHER_LAYER : "built for project"
    SNAPSHOT }o--|| SANDBOX_LAYER : "built on sandbox runtime"
    HARNESS_LAYER }o--o| COMPUTE_SURFACE : "harness host runs on if hosted"
    SANDBOX_LAYER }o--o| COMPUTE_SURFACE : "sandbox placed on"
    SANDBOX_LAYER }o--o| SNAPSHOT : "sandbox starts from"
    SANDBOX_LAYER }o--|{ COMPUTE_SURFACE : "sandbox runtime supported by"
    COMPUTE_SURFACE { string tier "owned or elastic" }
    SNAPSHOT { string built_from "default-branch commits, setup script, base" }
    classDef own fill:#ffedd5
    class PROVISIONER,COMPUTE_SURFACE,SNAPSHOT own
    classDef dispatcherLayer fill:#dbeafe,stroke:#333,stroke-width:3px
    class DISPATCHER_LAYER dispatcherLayer
    classDef sandboxLayer fill:#dcfce7,stroke:#333,stroke-width:3px
    class SANDBOX_LAYER sandboxLayer
    classDef harnessLayer fill:#ede9fe,stroke:#333,stroke-width:3px
    class HARNESS_LAYER harnessLayer
```
<!-- /diagram -->
