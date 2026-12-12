# Sandbox

A sandbox is an isolated runtime holding a workspace, where untrusted commands execute. Everything in it is hostile, including the repositories, their dependencies, and whatever the agent or command installs.

Every sandbox belongs to a project, and optionally to a session. A sandbox runs in one of two modes:

- **Interactive:** the session's hands, kept alive behind a sandbox endpoint so a harness can run commands and file operations in it.
- **One-shot:** a bounded command (such as a test shard, build, or GPU job) that runs to completion, reports its result to the dispatcher, and is cleaned up.

A session may use more than one sandbox—for example, a small interactive sandbox for editing plus one-shot sandboxes for heavy builds or parallel tests—or replace its interactive sandbox with a larger or specialized one (such as moving from an `owned` surface to an `elastic` surface after an approved [access request](6_capabilities.md#access-requests)). An API client may also start a standalone one-shot sandbox directly in a project without a session.

Every sandbox in a project starts from that project's newest [snapshot](3_provisioner.md#snapshots) for its sandbox runtime (or from the runtime's base when no snapshot exists on that surface yet), so dependencies and builds are already in its workspace.

Workspace handoff between sandboxes—whether to an additional one-shot sandbox or to a replacement interactive sandbox—happens only via Git: the new sandbox checks out a repository ref through its git sandbox grant rather than mounting or copying another sandbox's filesystem.

The sandbox runtime determines its OS access and isolation level. Every runtime keeps a sandbox out of other sandboxes' filesystems and processes (including other sandboxes belonging to the same session), out of every harness host, and out of the compute surface's own files and credentials. A template can turn off a sandbox's network access.

## Sandbox endpoint

For an interactive sandbox, the harness reaches it only through its sandbox endpoint, which runs a command, reads a file, or writes a file in the workspace, and returns the result. It accepts calls only from its session's identity. When an interactive sandbox is replaced, the harness keeps running and its next tool call reaches the replacement sandbox's endpoint. A sandbox cannot call the harness, the dispatcher, or the gateways, and it cannot read the harness's context.

## Sandbox identity

Each sandbox has its own identity, apart from any session's. It holds only the grants the template marks as sandbox grants (or a narrower subset for an additional or standalone sandbox), for what must happen inside the sandbox:

- the git remote, for the sandbox's repositories
- upstream APIs that tools in the sandbox call themselves, such as the GitHub API for `gh`, through a stand-in
- dynamic secrets that tools in the sandbox use directly, such as a database login for a test suite

Every other grant belongs to a session's identity and is reached through the harness's tool calls. A sandbox identity files no access requests and reaches neither gateway.

The sandbox is disposable. An interactive sandbox may be suspended (stopped with its workspace disk preserved on the compute surface and no live identity) and woken on demand; its workspace is deleted when the sandbox is archived or ends. Unpushed workspace changes are lost with it unless pushed through its git grant, and the transcript (or, for a one-shot sandbox, the output reported to the dispatcher) says what happened in it.

<!-- diagram: sandbox -->
```mermaid
erDiagram
    direction LR
    DISPATCHER_LAYER["Dispatcher layer"]
    PROVISIONER_LAYER["Provisioner layer"]
    HARNESS_LAYER["Harness layer"]
    CAPABILITIES_LAYER["Capabilities layer"]
    DISPATCHER_LAYER ||--o{ SANDBOX : "project contains"
    DISPATCHER_LAYER |o--o{ SANDBOX : "session runs code in"
    DISPATCHER_LAYER ||--o{ SANDBOX : "dispatcher records state of"
    DISPATCHER_LAYER }o--|| SANDBOX_RUNTIME : "template requires"
    PROVISIONER_LAYER ||--o{ SANDBOX : "provisioner places"
    PROVISIONER_LAYER }o--|| SANDBOX_RUNTIME : "snapshot built on"
    HARNESS_LAYER ||--o{ SANDBOX_ENDPOINT : "harness runs every code and file tool through"
    SANDBOX }o--|| SANDBOX_RUNTIME : "is of kind"
    SANDBOX }o--o| PROVISIONER_LAYER : "placed on compute surface"
    SANDBOX }o--o| PROVISIONER_LAYER : "starts from snapshot"
    SANDBOX ||--o| SANDBOX_ENDPOINT : "answers through if interactive"
    SANDBOX ||--|| WORKSPACE : "holds"
    SANDBOX ||--|| CAPABILITIES_LAYER : "acts as its own identity"
    SANDBOX }o--|| CAPABILITIES_LAYER : "sends upstream requests through access broker"
    SANDBOX_RUNTIME }o--|{ PROVISIONER_LAYER : "supported by compute surface"
    SANDBOX { string mode "interactive or one-shot" string state "queued, running, suspended, finished, failed, cancelled" }
    SANDBOX_RUNTIME { string kind "native, VM, microVM" string isolation string lifecycle_ops }
    classDef own fill:#dcfce7
    class SANDBOX,SANDBOX_RUNTIME,SANDBOX_ENDPOINT,WORKSPACE own
    classDef dispatcherLayer fill:#dbeafe,stroke:#333,stroke-width:3px
    class DISPATCHER_LAYER dispatcherLayer
    classDef provisionerLayer fill:#ffedd5,stroke:#333,stroke-width:3px
    class PROVISIONER_LAYER provisionerLayer
    classDef harnessLayer fill:#ede9fe,stroke:#333,stroke-width:3px
    class HARNESS_LAYER harnessLayer
    classDef capabilitiesLayer fill:#fef3c7,stroke:#333,stroke-width:3px
    class CAPABILITIES_LAYER capabilitiesLayer
```
<!-- /diagram -->
