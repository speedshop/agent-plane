# Provisioner

The provisioner supplies two [capabilities](6_capabilities.md#capability-providers). It receives an authorized operation, not a launch. It does not select a grant policy, route inference or decide whether a session needs a sandbox.

- **Sandbox compute.** Choose a qualifying compute surface, start the requested runtime with the sandbox's own identity and prepare its workspace. Start from the project's newest snapshot for that runtime, check out the requested refs through the sandbox's git grant (or the session's ephemeral scratch Git store), rerun setup if any commit differs, start any declared services, and run resume. Run any requested command, stream live output (supporting `until` readiness matching), and report its state and output. Before teardown on exit or failure, collect any declared `artifacts` globs (within a size cap) into durable plane storage. Return a sandbox endpoint when interactive access is needed, and release the sandbox according to the requested lifetime rather than on every command exit.
- **Hosted harness placement.** Place the harness on a harness host on an allowed surface. Start it through the adapter with the session's identity and only the configured endpoints. This operation neither creates nor requires a sandbox.

## Sandbox compute tools

Every sandbox—whether a session's default interactive workspace or an additional one-shot sandbox—is managed and used through the single sandbox capability API provided by the provisioner and authorized by the access broker.

| Tool | Purpose |
|---|---|
| `create_sandbox` | Start an interactive or one-shot sandbox (`command`, `ref`, optional `name`, `features`, `resources`, `priority`, `artifacts`, `supersede_key`, and `wait_seconds` to return inline if fast). If `supersede_key` is set, cancels any older queued or running sandbox in the same session with that key. |
| `list_sandboxes` | List active and recent sandboxes belonging to the calling session (optionally filtered by state). |
| `cancel_sandbox` | Cancel or destroy a queued or running sandbox and close its identity. |
| `exec` | Run a command inside an interactive sandbox via its sandbox endpoint. |
| `read_file` | Read a file from an interactive sandbox workspace via its sandbox endpoint. |
| `write_file` | Write or edit a file in an interactive sandbox workspace via its sandbox endpoint. |
| `wait_sandbox` | Block until one or more sandboxes reach a terminal state (`finished`, `failed`, `cancelled`) so agents never poll. |
| `sandbox_logs` | Read live or completed output from a sandbox, with optional `tail`/`offset` and `until` pattern matching. |
| `read_sandbox_artifact` | Read a file captured from a sandbox's declared `artifacts` before teardown. |

For leased work the provisioner checks the lease before starting or waking, places only within its constraints and stops work at expiry unless renewed. It reports failure, suspension and termination for release.

It stops, suspends, wakes, and deletes sandboxes and hosted harnesses independently and releases their resources. Suspend and wake are available where the sandbox runtime supports them: suspending a sandbox stops the sandbox to free CPU and memory while keeping its disk on the compute surface with no live identity on disk (without stopping an attached hosted harness); waking opens a fresh sandbox identity, starts the sandbox from its saved disk, starts any declared services, runs the project's resume script, and reopens the sandbox endpoint. A hosted harness stops on its own idle threshold once no client is attached, closing its session identity and keeping its conversation state until woken or archived. When a suspended sandbox is archived—because it passed its configured archive threshold, because a compute surface crossed its configured disk-usage threshold (evicting least-recently-used suspended sandboxes first without touching running sandboxes), or on explicit request—the provisioner deletes its disk and any saved harness state. Before cleanup it preserves the transcript of a hosted harness in durable storage. For a native runtime, cleanup releases resources allocated to the sandbox; it does not destroy the host.

## Snapshots

A snapshot is the saved disk of a sandbox after a project's setup script ran on the default branches of its repositories. It saves the cost of setup for every sandbox that starts from it. A project names up to three optional workspace files, by default `.agents/setup`, `.agents/services.yaml`, and `.agents/resume` in its primary repository, or overrides them in its project configuration:

- **Setup** does finite, repeatable work for a fresh workspace: installing dependencies, building, migrating, seeding. It must be safe to run again on a workspace it already prepared.
- **Services** declaratively defines long-running background processes—such as databases, dev servers, and workers—that stay alive and inspectable across sandbox start and wake. On Linux sandboxes, the runtime backs these declarations with a standard Linux process supervisor inside the sandbox so agents and operators inspect and restart them with standard tools rather than a custom CLI. Services carry no per-service secret injection and open no automatic previews; sandboxes use their existing brokered grants and previews remain explicitly requested on demand.
- **Resume** does imperative work a disk cannot keep, every time a sandbox starts from a snapshot or wakes, such as anything that needs the sandbox's own identity.

The provisioner builds a snapshot as a standalone sandbox in the project, launched with the template the project names for snapshot builds. The sandbox starts from the project's newest snapshot for that runtime, or from the runtime's base when there is none, checks out the default branches, runs setup, and closes its identity. Only then does the provisioner save its disk, ensuring nothing left on the snapshot disk grants access to any capability. A build that fails leaves the newest snapshot in place. Clients ask the dispatcher for a build, for example after a push to a default branch or on a schedule.

A snapshot belongs to one project and starts sandboxes only in that project. A sandbox keeps the snapshot it started from until it is archived or ends; a newer snapshot never changes a running or suspended sandbox. The provisioner garbage-collects a superseded snapshot only when it is not the newest for its project and runtime and no running or suspended sandbox started from it remains.

## Compute surfaces and placement

The provisioner manages one or more compute surfaces and implements the lifecycle operations for each supported sandbox runtime. A compute surface may be a local single-machine host (such as an Apple Silicon MacBook running `smolvm` with zero cluster, namespace, or node-pool configuration), an existing external cluster scheduler (such as Nomad or Kubernetes) that also runs non-agent workloads, or an elastic cloud provider. A compute surface can run both sandboxes and hosted harnesses. A hosted harness never shares a VM with a sandbox: on a compute surface that runs both, every sandbox runs in its own VM or microVM, and the harness runs outside all of them.

### Nomad compute surface

On an existing Nomad cluster:

- Continuing control-plane services run in the `services` namespace; ephemeral sandboxes and hosted harnesses are dispatched into the `sandboxes` namespace on their configured node pool, with the placement ACL token restricted solely to `sandboxes` and denied on `services` and `system`.
- Per-template CPU and memory requests are honored across enrolled cluster hosts rather than pinned to a single fixed profile, and the access broker reserves and releases the exact requested resources.
- Running sandboxes and hosted harnesses live in independent Nomad allocations, so control-plane restarts and rolling upgrades (`max_parallel = 1`, health checks, `auto_revert`) never interrupt live workloads.

### Per-request placement and overflow

Each compute surface declares its static capabilities—supported sandbox runtimes, OS and architecture, features (such as GPUs, Xcode, or browsers), and tier (`owned` or `elastic`). The provisioner does not reimplement cluster scheduling, historical resource learning, or global capacity tracking across heterogeneous surfaces; compute surfaces handle lazy allocation (requests versus limits) and bin-packing natively. Instead, placement is a per-request check:

1. Filter compute surfaces by the request's hard requirements (sandbox runtime, resources, features, and the compute surfaces the template requires, if it names any) and order them by the template's preference.
2. Ask each candidate surface in order to place that specific request.
3. If a surface has no capacity for that specific request, follow the template's overflow policy: try the next candidate surface (for example, spilling from an `owned` cluster to an `elastic` cloud surface) or queue the request by priority until a qualifying surface can take it (releasing the reservation cleanly if cancelled while queued).

A template that requires compute surfaces keeps its sandboxes and hosted harnesses on them. To keep a compartment on its own hardware, an operator names that hardware's compute surface in every template the compartment allows.
