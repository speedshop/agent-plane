---
status: accepted
---

# Ship agent-plane as a single- or multi-machine appliance

Build one client-neutral plane that a developer can install on a MacBook and an organization can run across a fleet. Ship `ap` with a default deployment backend that manages Nomad for the operator. Keep the software deployable without Nomad and keep the Provisioner's ability to use an existing Nomad cluster independently of how the plane itself runs.

## What we are replacing

The [agent-plane spec](https://github.com/speedshop/agent-plane/tree/main/spec), [glossary](https://github.com/speedshop/agent-plane/blob/main/GLOSSARY.md) and [threat model](https://github.com/speedshop/agent-plane/blob/main/SECURITY.md) are authoritative. [sfactory-v3](https://github.com/speedshop/sfactory-v3) is the reference implementation, not the contract. Where they disagree, follow the spec. Discuss spec changes with Nate first. Port only what the replacement workflow needs.

- **agent-plane** owns the runnable core, session API, isolated workspaces, resume, harness adapters, appliance management and installation documentation. The Rust CLI, `ap`, is the only first-party client.
- **agent-plane-t3** is a separately distributed integration we maintain. It maps T3 threads and paths such as `~/gh/puma/puma` to ordinary Dispatcher calls and translates events back to T3 over ACP. It gets no privileged API or direct storage access. T3 conventions stay out of the core.
- **sfactory** is Nate's deployment. Its topology, private Git catalog, credential provisioning and deployment-specific Nomad jobs stay outside the product.

## First run

Target experience, not a frozen CLI syntax:

```console
$ brew install agent-plane
$ ap new --github puma/puma --harness claude
```

On first use, `ap` prepares the appliance and guides the operator through necessary sign-in and credential setup. Open the actual Claude Code TUI in the same command. No separate cluster setup, Ruby installation, hand-written catalog, session ID lookup or attach step. `ap resume` should let the operator pick up an existing session. Support personal subscription use by one operator, not a shared subscription pool. Keep upstream credentials in the broker, not the gateway or harness.

Start from a GitHub repository and optional harness, model or template overrides. The Dispatcher resolves the project and template from the catalog. Supply usable defaults; keep project setup and resume scripts available. Do not infer a checkout from the current directory, import dirty files or synchronize changes back to a laptop. Clients can provide file browsing and editing.

## Deployment and compute are independent

| Responsibility | Owner | Initial implementation |
|---|---|---|
| Install and operate the plane | Rust appliance manager | One local host by default; explicit placement across multiple hosts for a fleet |
| Keep infrastructure services running | Deployment backend | Nomad, installed and managed by the appliance |
| Place hosted harnesses and sandboxes | Rails Provisioner | Local and Nomad compute surfaces |
| Operate workloads on a host | Restricted Rust host runtime | Docker for hosted harnesses, smolvm for sandboxes |

Support Apple Silicon macOS and Linux on x86_64 and aarch64 as appliance hosts. Intel Macs and Windows are out of scope. This does not constrain where a client can run.

The appliance manager bootstraps hosts, private networking and service identities; manages persistent storage, health, backups and restores; and upgrades services without terminating active workloads. Keep deployment configuration separate from the template catalog. A single laptop is a one-host deployment, not a different security model. Multi-machine deployment is required for sfactory cutover.

Delegate supervision and scheduling rather than building a cluster orchestrator. Nomad can run on macOS without putting a Linux cluster VM between the host and every workload. A k3s deployment with nested microVMs would [exclude M1 and M2 Macs](https://github.com/smol-machines/smolvm/blob/main/docs/nested-virtualization.md). Direct smolvm supervision and deployment into an existing Kubernetes cluster remain future options. Neither requires changing the session API. Installing into Kubernetes would not by itself implement a Kubernetes compute surface.

## Runtime boundaries

- Ship independently deployable OCI images. Retain Ruby/Rails for the control-plane applications, Solid Queue for background jobs and separate SQLite databases for stateful applications initially. Use authenticated HTTP APIs and streamed events. No shared application database, implicit localhost connectivity or shared host filesystem.
- Keep the Dispatcher, Provisioner, broker and gateways in separate microVMs. [Start hosted harnesses in Docker and place sandboxes on demand](0002-hosted-startup.md). A harness runs outside the sandbox; all repository commands, reads and edits go through the sandbox endpoint. Never grant workload management authority over infrastructure VMs, their disks or control sockets.
- Clients talk to the Dispatcher. Unlike v3's combined launch, the broker independently verifies launch authority and policy, then authorizes sandbox compute and hosted harness placement separately. The Provisioner receives authorized operations, not unrestricted launches. Enforce network reachability as well as authentication.
- Start with Bifrost for model and MCP gateways, Envoy with `ext_proc` for credential injection and OpenBao for secret storage. Credential handling belongs inside the broker's trust boundary. Keep vendor configuration and resource handles behind internal interfaces, out of templates and public APIs. Defer a general plugin framework until another implementation needs it.

## Proof required

**Appliance spike.** On a clean Mac and Linux, prove that managed Nomad can supervise smolvm, enforce the intended network and management boundaries, preserve state across restarts, upgrade one service independently and add a second host. Measure idle and active CPU and memory, including per-task logging helpers. Check redistribution terms before shipping. The backend choice is accepted; these properties are not yet demonstrated.

**Personal cutover.** Keep v3 running alongside the replacement. Select one real T3 thread from the preceding few days and record the repository, prompts, harness and expected change. Replay it through agent-plane-t3 on the multi-machine deployment using the Nomad compute surface. Open the repo, do useful work, disconnect, reconnect and send a follow-up that uses the unpushed change. Verify the same core session ID, conversation continuity and actual workspace contents. A new checkout or transcript replay alone does not count. Cut over only after this works for Nate.

**Ready for others.** Publish one reproducible installation path. Repeat the same end-to-end check from a fresh installation with the operator's own credentials and no dependency on sfactory, its private catalog or a pre-existing cluster. Use a shareable equivalent repository and prompts if the original thread is private. Exercise the public API from outside the implementation so a later change of language or backend must preserve the behavior.
