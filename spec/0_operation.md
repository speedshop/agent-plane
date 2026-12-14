# Operation

agent-plane supports two primary deployment topologies—a single-machine installation on an operator's laptop or workstation, and an existing Nomad cluster—and guarantees that upgrades never kill running workloads.

## Single-machine installation

An operator on an Apple Silicon Mac or a Linux (`x86_64` or `aarch64`) workstation downloads the `ap` release archive from GitHub Releases, places `ap` on `PATH`, and runs `ap init`. Intel Macs and Windows are out of scope as appliance hosts, though clients may run on any OS.

`ap init` downloads and verifies the pinned sandbox runtime and agent-plane release bundle, generates the operator's Ed25519 keypair in `$HOME/.agent-plane-appliance`, initializes a starter template catalog with a default project rule for public GitHub repositories, and registers `ap daemon` (with `launchd` on macOS or `systemd --user` on Linux) to supervise the local dispatcher, access broker, provisioner, model gateway, MCP gateway, and local compute surface without requiring Nomad, Kubernetes, or Docker Desktop. When preview tunnels are enabled, `ap daemon` also supervises the local preview gateway on loopback.

`ap status` reports the health and version of every control-plane service and enrolled compute surface.

### Adding routes and credentials

An operator adds an API-key model route by piping the secret on stdin (for example, `ap route add anthropic --api-key --stdin`), so the raw key never appears in shell history or process arguments. The access broker stores the credential in its private store and activates the route in the template catalog and model gateway with its inference policies, without ever writing the secret to the template catalog, model gateway, harness host, or sandbox.

An operator adds a first-party subscription model route (for example, `ap route add claude --subscription`) by completing the sign-in flow in the access broker's operator interface; subscription routes are for personal use by a single operator, not a shared subscription pool. `ap routes` lists active model routes, their priority order, and their inference policies without printing secret values.

An operator adds a scoped capability credential by piping it on stdin with its capability and scope (for example, `ap credential add github-acme-pr --capability github --repo acme/web-app --stdin`). `ap credentials` lists registered credentials and their scopes without printing secret values, and the access broker refuses to inject a repo-scoped credential for any other repository.

## Existing Nomad cluster installation

An operator with an existing Nomad cluster runs `ap install --nomad <nomad-config.json>` using a temporary operator ACL token.

`ap` deploys the dispatcher, access broker, provisioner, model gateway, and MCP gateway into the `services` namespace with rolling-upgrade checks (`max_parallel = 1`, health checks, `auto_revert`). When preview tunnels are enabled, `ap` also deploys the preview gateway into the `services` namespace behind the operator's HTTPS reverse proxy on a dedicated wildcard preview domain separate from the access broker's operator interface and the dispatcher.

`ap` configures the access broker with a separate least-privilege Nomad ACL token restricted solely to dispatching and managing allocations in the `sandboxes` namespace, and never stores the operator's Nomad management credentials inside any workload.

Dedicated compute hosts run `ap install --runtime-only` under an unprivileged account with KVM access and no Nomad management credentials. Enrolling a compute host via `ap deploy` with pinned SSH host keys registers its public key with the access broker (so leases and harness secrets seal specifically to that host) and configures parameterized Nomad batch jobs in the `sandboxes` namespace pinned to that host's node pool.

Once installed, the operator points the dispatcher and access broker at a reviewed revision of their template catalog Git repository and registers model routes and credentials without redeploying the cluster.

## Zero-downtime upgrades

Upgrades must never kill running sandboxes or active sessions.

On a single-machine installation, downloading a newer `ap` release and running `ap upgrade` fetches and verifies the matching release bundle, runs expand-and-contract database migrations for the dispatcher and access broker, and has `ap daemon` restart control-plane services with health checks (rolling back on failure) while active sandboxes, harnesses, session and sandbox identities, and durable transcripts stay intact.

On a Kubernetes or Nomad cluster, operators upgrade through their existing deployment workflow (bumping the Helm chart or Nomad job image tags) using expand-and-contract migrations, `/health` readiness checks, and rolling updates (`max_parallel = 1` with `auto_revert` or `RollingUpdate`) in the `services` namespace while running sandbox and hosted harness allocations in the `sandboxes` namespace continue uninterrupted. If a new service version fails its health check, the orchestrator automatically halts or reverts to the previous healthy version.

Upgrading a compute host's sandbox runtime or harness images leaves existing running sandboxes untouched on their copy-on-write snapshot clones, while new snapshot builds and newly launched sandboxes use the upgraded runtime and harness images.
