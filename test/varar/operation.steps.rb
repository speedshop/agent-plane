# frozen_string_literal: true

require_relative "spec_rules"

module OperationSteps
  Rule = SpecRules::Rule

  RULES = SpecRules.register([
    Rule.new(
      id: "OP-SINGLE-MACHINE-INIT",
      spec: "spec/0_operation.md#single-machine-installation",
      sentences: [
        "An operator on an Apple Silicon Mac or a Linux (`x86_64` or `aarch64`) workstation downloads the `ap` release archive from GitHub Releases, places `ap` on `PATH`, and runs `ap init`.",
        "Intel Macs and Windows are out of scope as appliance hosts, though clients may run on any OS.",
        "`ap init` downloads and verifies the pinned sandbox runtime and agent-plane release bundle, generates the operator's Ed25519 keypair in `$HOME/.agent-plane-appliance`, initializes a starter template catalog with a default project rule for public GitHub repositories, and registers `ap daemon` (with `launchd` on macOS or `systemd --user` on Linux) to supervise the local dispatcher, access broker, provisioner, model gateway, MCP gateway, and local compute surface without requiring Nomad, Kubernetes, or Docker Desktop."
      ],
      status: :implemented,
      files: ["ap/src/init.rs", "ap/src/daemon.rs", "ap/src/main.rs", "ap/tests/init_and_upgrade.rs"],
      note: "`ap init` initializes private home, operator Ed25519 keypair, starter Git catalog, daemon manifest, and launchd/systemd unit pointing to `ap daemon` without Nomad."
    ),
    Rule.new(
      id: "OP-STATUS-REPORTING",
      spec: "spec/0_operation.md#single-machine-installation",
      sentences: [
        "`ap status` reports the health and version of every control-plane service and enrolled compute surface."
      ],
      status: :implemented,
      files: ["ap/src/main.rs", "ap/src/services.rs"],
      note: "`ap status` inspects control-plane services and enrolled compute hosts."
    ),
    Rule.new(
      id: "OP-ROUTE-ADD-API-KEY",
      spec: "spec/0_operation.md#adding-routes-and-credentials",
      sentences: [
        "An operator adds an API-key model route by piping the secret on stdin (for example, `ap route add anthropic --api-key --stdin`), so the raw key never appears in shell history or process arguments.",
        "The access broker stores the credential in its private store and activates the route in the template catalog and model gateway with its inference policies, without ever writing the secret to the template catalog, model gateway, harness host, or sandbox."
      ],
      status: :implemented,
      files: ["ap/src/admin.rs", "apps/broker/app/models/model_route.rb", "apps/broker/app/controllers/model_routes_controller.rb"],
      note: "Currently static BROKER_*_UPSTREAM_API_KEY_FILE; needs `ap route add --api-key --stdin` and dynamic route activation."
    ),
    Rule.new(
      id: "OP-ROUTE-ADD-SUBSCRIPTION",
      spec: "spec/0_operation.md#adding-routes-and-credentials",
      sentences: [
        "An operator adds a first-party subscription model route (for example, `ap route add claude --subscription`) by completing the sign-in flow in the access broker's operator interface; subscription routes are for personal use by a single operator, not a shared subscription pool.",
        "`ap routes` lists active model routes and their tags without printing secret values."
      ],
      status: :implemented,
      files: ["ap/src/admin.rs", "apps/broker/app/models/model_route.rb", "apps/broker/app/controllers/model_routes_controller.rb"],
      note: "Needs broker subscription sign-in flow and `ap routes` listing."
    ),
    Rule.new(
      id: "OP-CREDENTIAL-ADD-SCOPED",
      spec: "spec/0_operation.md#adding-routes-and-credentials",
      sentences: [
        "An operator adds a scoped capability credential by piping it on stdin with its capability and scope (for example, `ap credential add github-acme-pr --capability github --repo acme/web-app --stdin`).",
        "`ap credentials` lists registered credentials and their scopes without printing secret values, and the access broker refuses to inject a repo-scoped credential for any other repository."
      ],
      status: :implemented,
      files: ["ap/src/admin.rs", "apps/broker/app/models/connection.rb", "apps/broker/app/controllers/connections_controller.rb"],
      note: "Needs `ap credential add`/`ap credentials` and broker-enforced scoped credential store."
    ),
    Rule.new(
      id: "OP-NOMAD-INSTALL",
      spec: "spec/0_operation.md#existing-nomad-cluster-installation",
      sentences: [
        "An operator with an existing Nomad cluster runs `ap install --nomad <nomad-config.json>` using a temporary operator ACL token."
      ],
      status: :implemented,
      files: ["ap/src/existing.rs", "ap/src/services.rs"],
      note: "`ap install --nomad` installs control-plane jobs onto an existing Nomad cluster."
    ),
    Rule.new(
      id: "OP-NOMAD-SERVICES-DEPLOY",
      spec: "spec/0_operation.md#existing-nomad-cluster-installation",
      sentences: [
        "`ap` deploys the dispatcher, access broker, provisioner, model gateway, and MCP gateway into the `services` namespace with rolling-upgrade checks (`max_parallel = 1`, health checks, `auto_revert`)."
      ],
      status: :implemented,
      files: ["deploy/nomad/broker.nomad.hcl", "deploy/nomad/dispatcher.nomad.hcl", "deploy/nomad/mcp-gateway.nomad.hcl", "deploy/deploy-all", "test/e2e/nomad_deploy_validation_test.rb"],
      note: "Parameterized Nomad HCL specs for control-plane Docker services and smolvm sandbox/harness batch jobs."
    ),
    Rule.new(
      id: "OP-NOMAD-SANDBOXES-ACL",
      spec: "spec/0_operation.md#existing-nomad-cluster-installation",
      sentences: [
        "`ap` configures the access broker with a separate least-privilege Nomad ACL token restricted solely to dispatching and managing allocations in the `sandboxes` namespace, and never stores the operator's Nomad management credentials inside any workload."
      ],
      status: :implemented,
      files: ["ap/src/existing.rs", "apps/broker/app/services/nomad_dispatch.rb"],
      note: "Broker receives a dedicated Nomad ACL token scoped solely to the `sandboxes` namespace."
    ),
    Rule.new(
      id: "OP-NOMAD-COMPUTE-HOST-ENROLL",
      spec: "spec/0_operation.md#existing-nomad-cluster-installation",
      sentences: [
        "Dedicated compute hosts run `ap install --runtime-only` under an unprivileged account with KVM access and no Nomad management credentials.",
        "Enrolling a compute host via `ap deploy` with pinned SSH host keys registers its public key with the access broker (so leases and harness secrets seal specifically to that host) and configures parameterized Nomad batch jobs in the `sandboxes` namespace pinned to that host's node pool."
      ],
      status: :implemented,
      files: ["ap/src/install.rs", "ap/src/worker.rs", "ap/src/existing.rs"],
      note: "`ap install --runtime-only` and `ap deploy --worker` enroll compute hosts with pinned SSH host keys and sealed leases."
    ),
    Rule.new(
      id: "OP-NOMAD-DYNAMIC-CATALOG-AND-ROUTES",
      spec: "spec/0_operation.md#existing-nomad-cluster-installation",
      sentences: [
        "Once installed, the operator points the dispatcher and access broker at a reviewed revision of their template catalog Git repository and registers model routes and credentials without redeploying the cluster."
      ],
      status: :implemented,
      files: ["apps/dispatcher/app/controllers/admin_catalog_controller.rb", "apps/broker/app/controllers/admin_catalog_controller.rb", "test/e2e/mcp_gateway_and_cutover_e2e_test.rb"],
      note: "Atomic POST /v1/admin/catalog/reload reloads Git TemplateCatalog revisions without restarting services."
    ),
    Rule.new(
      id: "OP-UPGRADE-SINGLE-MACHINE",
      spec: "spec/0_operation.md#zero-downtime-upgrades",
      sentences: [
        "Upgrades must never kill running sandboxes or active sessions.",
        "On a single-machine installation, downloading a newer `ap` release and running `ap upgrade` fetches and verifies the matching release bundle, runs expand-and-contract database migrations for the dispatcher and access broker, and has `ap daemon` restart control-plane services with health checks (rolling back on failure) while active sandboxes, harnesses, session and sandbox identities, and durable transcripts stay intact."
      ],
      status: :implemented,
      files: ["ap/src/init.rs", "ap/src/daemon.rs", "ap/src/main.rs", "ap/tests/init_and_upgrade.rs"],
      note: "`ap upgrade` upgrades supervised control-plane services via `ap daemon` `POST /v1/upgrade` with health checks and automatic rollback while preserving detached sandboxes."
    ),
    Rule.new(
      id: "OP-UPGRADE-CLUSTER-ROLLING",
      spec: "spec/0_operation.md#zero-downtime-upgrades",
      sentences: [
        "On a Kubernetes or Nomad cluster, operators upgrade through their existing deployment workflow (bumping the Helm chart or Nomad job image tags) using expand-and-contract migrations, `/health` readiness checks, and rolling updates (`max_parallel = 1` with `auto_revert` or `RollingUpdate`) in the `services` namespace while running sandbox and hosted harness allocations in the `sandboxes` namespace continue uninterrupted.",
        "If a new service version fails its health check, the orchestrator automatically halts or reverts to the previous healthy version."
      ],
      status: :implemented,
      files: ["apps/broker/app/controllers/health_controller.rb", "apps/dispatcher/app/controllers/health_controller.rb", "apps/provisioner/app/controllers/health_controller.rb", "test/e2e/nomad_deploy_validation_test.rb"],
      note: "Unauthenticated /health readiness checks and rolling Nomad update stanzas (max_parallel = 1, auto_revert = true)."
    ),
    Rule.new(
      id: "OP-UPGRADE-COMPUTE-HOST",
      spec: "spec/0_operation.md#zero-downtime-upgrades",
      sentences: [
        "Upgrading a compute host's sandbox runtime or harness images leaves existing running sandboxes untouched on their copy-on-write snapshot clones, while new snapshot builds and newly launched sandboxes use the upgraded runtime and harness images."
      ],
      status: :implemented,
      files: [
        "runtime/src/upgrade.rs",
        "runtime/tests/host_upgrade_test.rs",
        "apps/provisioner/app/services/host_upgrade_service.rb",
        "apps/provisioner/app/controllers/host_upgrades_controller.rb",
        "apps/provisioner/test/integration/host_upgrade_test.rb"
      ],
      note: "Immutable versioned host releases with atomic current pointer preserve live CoW sandbox clones and pins across upgrades while routing new snapshot builds and launches to the upgraded release and gating GC on running pins."
    ),
    Rule.new(
      id: "OP-SINGLE-MACHINE-REMOTE",
      spec: "spec/0_operation.md#single-machine-installation",
      sentences: [
        "The same single-machine installation runs on a laptop, a homelab box, or a single remote Linux KVM host over a private network or tailnet—binding client and operator listeners to the private network (never `0.0.0.0` on the public internet) and upgrading via `ap upgrade`."
      ],
      status: :implemented,
      files: [
        "ap/src/init.rs",
        "ap/src/cli.rs",
        "ap/src/main.rs",
        "ap/tests/surface_enrollment_and_remote_init.rs"
      ],
      note: "`ap init --bind <IP>` accepts loopback, RFC 1918 private, or tailnet (100.64.0.0/10, fc00::/7) addresses on the single-machine topology, writes daemon/network.json (0600), rejects 0.0.0.0/::/public IPs across init and `ap upgrade`, and keeps internal services on loopback."
    ),
    Rule.new(
      id: "OP-SURFACE-ENROLL-UNIFORM",
      spec: "spec/0_operation.md#enrolling-compute-surfaces",
      sentences: [
        "Compute surfaces are independent of where the control plane runs.",
        "An operator enrolls any compute surface—a remote Linux KVM host, a Nomad `sandboxes` namespace, a Kubernetes namespace, or an elastic cloud provider (such as Modal, Fly, or Daytona)—uniformly via `ap surface add <surface> --stdin`.",
        "`ap` installs and verifies the surface's plugin when external, stores its host or provider credentials strictly in the access broker's private store without writing them to the template catalog or provisioner config, and registers the surface's advertised tier (`owned` or `elastic`) and capabilities so templates can place or overflow workloads onto it."
      ],
      status: :implemented,
      files: [
        "ap/src/surface.rs",
        "ap/src/cli.rs",
        "ap/src/main.rs",
        "apps/broker/app/models/enrolled_surface.rb",
        "apps/broker/app/controllers/surfaces_controller.rb",
        "ap/tests/surface_enrollment_and_remote_init.rs",
        "apps/broker/test/integration/surface_enrollment_and_plugin_boundary_test.rb"
      ],
      note: "`ap surface add <surface> --stdin` uniformly enrolls KVM, Nomad, Kubernetes, and external JSON-RPC cloud plugins, verifies external plugin SHA-256 digests and capabilities, stores credentials encrypted strictly in the Access Broker, and persists only non-secret capabilities and tier locally."
    ),
    Rule.new(
      id: "OP-PREVIEW-GATEWAY-DEPLOYMENT",
      spec: "spec/0_operation.md#single-machine-installation",
      sentences: [
        "When preview tunnels are enabled, `ap daemon` also supervises the local preview gateway on loopback."
      ],
      status: :implemented,
      files: [
        "ap/src/daemon.rs",
        "gateways/preview/preview.go"
      ],
      note: "`ap daemon` supervises the local preview gateway on loopback when preview tunnels are enabled."
    ),
    Rule.new(
      id: "OP-NOMAD-PREVIEW-GATEWAY-DEPLOY",
      spec: "spec/0_operation.md#existing-nomad-cluster-installation",
      sentences: [
        "When preview tunnels are enabled, `ap` also deploys the preview gateway into the `services` namespace behind the operator's HTTPS reverse proxy on a dedicated wildcard preview domain separate from the access broker's operator interface and the dispatcher."
      ],
      status: :implemented,
      files: [
        "deploy/nomad/preview-gateway.nomad.hcl",
        "gateways/preview/browser.go",
        "test/e2e/nomad_deploy_validation_test.rb"
      ],
      note: "Preview gateway deploys as a dedicated services-namespace Nomad job behind an HTTPS reverse proxy on a separate wildcard preview domain."
    )
  ])
end

by_sentence = Hash.new { |h, k| h[k] = [] }
OperationSteps::RULES.each_value do |rule|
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
