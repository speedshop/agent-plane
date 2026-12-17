# frozen_string_literal: true

require_relative "spec_rules"

module ReadmeSteps
  ALIASES = [
    SpecRules.alias_rule(
      "PROV-HARNESS-SANDBOX-VM-SEPARATION",
      spec: "README.md#agent-plane",
      sentences: [
        "`$ ap new claude` starts a new Claude Code session inside of two separate sandboxes: one for the harness, one for the agent's \"hands\" in the sandbox."
      ]
    ),
    SpecRules.alias_rule(
      "PROV-SURFACE-CONTRACT",
      spec: "README.md#agent-plane",
      sentences: [
        "Dictate the size of the agent's initial sandbox (2vCPU, 4GB) but allow them to request up to an infinite amount of compute on any compute provider, like AWS, GCP, or more managed sandboxes like Modal and Daytona.",
        "Works on your own local machine or homelab too.",
        "Swap in your own [clients, harnesses, compute surfaces, and sandbox runtimes](#pluggable-at-every-layer)—and wire up any model route, Streamable HTTP MCP server, or log drain purely through configuration."
      ]
    ),
    SpecRules.alias_rule(
      "CAP-BROKER-HOLDS-CREDENTIALS",
      spec: "README.md#agent-plane",
      sentences: ["Securely store and manage secrets (API keys, etc) and OAuth connections."]
    ),
    SpecRules.alias_rule(
      "CAP-MCP-CONFIG-DRIVEN-TOOLKITS",
      spec: "README.md#agent-plane",
      sentences: ["Specify which agents can access which, and what tools or privileges they get."]
    ),
    SpecRules.alias_rule(
      "CAP-MINTED-DOWNSCOPED-CREDENTIALS",
      spec: "README.md#agent-plane",
      sentences: ["Mint short-lived access tokens by default."]
    ),
    SpecRules.alias_rule(
      "SEC-P01-CREDENTIALS-IN-BROKER",
      spec: "README.md#agent-plane",
      sentences: ["`agent-plane` uses a proxy so your agents _cannot access any secret value at any time_, including your inference keys."]
    ),
    SpecRules.alias_rule(
      "CAP-MODEL-GATEWAY-BUDGETS",
      spec: "README.md#agent-plane",
      sentences: ["Budgets, subscriptions, mapping to particular API keys for different agents."]
    ),
    SpecRules.alias_rule(
      "CLI-SUPPORTED-HARNESS-ADAPTER",
      spec: "README.md#agent-plane",
      sentences: ["`agent-plane`'s pluggable infrastructure allows you to use Claude, Codex, Pi, or whatever your heart desires."]
    ),
    SpecRules.alias_rule(
      "CLI-GUI-INTEGRATION",
      spec: "README.md#agent-plane",
      sentences: ["The same running harness can be accessed via your laptop's CLI, clients like T3 Code, or messaging channels like Slack."]
    ),
    SpecRules.alias_rule(
      "SANDBOX-PREVIEW-TUNNELS",
      spec: "README.md#agent-plane",
      sentences: ["**Tunnels** allow you to see running examples of what an agent is working on."]
    ),
    SpecRules.alias_rule(
      "CAP-IMMUTABLE-AUDIT-LOG",
      spec: "README.md#agent-plane",
      sentences: [
        "All agents and services point into the same log drain.",
        "Connect it to Datadog or any other log drain."
      ]
    ),
    SpecRules.alias_rule(
      "OP-SINGLE-MACHINE-INIT",
      spec: "README.md#requirements",
      sentences: [
        "**OS & virtualization:** Apple Silicon Mac (`Hypervisor.framework`) or Linux (`x86_64` / `arm64`) with KVM (`/dev/kvm`)."
      ]
    ),
    SpecRules.alias_rule(
      "PERF-27-CONTROL-PLANE-MEMORY",
      spec: "README.md#requirements",
      sentences: [
        "**Fixed (control plane):** about 2 GiB RAM and minimal idle CPU, regardless of how many sessions you run."
      ]
    ),
    SpecRules.alias_rule(
      "PERF-28-PER-SESSION-HARNESS-OVERHEAD",
      spec: "README.md#requirements",
      sentences: [
        "**Per active session:** about 128 MiB RAM of microVM overhead and negligible idle CPU on top of what your harness and workspace already use."
      ]
    ),
    SpecRules.alias_rule(
      "PROV-SUSPEND-WAKE-LIFECYCLE",
      spec: "README.md#requirements",
      sentences: [
        "Idle sandboxes and detached harnesses suspend automatically to free CPU and RAM."
      ]
    ),
    SpecRules.alias_rule(
      "OP-SINGLE-MACHINE-INIT",
      spec: "README.md#install-locally-60-second-quickstart",
      sentences: [
        "**Download `ap`** from the GitHub Releases page for your platform and put it on your `PATH`."
      ]
    ),
    SpecRules.alias_rule(
      "OP-ROUTE-ADD-SUBSCRIPTION",
      spec: "README.md#install-locally-60-second-quickstart",
      sentences: [
        "`agent-plane` swaps in Claude subscription tokens in a manner consistent with Anthropic's ToS, when using Claude Code as an underlying harness."
      ]
    ),
    SpecRules.alias_rule(
      "PROV-HARNESS-SANDBOX-VM-SEPARATION",
      spec: "README.md#install-locally-60-second-quickstart",
      sentences: [
        "`agent-plane` spins up an isolated harness microVM and a fresh sandbox microVM for your repo and attaches your terminal directly to it."
      ]
    ),
    SpecRules.alias_rule(
      "CLI-GUI-INTEGRATION",
      spec: "README.md#install-locally-60-second-quickstart",
      sentences: [
        "You can also use `herdr`, `t3`, or any other client."
      ]
    ),
    SpecRules.alias_rule(
      "OP-NOMAD-INSTALL",
      spec: "README.md#install-in-k8s-or-nomad",
      sentences: [
        "Run `ap install --nomad <nomad-config.json>` (or deploy the control-plane OCI images to Kubernetes) to place the `dispatcher`, `access broker`, `provisioner`, and gateways in a dedicated `services` namespace, while giving the broker a separate least-privilege token restricted solely to dispatching workloads in a `sandboxes` namespace."
      ]
    ),
    SpecRules.alias_rule(
      "OP-NOMAD-COMPUTE-HOST-ENROLL",
      spec: "README.md#install-in-k8s-or-nomad",
      sentences: [
        "Dedicated Linux KVM compute hosts enroll via `ap install --runtime-only` under an unprivileged account with no cluster management credentials, and your team points the plane at a reviewed Git repository for its template catalog."
      ]
    ),
    SpecRules.alias_rule(
      "DISP-TEMPLATE-CATALOG",
      spec: "README.md#templates-deploy-an-agent-with-one-file",
      sentences: [
        "In agent-plane, an agent is defined by its **template**, which is a single file in the template catalog, such as `templates/web-app-dev.yml`:"
      ]
    ),
    SpecRules.alias_rule(
      "CLI-COMMON-SESSION-OPS",
      spec: "README.md#templates-deploy-an-agent-with-one-file",
      sentences: [
        "Any client (e.g., your terminal via `ap`, a Slack thread, T3 Code, or a webhook) can launch a session using this template."
      ]
    ),
    SpecRules.alias_rule(
      "CAP-MODEL-ROUTE-API-AND-MULTI-HARNESS",
      spec: "README.md#pluggable-at-every-layer",
      sentences: [
        "**Model routes, MCP servers, and log drains are pure configuration**—you never have to write a plugin for them.",
        "Add any model route (subscriptions, API keys, OpenRouter, or self-hosted inference), any Streamable HTTP MCP server, or any log drain (Datadog, etc.) directly in your template catalog and `access broker` config."
      ]
    ),
    SpecRules.alias_rule(
      "OP-UPGRADE-SINGLE-MACHINE",
      spec: "README.md#upgrading-agent-plane",
      sentences: [
        "You can upgrade your `agent-plane` control plane at any time without killing a running sandbox or harness session.",
        "We migrate running workloads over time so sessions don't get interrupted.",
        "If you're running `agent-plane` without Nomad or K8s, you can just run `ap upgrade` and we'll run migrations and restart control-plane services.",
        "Your active sandboxes and harness sessions won't be interrupted."
      ]
    ),
    SpecRules.alias_rule(
      "OP-UPGRADE-CLUSTER-ROLLING",
      spec: "README.md#upgrading-agent-plane",
      sentences: [
        "For users running `agent-plane` inside of orchestration, you'll just use our published OCI images to bump the tag and do a normal deploy.",
        "`agent-plane` handles its own database migrations, and we publish `/health` endpoints.",
        "`agent-plane`'s control-plane workloads and sandbox workloads are separate, so upgrading the control plane doesn't nuke your sandboxes."
      ]
    )
  ].freeze
end

by_sentence = Hash.new { |h, k| h[k] = [] }
ReadmeSteps::ALIASES.each do |al|
  al.sentences.each { |sentence| by_sentence[sentence] << al.rule_id }
end

steps(-> { {} }) do
  by_sentence.each do |sentence, ids|
    sensor(SpecRules.escape_cucumber(sentence)) do |_state, *slots|
      ids.each { |id| SpecRules.verify!(id) }
      slots.empty? ? nil : (slots.size == 1 ? slots.first : slots)
    end
  end
end
