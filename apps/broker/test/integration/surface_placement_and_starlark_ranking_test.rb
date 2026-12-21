# frozen_string_literal: true

require_relative "../support/placements_test_case"
require "fileutils"

class SurfacePlacementAndStarlarkRankingTest < PlacementsTest
  setup do
    EnrolledSurface.delete_all
    @catalog_dir = Dir.mktmpdir("ap-broker-surface-rank-")
  end

  teardown do
    EnrolledSurface.delete_all
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
  end

  test "StarlarkPolicyEvaluator.rank_surfaces ranks and filters candidate surfaces hermetically" do
    rules = [
      {
        "name" => "prefer_elastic_for_public.star",
        "source" => <<~STARLARK
          def rank_surfaces(request, surfaces):
              if request.get("compartment") == "oss":
                  elastic = [s["id"] for s in surfaces if s["tier"] == "elastic"]
                  owned = [s["id"] for s in surfaces if s["tier"] == "owned"]
                  return elastic + owned
              return [s["id"] for s in surfaces if s["tier"] == "owned"]
        STARLARK
      }
    ]
    surfaces = [
      {"id" => "homelab", "tier" => "owned", "features" => []},
      {"id" => "exedev", "tier" => "elastic", "features" => ["fast-boot"]}
    ]

    oss_res = StarlarkPolicyEvaluator.rank_surfaces(
      rules: rules,
      request: {"compartment" => "oss", "workload" => "sandbox"},
      surfaces: surfaces
    )
    assert_equal true, oss_res["ok"]
    assert_equal %w[exedev homelab], oss_res["surfaces"]

    client_res = StarlarkPolicyEvaluator.rank_surfaces(
      rules: rules,
      request: {"compartment" => "acme", "workload" => "sandbox"},
      surfaces: surfaces
    )
    assert_equal true, client_res["ok"]
    assert_equal %w[homelab], client_res["surfaces"]
  end

  test "SurfacePlacementAuthorizer combines enrolled surfaces, tier pinning, and Starlark rank_surfaces" do
    EnrolledSurface.create!(
      name: "exedev",
      compartment: "personal",
      kind: "plugin",
      provider: "exedev",
      tier: "elastic",
      os: "linux",
      arch: "amd64",
      runtimes: ["exedev"],
      features: ["fast-boot"],
      workloads: ["sandbox"],
      optional_operations: %w[suspend wake]
    )

    write_surface_catalog(@catalog_dir)
    settings = build_settings(catalog_path: @catalog_dir)
    catalog = settings.catalog

    owned_template = catalog.templates.fetch("owned-only")
    owned_auth = SurfacePlacementAuthorizer.authorize(
      settings: settings,
      compartment: "personal",
      project: "demo",
      repository: "acme/demo",
      template: owned_template,
      cpus: 2,
      memory_mib: 2048
    )
    assert_equal [settings.runtime_id], owned_auth[:surfaces]
    assert_equal "owned", owned_auth[:tier]

    burst_template = catalog.templates.fetch("burst-elastic")
    burst_auth = SurfacePlacementAuthorizer.authorize(
      settings: settings,
      compartment: "personal",
      project: "demo",
      repository: "acme/demo",
      template: burst_template,
      cpus: 2,
      memory_mib: 2048
    )
    assert_equal ["exedev", settings.runtime_id], burst_auth[:surfaces]
    assert_equal "exedev", burst_auth[:runtime_id]
    assert_equal true, burst_auth[:include_in_lease]
  end

  test "SandboxLease placed_on? accepts active enrolled surfaces and signs multi-surface claims" do
    EnrolledSurface.create!(
      name: "exedev",
      compartment: "personal",
      kind: "plugin",
      provider: "exedev",
      tier: "elastic",
      os: "linux",
      arch: "amd64",
      runtimes: ["exedev"],
      features: [],
      workloads: ["sandbox"],
      optional_operations: []
    )

    settings = build_settings
    now = Time.now.to_i
    lease = SandboxLease.new(
      operation_id: SecureRandom.hex(16),
      sandbox_id: SecureRandom.hex(16),
      launch_digest: SecureRandom.hex(32),
      project: settings.project,
      compartment: "personal",
      policy_revision: settings.policy_revision,
      repository: settings.repository,
      runtime_id: "exedev",
      provisioner_url: settings.provisioner_uri.to_s,
      cpus: 1,
      memory_mib: 1024,
      status: "reserved",
      expires_at: now + 300
    ).sign!(settings, now, "echo hi", surfaces: ["exedev", settings.runtime_id], tier: "elastic")

    assert lease.placed_on?(settings), "lease on active enrolled surface must be recognized as placed"
    claims = CompactJws.verify(lease.signed_lease, settings.lease_key, type: "JWT")
    assert_equal "exedev", claims["aud"]
    assert_equal ["exedev", settings.runtime_id], claims["surfaces"]
    assert_equal "elastic", claims["tier"]
  end

  private

  def write_surface_catalog(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    FileUtils.mkdir_p(File.join(dir, "rules"))
    File.write(File.join(dir, "routes.yml"), <<~YAML)
      routes:
        claude-code:
          provider: anthropic
          billing: subscription
          inference_policies:
            - usa-no-train
    YAML
    File.write(File.join(dir, "projects.yml"), <<~YAML)
      projects: []
      project_rules: []
    YAML
    File.write(File.join(dir, "templates/owned-only.yml"), <<~YAML)
      name: owned-only
      scope: reusable
      inference_policy: usa-no-train
      harness: pi
      model: claude-opus-5-5
      model_set: ["*"]
      grants:
        sandbox:
          granted:
            cpu: 2
            memory: 2GiB
            tier: owned
            network: none
    YAML
    File.write(File.join(dir, "templates/burst-elastic.yml"), <<~YAML)
      name: burst-elastic
      scope: reusable
      inference_policy: usa-no-train
      harness: pi
      model: claude-opus-5-5
      model_set: ["*"]
      grants:
        sandbox:
          granted:
            cpu: 2
            memory: 2GiB
            network: none
    YAML
    File.write(File.join(dir, "rules/surface_order.star"), <<~STARLARK)
      def rank_surfaces(request, surfaces):
          if request.get("template") == "burst-elastic":
              elastic = [s["id"] for s in surfaces if s["tier"] == "elastic"]
              owned = [s["id"] for s in surfaces if s["tier"] == "owned"]
              return elastic + owned
          return surfaces
    STARLARK
  end

  def build_settings(catalog_path: nil)
    env = @env.merge("BROKER_RUNTIME_ID" => "homelab")
    if catalog_path
      env["BROKER_CATALOG_PATH"] = catalog_path
      env["BROKER_POLICY_REVISION"] = "v1"
    end
    BrokerSettings.new(env)
  end
end
