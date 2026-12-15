# frozen_string_literal: true

require "test_helper"
require "json"
require "fileutils"
require "tmpdir"

class ComputeSurfacesAndServicesTest < ActionDispatch::IntegrationTest
  include SignedLeaseFixture

  self.use_transactional_tests = false

  SECRET = "test-sandbox-capability-secret"

  setup do
    @data_dir = Dir.mktmpdir("ap-chunk-h-prov-")
    @prev_data_dir = ENV["PROVISIONER_DATA_DIR"]
    @prev_secret = ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"]
    ENV["PROVISIONER_DATA_DIR"] = @data_dir
    ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"] = SECRET
    @prev_provisioner_config = Rails.application.config.x.provisioner
    Rails.application.config.x.provisioner = configure("/tmp/unused-compute-surfaces.sock")
    ManagedSandbox.delete_all
    SandboxArtifact.delete_all
    ComputeSurfaceRegistry.reset!
  end

  teardown do
    ManagedSandbox.find_each do |sb|
      SandboxMcpService.cancel_process(sb.sandbox_id)
      SandboxServiceManager.stop_services!(sb.sandbox_id)
    end
    Rails.application.config.x.provisioner = @prev_provisioner_config
    ComputeSurfaceRegistry.reset!
    if @prev_data_dir.nil?
      ENV.delete("PROVISIONER_DATA_DIR")
    else
      ENV["PROVISIONER_DATA_DIR"] = @prev_data_dir
    end
    if @prev_secret.nil?
      ENV.delete("PROVISIONER_SANDBOX_CAPABILITY_SECRET")
    else
      ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"] = @prev_secret
    end
    FileUtils.rm_rf(@data_dir) if @data_dir && Dir.exist?(@data_dir)
  end

  test "GET /v1/surfaces exposes declared static capabilities across local, nomad, kubernetes, and elastic surfaces" do
    configure_multi_surfaces!

    get "/v1/surfaces", headers: broker_auth_header
    assert_response :ok

    surfaces = response.parsed_body.fetch("surfaces")
    assert_equal 4, surfaces.length
    assert_equal %w[local-mac nomad-pool k8s-gpu elastic-cloud], surfaces.map { |s| s["id"] }

    local = surfaces.find { |s| s["id"] == "local-mac" }
    assert_equal "local", local["kind"]
    assert_equal %w[smolvm], local["runtimes"]
    assert_equal "darwin", local["os"]
    assert_equal "arm64", local["arch"]
    assert_includes local["features"], "xcode"
    assert_equal "owned", local["tier"]
    assert_equal %w[sandbox harness], local["workloads"]

    elastic = surfaces.find { |s| s["id"] == "elastic-cloud" }
    assert_equal "elastic", elastic["kind"]
    assert_equal "elastic", elastic["tier"]
    assert_equal %w[sandbox harness], elastic["workloads"]
  end

  test "POST /v1/surfaces/place filters by hard requirements, orders by preference, falls back on capacity, and enforces compartment pinning" do
    configure_multi_surfaces!(nomad_available: false)

    # 1. Hard feature filter (gpu) selects k8s-gpu
    post "/v1/surfaces/place",
      params: JSON.generate({
        workload: "sandbox",
        runtime: "kata",
        features: ["gpu"],
        resources: {cpus: 4, memory_mib: 8192}
      }),
      headers: broker_json_headers
    assert_response :ok
    assert_equal "k8s-gpu", response.parsed_body["compute_surface"]
    assert_equal "kubernetes", response.parsed_body["surface_kind"]

    # 2. Preference order tries nomad-pool first (unavailable), then falls back to elastic-cloud
    post "/v1/surfaces/place",
      params: JSON.generate({
        workload: "sandbox",
        runtime: "smolvm",
        os: "linux",
        preferred_surfaces: %w[nomad-pool elastic-cloud]
      }),
      headers: broker_json_headers
    assert_response :ok
    assert_equal "elastic-cloud", response.parsed_body["compute_surface"]
    assert_equal %w[nomad-pool elastic-cloud], response.parsed_body["tried_surfaces"]

    # 3. Compartment hardware pinning: required_surfaces pins BOTH sandboxes and harnesses
    post "/v1/surfaces/place",
      params: JSON.generate({
        workload: "sandbox",
        runtime: "smolvm",
        required_surfaces: ["nomad-pool"]
      }),
      headers: broker_json_headers
    assert_response :service_unavailable
    assert_equal "no_qualifying_surface", response.parsed_body["error"]

    post "/v1/surfaces/place",
      params: JSON.generate({
        workload: "harness",
        harness: "claude",
        interface: "stream-json",
        session_id: "11111111111111111111111111111111",
        model_id: "claude-sonnet-4-6",
        model_url: "http://127.0.0.1:18267",
        required_surfaces: ["local-mac"]
      }),
      headers: broker_json_headers
    assert_response :ok
    assert_equal "local-mac", response.parsed_body["compute_surface"]
    assert_equal "local", response.parsed_body["surface_kind"]
  end

  test "POST /v1/surfaces/place supports sandbox-optional hosted harness placement across pi, claude, codex, and agy" do
    configure_multi_surfaces!

    [
      ["pi", "rpc"],
      ["claude", "stream-json"],
      ["codex", "rpc"],
      ["agy", "stream-json"]
    ].each do |harness, iface|
      post "/v1/surfaces/place",
        params: JSON.generate({
          workload: "harness",
          harness: harness,
          interface: iface,
          session_id: "22222222222222222222222222222222",
          model_id: "test/model-1",
          model_url: "http://127.0.0.1:18267/v1",
          mcp_url: "http://127.0.0.1:18268/mcp",
          mcp_servers: ["linear"]
        }),
        headers: broker_json_headers
      assert_response :ok, "expected 200 for #{harness}/#{iface}, got #{response.status}: #{response.body}"
      body = response.parsed_body
      assert_equal harness, body["harness"]
      assert_equal iface, body["interface"]
      assert_equal true, body["runs_outside_sandbox"]
      assert_equal false, body["sandbox_required"]
      assert_equal false, body["sandbox_attached"]
      assert_nil body["sandbox_id"]
      assert_equal({"model" => "http://127.0.0.1:18267/v1", "mcp" => "http://127.0.0.1:18268/mcp", "mcp_servers" => ["linear"]}, body["endpoints"])
    end

    # No sandboxes were created by hosted harness placement
    assert_equal 0, ManagedSandbox.count

    # Unsupported harness is rejected with 422
    post "/v1/surfaces/place",
      params: JSON.generate({
        workload: "harness",
        harness: "unsupported-agent",
        interface: "rpc",
        session_id: "22222222222222222222222222222222",
        model_id: "test/model-1",
        model_url: "http://127.0.0.1:18267/v1"
      }),
      headers: broker_json_headers
    assert_response :unprocessable_entity
    assert_equal "unsupported_harness", response.parsed_body["error"]
  end

  test "create_sandbox selects compute surface, reruns setup only on commit mismatch, and manages declared background services across suspend/wake" do
    configure_multi_surfaces!

    session_id = "sess-surface-svc-001"
    token = issue_mcp_token(
      "session_id" => session_id,
      "allowed_features" => %w[xcode gpu],
      "max_cpus" => 4,
      "max_memory_mib" => 8192,
      "compute_surfaces" => %w[local-mac k8s-gpu],
      "preferred_surfaces" => %w[local-mac],
      "setup_script" => "echo setup-ran >> .setup_runs.log\n",
      "resume_script" => "echo resume-ran >> .resume_runs.log\n"
    )

    # 1. Matching snapshot_commit == target_commit skips setup, starts declared background service, and picks local-mac
    created = call_mcp_tool(
      "create_sandbox",
      {
        "name" => "warm-with-service",
        "runtime" => "smolvm",
        "features" => ["xcode"],
        "snapshot_commit" => "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "target_commit" => "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "services" => [
          {
            "name" => "bg-worker",
            "command" => "echo SERVICE_READY; sleep 30",
            "until" => "SERVICE_READY"
          }
        ]
      },
      token: token
    )
    assert_not created["isError"], "unexpected tool error: #{created.inspect}"
    sc = created["structuredContent"]
    sandbox_id = sc["sandbox_id"]
    assert_equal "local-mac", sc["compute_surface"]
    assert_equal false, sc["setup_rerun"]
    assert_equal 1, sc["running_services"].length
    assert_equal "bg-worker", sc["running_services"].first["name"]
    assert_equal "running", sc["running_services"].first["status"]

    # Setup did not run, resume did run
    check_files = call_mcp_tool(
      "exec",
      {"sandbox_id" => sandbox_id, "command" => "test ! -f .setup_runs.log && cat .resume_runs.log"},
      token: token
    )
    assert_equal 0, check_files["structuredContent"]["exit_code"]
    assert_includes check_files["structuredContent"]["stdout"], "resume-ran"

    # Suspend stops the background service; wake restarts it
    post "/v1/managed_sandboxes/#{sandbox_id}/suspend", headers: broker_auth_header
    assert_response :ok
    assert_empty SandboxServiceManager.running_services(sandbox_id)

    post "/v1/managed_sandboxes/#{sandbox_id}/wake",
      params: JSON.generate({"lease" => sign(claims)}),
      headers: broker_auth_header.merge("Content-Type" => "application/json")
    assert_response :ok
    woken_services = SandboxServiceManager.running_services(sandbox_id)
    assert_equal 1, woken_services.length
    assert_equal "running", woken_services.first["status"]

    # Cancel cleans up the background service
    call_mcp_tool("cancel_sandbox", {"sandbox_id" => sandbox_id}, token: token)
    assert_empty SandboxServiceManager.running_services(sandbox_id)

    # 2. Differing target_commit != snapshot_commit reruns setup and picks k8s-gpu for gpu feature
    changed = call_mcp_tool(
      "create_sandbox",
      {
        "name" => "diff-commit-gpu",
        "runtime" => "kata",
        "features" => ["gpu"],
        "snapshot_commit" => "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "target_commit" => "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
      },
      token: token
    )
    assert_not changed["isError"], "unexpected tool error: #{changed.inspect}"
    changed_sc = changed["structuredContent"]
    assert_equal "k8s-gpu", changed_sc["compute_surface"]
    assert_equal true, changed_sc["setup_rerun"]

    setup_check = call_mcp_tool(
      "exec",
      {"sandbox_id" => changed_sc["sandbox_id"], "command" => "cat .setup_runs.log"},
      token: token
    )
    assert_equal 0, setup_check["structuredContent"]["exit_code"]
    assert_includes setup_check["structuredContent"]["stdout"], "setup-ran"
  end

  private

  def configure_multi_surfaces!(nomad_available: true)
    ComputeSurfaceRegistry.configure!([
      ComputeSurface.new(
        id: "local-mac",
        kind: "local",
        runtimes: %w[smolvm],
        os: "darwin",
        arch: "arm64",
        features: %w[xcode browser],
        tier: "owned",
        workloads: %w[sandbox harness],
        max_cpus: 4,
        max_memory_mib: 8192
      ),
      ComputeSurface.new(
        id: "nomad-pool",
        kind: "nomad",
        runtimes: %w[smolvm docker],
        os: "linux",
        arch: "amd64",
        features: %w[docker],
        tier: "owned",
        workloads: %w[sandbox harness],
        max_cpus: 8,
        max_memory_mib: 16_384,
        available: nomad_available
      ),
      ComputeSurface.new(
        id: "k8s-gpu",
        kind: "kubernetes",
        runtimes: %w[kata docker],
        os: "linux",
        arch: "amd64",
        features: %w[gpu docker],
        tier: "owned",
        workloads: %w[sandbox harness],
        max_cpus: 16,
        max_memory_mib: 65_536
      ),
      ComputeSurface.new(
        id: "elastic-cloud",
        kind: "elastic",
        runtimes: %w[smolvm firecracker],
        os: "linux",
        arch: "amd64",
        features: %w[browser],
        tier: "elastic",
        workloads: %w[sandbox harness],
        max_cpus: 32,
        max_memory_mib: 65_536
      )
    ])
  end

  def broker_auth_header
    {"Authorization" => Rails.application.config.x.provisioner.broker_authorization}
  end

  def broker_json_headers
    broker_auth_header.merge("Content-Type" => "application/json")
  end

  def issue_mcp_token(overrides = {})
    claims = {
      "session_id" => "sess-default",
      "compartment" => "default",
      "project" => "demo",
      "repository" => "acme/demo",
      "max_cpus" => 4,
      "max_memory_mib" => 4096,
      "max_concurrent" => 4,
      "allowed_features" => [],
      "broker_id" => "broker-1",
      "exp" => Time.now.to_i + 3600
    }.merge(overrides)
    SandboxCapabilityToken.sign(claims, secret: SECRET)
  end

  def call_mcp_tool(name, arguments, token:)
    post "/mcp/sandbox",
      params: JSON.generate({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {name: name, arguments: arguments}
      }),
      headers: {
        "Authorization" => "Bearer #{token}",
        "Content-Type" => "application/json"
      }
    assert_response :ok
    response.parsed_body.fetch("result")
  end
end
