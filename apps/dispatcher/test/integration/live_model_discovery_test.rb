require "test_helper"
require "open3"

class LiveModelDiscoveryTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}", "Content-Type" => "application/json"}.freeze

  setup do
    [HostedPlacement, SandboxOperation, Project].each(&:delete_all)
    @catalog_dir = Dir.mktmpdir("ap-disp-live-models-catalog-")
    @rev = init_live_catalog(@catalog_dir)
  end

  teardown do
    [HostedPlacement, SandboxOperation, Project].each(&:delete_all)
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
  end

  test "merges live broker-discovered models not in models.yml and enforces project inference_policy and allowed_harnesses" do
    discovery_payload = {
      "routes" => {
        "baseten" => {
          "name" => "baseten",
          "provider" => "baseten",
          "billing" => "api_key",
          "priority" => 12,
          "inference_policies" => %w[usa-no-train unrestricted],
          "allowed_harnesses" => %w[pi claude],
          "status" => "active"
        },
        "vercel" => {
          "name" => "vercel",
          "provider" => "vercel-ai-gateway",
          "billing" => "api_key",
          "priority" => 30,
          "inference_policies" => %w[unrestricted],
          "allowed_harnesses" => [],
          "status" => "active"
        },
        "claude-code" => {
          "name" => "claude-code",
          "provider" => "claude-code",
          "billing" => "subscription",
          "priority" => 10,
          "inference_policies" => %w[usa-no-train unrestricted],
          "allowed_harnesses" => %w[pi claude],
          "status" => "active"
        }
      },
      "models" => [
        {"id" => "deepseek-ai/DeepSeek-V4-Live", "route" => "baseten", "harnesses" => %w[pi claude], "source" => "live"},
        {"id" => "xai/grok-4-unrestricted", "route" => "vercel", "source" => "live"},
        {"id" => "claude-opus-5-5", "route" => "claude-code", "harnesses" => %w[pi claude], "thinking_levels" => %w[low medium high xhigh max], "tags" => %w[anthropic], "source" => "catalog"}
      ]
    }

    with_broker(unix: true) do
      socket = Rails.application.config.x.dispatcher.broker_socket
      configure("unix://#{socket}",
        "DISPATCHER_CATALOG_PATH" => @catalog_dir,
        "DISPATCHER_POLICY_REVISION" => @rev)

      # 1. Unrestricted scratch project sees both newly discovered models + models.yml fallback
      reply 200, discovery_payload
      get "/v1/models?project=scratch&harness=pi", headers: AUTH
      assert_response :ok
      scratch_ids = response.parsed_body["models"].map { |m| m["id"] }
      assert_includes scratch_ids, "deepseek-ai/DeepSeek-V4-Live"
      assert_includes scratch_ids, "xai/grok-4-unrestricted"
      assert_includes scratch_ids, "claude-opus-5-5"

      # Verify dispatcher sent bearer auth and compartment to broker
      method, target, req_headers, _body = @broker_requests.pop
      assert_equal "GET", method
      assert_equal "/v1/models/discover?compartment=personal", target
      assert_equal "Bearer #{BROKER_TOKEN}", req_headers["authorization"]

      # 2. usa-no-train project sees newly discovered compliant model, excludes unrestricted-only model
      reply 200, discovery_payload
      get "/v1/models?repository=speedshop/app&harness=pi", headers: AUTH
      assert_response :ok
      ss_body = response.parsed_body
      assert_equal "usa-no-train", ss_body["inference_policy"]
      ss_ids = ss_body["models"].map { |m| m["id"] }
      assert_includes ss_ids, "deepseek-ai/DeepSeek-V4-Live"
      assert_includes ss_ids, "claude-opus-5-5"
      refute_includes ss_ids, "xai/grok-4-unrestricted"
      @broker_requests.pop

      # 3. POST /v1/models/validate accepts newly discovered compliant model not in models.yml
      reply 200, discovery_payload
      post "/v1/models/validate",
        params: JSON.generate(repository: "speedshop/app", harness: "pi", model: "deepseek-ai/DeepSeek-V4-Live", thinking_level: "high"),
        headers: AUTH
      assert_response :ok
      val = response.parsed_body
      assert_equal true, val["valid"]
      assert_equal "deepseek-ai/DeepSeek-V4-Live", val["model"]
      assert_equal "baseten", val["route"]
      assert_equal "usa-no-train", val["inference_policy"]
      @broker_requests.pop

      # 4. POST /v1/models/validate rejects newly discovered model whose route violates usa-no-train
      reply 200, discovery_payload
      post "/v1/models/validate",
        params: JSON.generate(repository: "speedshop/app", harness: "pi", model: "xai/grok-4-unrestricted"),
        headers: AUTH
      assert_response :unprocessable_entity
      assert_equal "route_not_allowed", response.parsed_body["error"]
      @broker_requests.pop

      # 5. POST /v1/models/validate rejects newly discovered model for disallowed harness
      reply 200, discovery_payload
      post "/v1/models/validate",
        params: JSON.generate(repository: "speedshop/app", harness: "codex", model: "deepseek-ai/DeepSeek-V4-Live"),
        headers: AUTH
      assert_response :unprocessable_entity
      assert_equal "route_not_allowed", response.parsed_body["error"]
      @broker_requests.pop

      # 6. Graceful fallback to catalog models.yml when broker returns 500
      reply 500, {"error" => "internal_error"}
      get "/v1/models?repository=speedshop/app&harness=pi", headers: AUTH
      assert_response :ok
      fallback_ids = response.parsed_body["models"].map { |m| m["id"] }
      assert_equal ["claude-opus-5-5"], fallback_ids
      @broker_requests.pop
    end
  end

  private

  def init_live_catalog(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "routes.yml"), <<~YAML)
      claude-code:
        provider: claude-code
        billing: subscription
        priority: 10
        inference_policies: [usa-no-train, unrestricted]
        allowed_harnesses: [pi, claude]
      baseten:
        provider: baseten
        billing: api_key
        priority: 12
        inference_policies: [usa-no-train, unrestricted]
        allowed_harnesses: [pi, claude]
      vercel:
        provider: vercel-ai-gateway
        billing: api_key
        priority: 30
        inference_policies: [unrestricted]
    YAML
    File.write(File.join(dir, "models.yml"), <<~YAML)
      models:
        - id: claude-opus-5-5
          route: claude-code
          harnesses: [pi, claude]
          thinking_levels: [low, medium, high, xhigh, max]
          tags: [anthropic]
    YAML
    File.write(File.join(dir, "templates/general.yml"), <<~YAML)
      name: general
      scope: reusable
      inference_policy: unrestricted
      harness: pi
      model: claude-opus-5-5
      model_set: ["*"]
    YAML
    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: general
      project_rules:
        - owner: speedshop
          compartment: speedshop
          inference_policy: usa-no-train
          default_template: general
      projects:
        - name: scratch
          compartment: personal
          inference_policy: unrestricted
          repositories: []
          default_template: general
    YAML

    git(dir, "init", "-b", "main")
    git(dir, "config", "user.name", "Test")
    git(dir, "config", "user.email", "test@example.com")
    git(dir, "add", ".")
    git(dir, "commit", "-m", "live discovery catalog")
    git(dir, "rev-parse", "HEAD").strip
  end

  def git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
