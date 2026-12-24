require_relative "../support/placements_test_case"
require "open3"

class ModelRouteResolutionTest < PlacementsTest
  setup do
    ModelRoute.delete_all
    @host_key_file = Tempfile.create("broker-resolve-host-key")
    @host_key_file.write(SecureRandom.hex(32))
    @host_key_file.flush
    @gateway_token = SecureRandom.hex(32)
    @anthropic_key = "test-anthropic-key-#{SecureRandom.hex(12)}"
    @openrouter_key = "test-openrouter-key-#{SecureRandom.hex(12)}"
    @claude_oauth = "test-claude-oauth-#{SecureRandom.hex(12)}"

    @env.merge!(
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_PI_MODEL" => "claude-opus-4-6",
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_SESSION_REQUEST_LIMIT" => "10",
      "BROKER_ROUTE_ANTHROPIC_API_API_KEY" => @anthropic_key,
      "BROKER_ROUTE_ANTHROPIC_API_UPSTREAM_URL" => "https://anthropic.example.test/v1/messages",
      "BROKER_ROUTE_OPENROUTER_API_API_KEY" => @openrouter_key,
      "BROKER_ROUTE_OPENROUTER_API_UPSTREAM_URL" => "https://openrouter.example.test/api/v1/chat/completions",
      "BROKER_ROUTE_CLAUDE_SUB_OAUTH_TOKEN" => @claude_oauth
    )
    configure
  end

  teardown do
    ModelRoute.delete_all
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
    if @host_key_file
      @host_key_file.close
      File.unlink(@host_key_file.path) if File.exist?(@host_key_file.path)
    end
  end

  test "authenticates POST /v1/inference/resolve with gateway or dispatcher token" do
    ModelRoute.create!(
      name: "openrouter-api",
      compartment: "lab",
      provider: "openrouter",
      billing: "api_key",
      priority: 10,
      secret: "route-secret-digest-only"
    )

    body = JSON.generate(harness: "pi", model_id: "claude-opus-4-6")

    post "/v1/inference/resolve", params: body, headers: {"Content-Type" => "application/json"}
    assert_error 401, "unauthorized"
    assert_equal "Bearer", response.headers["WWW-Authenticate"]
    assert_equal "no-store", response.headers["Cache-Control"]

    post "/v1/inference/resolve", params: body, headers: headers("wrong-token")
    assert_error 401, "unauthorized"

    post "/v1/inference/resolve", params: body, headers: headers(@env.fetch("BROKER_DISPATCHER_TOKEN"))
    assert_response :ok
    assert_equal "openrouter-api", response.parsed_body["route_name"]

    post "/v1/inference/resolve", params: body, headers: headers(@gateway_token)
    assert_response :ok
    assert_equal "openrouter-api", response.parsed_body["route_name"]
    assert_equal true, response.parsed_body["credential_configured"]
    refute response.parsed_body.key?("auth_header")
    refute_includes response.body, @openrouter_key
  end

  test "resolves by priority with failover via exclude_routes and returns 429 routes_exhausted when depleted" do
    ModelRoute.create!(
      name: "claude-sub",
      compartment: "lab",
      provider: "claude",
      billing: "subscription",
      priority: 10,
      inference_policies: %w[unrestricted],
      allowed_harnesses: %w[claude]
    )
    ModelRoute.create!(
      name: "anthropic-api",
      compartment: "lab",
      provider: "anthropic",
      billing: "api_key",
      priority: 20,
      inference_policies: %w[zero_data_retention unrestricted],
      allowed_harnesses: %w[claude pi],
      secret: "anthropic-digest-seed"
    )
    ModelRoute.create!(
      name: "openrouter-api",
      compartment: "lab",
      provider: "openrouter",
      billing: "api_key",
      priority: 30,
      inference_policies: %w[unrestricted],
      allowed_harnesses: %w[claude pi codex],
      secret: "openrouter-digest-seed"
    )

    post_resolve(harness: "claude", model_id: "claude-opus-4-6", inference_policy: "unrestricted")
    assert_response :ok
    first = response.parsed_body
    assert_equal "claude-sub", first["route_name"]
    assert_equal "claude", first["provider"]
    assert_equal "subscription", first["billing"]
    assert_equal "first_party_passthrough", first["auth_mode"]
    assert_equal ["claude"], first["allowed_harnesses"]
    assert_equal 10, first["priority"]
    assert_equal "https://api.anthropic.com/v1/messages", first["upstream_url"]
    assert_equal true, first["credential_configured"]
    refute first.key?("auth_header")
    refute_includes response.body, @claude_oauth

    post_resolve(harness: "claude", model_id: "claude-opus-4-6", inference_policy: "unrestricted", exclude_routes: ["claude-sub"])
    assert_response :ok
    second = response.parsed_body
    assert_equal "anthropic-api", second["route_name"]
    assert_equal "anthropic", second["provider"]
    assert_equal "api_key", second["billing"]
    assert_equal "api_key", second["auth_mode"]
    assert_equal "https://anthropic.example.test/v1/messages", second["upstream_url"]
    assert_equal true, second["credential_configured"]
    refute second.key?("auth_header")
    refute_includes response.body, @anthropic_key
    assert_equal 20, second["priority"]

    post_resolve(harness: "claude", model_id: "claude-opus-4-6", inference_policy: "unrestricted", exclude_routes: %w[claude-sub anthropic-api])
    assert_response :ok
    third = response.parsed_body
    assert_equal "openrouter-api", third["route_name"]
    assert_equal true, third["credential_configured"]
    refute third.key?("auth_header")
    refute_includes response.body, @openrouter_key
    assert_equal 30, third["priority"]

    post_resolve(harness: "claude", model_id: "claude-opus-4-6", inference_policy: "unrestricted", exclude_routes: %w[claude-sub anthropic-api openrouter-api])
    assert_error 429, "routes_exhausted"
  end

  test "enforces first_party_passthrough claude-only and host_auth agy-only constraints" do
    ModelRoute.create!(
      name: "claude-sub",
      compartment: "lab",
      provider: "claude",
      billing: "subscription",
      priority: 10,
      allowed_harnesses: %w[claude pi]
    )
    ModelRoute.create!(
      name: "agy-sub",
      compartment: "lab",
      provider: "agy",
      billing: "subscription",
      priority: 15,
      allowed_harnesses: %w[agy pi]
    )

    post_resolve(harness: "claude", model_id: "claude-opus-4-6")
    assert_response :ok
    assert_equal "claude-sub", response.parsed_body["route_name"]
    assert_equal "first_party_passthrough", response.parsed_body["auth_mode"]
    assert_equal ["claude"], response.parsed_body["allowed_harnesses"]

    post_resolve(harness: "agy", model_id: "gemini-2-5-pro")
    assert_response :ok
    agy = response.parsed_body
    assert_equal "agy-sub", agy["route_name"]
    assert_equal "host_auth", agy["auth_mode"]
    assert_equal ["agy"], agy["allowed_harnesses"]
    assert_nil agy["upstream_url"]
    assert_nil agy["auth_header"]

    post_resolve(harness: "pi", model_id: "claude-opus-4-6")
    assert_error 403, "route_not_allowed"

    post_resolve(harness: "codex", model_id: "claude-opus-4-6")
    assert_error 403, "route_not_allowed"
  end

  test "enforces inference_policies so zero_data_retention never routes to unrestricted-only routes" do
    ModelRoute.create!(
      name: "openrouter-unrestricted",
      compartment: "lab",
      provider: "openrouter",
      billing: "api_key",
      priority: 5,
      inference_policies: %w[unrestricted],
      allowed_harnesses: %w[pi claude],
      secret: "openrouter-secret"
    )
    zdr_route = ModelRoute.create!(
      name: "anthropic-api",
      compartment: "lab",
      provider: "anthropic",
      billing: "api_key",
      priority: 20,
      inference_policies: %w[zero_data_retention unrestricted],
      allowed_harnesses: %w[pi claude],
      secret: "anthropic-secret"
    )

    post_resolve(harness: "pi", model_id: "claude-opus-4-6", inference_policy: "zero_data_retention")
    assert_response :ok
    assert_equal "anthropic-api", response.parsed_body["route_name"]

    zdr_route.revoke!
    post_resolve(harness: "pi", model_id: "claude-opus-4-6", inference_policy: "zero_data_retention")
    assert_error 403, "route_not_allowed"

    post_resolve(harness: "pi", model_id: "claude-opus-4-6", inference_policy: "unrestricted")
    assert_response :ok
    assert_equal "openrouter-unrestricted", response.parsed_body["route_name"]
  end

  test "resolves from active harness_id and session_id using catalog policy and rejects mismatches" do
    @catalog_dir = Dir.mktmpdir("ap-broker-resolve-catalog-")
    rev = init_resolve_catalog(@catalog_dir)

    @provider.stop
    @provider = LoopbackProvisioner.new do |request|
      claims = payload(request.body.fetch("lease"))
      ["200 OK", JSON.generate(harness_id: claims.fetch("sub"), status: "running")]
    end

    @env.merge!(
      "BROKER_PROVISIONER_URL" => @provider.origin,
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_POLICY_REVISION" => rev,
      "BROKER_MAX_CPUS" => "4",
      "BROKER_MAX_MEMORY_MIB" => "2048"
    )
    configure

    now = Time.now.to_i
    session_id = SecureRandom.hex(16)
    claims = {
      "aud" => "lab-broker",
      "jti" => SecureRandom.hex(16),
      "session_id" => session_id,
      "project" => "speedshop/app",
      "compartment" => "speedshop",
      "repository" => "speedshop/app",
      "policy_revision" => rev,
      "harness" => "pi",
      "interface" => "rpc",
      "model_id" => "claude-opus-4-6",
      "lease_seconds" => 300,
      "sandbox_id" => nil,
      "resume_from" => nil,
      "iat" => now,
      "exp" => now + 120
    }
    token = CompactJws.sign(claims, @operator, type: "ap-host+jwt")
    post "/v1/harnesses", params: JSON.generate(launch: token), headers: headers
    assert_response :ok
    lease = HarnessLease.order(:id).last

    post_resolve(harness_id: lease.harness_id)
    assert_response :ok
    assert_equal "anthropic-api", response.parsed_body["route_name"]
    assert_equal true, response.parsed_body["credential_configured"]
    refute response.parsed_body.key?("auth_header")
    refute_includes response.body, @anthropic_key

    post_resolve(session_id: session_id)
    assert_response :ok
    assert_equal "anthropic-api", response.parsed_body["route_name"]

    post_resolve(harness_id: lease.harness_id, inference_policy: "unrestricted")
    assert_error 403, "route_not_allowed"

    post_resolve(harness_id: lease.harness_id, harness: "claude")
    assert_error 403, "route_not_allowed"

    ModelRoute.create!(
      name: "anthropic-api",
      compartment: "speedshop",
      provider: "anthropic",
      billing: "api_key",
      priority: 20,
      inference_policies: %w[zero_data_retention],
      allowed_harnesses: %w[pi claude],
      secret: "anthropic-secret",
      revoked_at: Time.current
    )
    post_resolve(harness_id: lease.harness_id)
    assert_error 403, "route_not_allowed"
  end

  test "rejects malformed resolve payloads with 400 invalid_request" do
    post_resolve(harness: "unknown-harness", model_id: "claude-opus-4-6")
    assert_error 400, "invalid_request"

    post_resolve(harness: "pi", model_id: "claude-opus-4-6", exclude_routes: "not-an-array")
    assert_error 400, "invalid_request"

    post_resolve(harness: "pi", model_id: "claude-opus-4-6", extra_field: true)
    assert_error 400, "invalid_request"
  end

  test "uses ModelDiscovery even when catalog has no models.yml so gpt models route to chatgpt not claude-code" do
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
    @catalog_dir = Dir.mktmpdir("ap-broker-nomodels-catalog-")
    FileUtils.mkdir_p(File.join(@catalog_dir, "templates"))
    File.write(File.join(@catalog_dir, "routes.yml"), <<~YAML)
      claude-code:
        provider: claude-code
        inference_provider: anthropic
        auth_mode: oauth_egress
        priority: 10
        inference_policies: [usa-no-train, unrestricted]
        allowed_harnesses: [pi, claude]
      chatgpt:
        provider: openai
        inference_provider: openai
        auth_mode: oauth_egress
        priority: 10
        inference_policies: [usa-no-train, unrestricted]
        allowed_harnesses: [pi, codex]
    YAML
    File.write(File.join(@catalog_dir, "templates/default.yml"), <<~YAML)
      name: default
      scope: reusable
      inference_policy: unrestricted
      harness: pi
      model: gpt-6.3-astra
      model_set: ["*"]
    YAML
    File.write(File.join(@catalog_dir, "projects.yml"), <<~YAML)
      default_template: default
      projects: []
    YAML
    git(@catalog_dir, "init", "-b", "main")
    git(@catalog_dir, "config", "user.name", "Test")
    git(@catalog_dir, "config", "user.email", "test@example.com")
    git(@catalog_dir, "add", ".")
    git(@catalog_dir, "commit", "-m", "catalog without models.yml")
    @rev = git(@catalog_dir, "rev-parse", "HEAD").strip

    @env.merge!(
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_POLICY_REVISION" => @rev,
      "BROKER_ROUTE_CLAUDE_CODE_OAUTH_TOKEN" => "claude-oauth-secret",
      "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => "chatgpt-oauth-secret"
    )
    configure

    stub_catalog = ModelsDevCatalog.new(
      api_url: "disabled",
      data: {
        "anthropic" => {"models" => {"claude-haiku-5-5" => {"id" => "claude-haiku-5-5"}}},
        "openai" => {"models" => {"gpt-6.3-astra" => {"id" => "gpt-6.3-astra"}}}
      }
    )
    orig_default = ModelsDevCatalog.method(:default)
    ModelsDevCatalog.define_singleton_method(:default) { stub_catalog }
    begin
      post_resolve(harness: "pi", model_id: "gpt-6.3-astra", inference_policy: "unrestricted")
      assert_response :ok
      assert_equal "chatgpt", response.parsed_body["route_name"]
      assert_equal "https://chatgpt.com/backend-api/codex/responses", response.parsed_body["upstream_url"]

      post_resolve(harness: "pi", model_id: "claude-haiku-5-5", inference_policy: "unrestricted")
      assert_response :ok
      assert_equal "claude-code", response.parsed_body["route_name"]
    ensure
      ModelsDevCatalog.define_singleton_method(:default, orig_default)
    end
  end

  test "refuses OAuth JWTs and OAuth tokens on api_key routes during resolution, dynamic route construction, and credential introspection" do
    jwt_header = Base64.urlsafe_encode64(JSON.generate(alg: "RS256", typ: "JWT"), padding: false)
    jwt_payload = Base64.urlsafe_encode64(JSON.generate(sub: "chatgpt-user", exp: Time.now.to_i + 3600), padding: false)
    oauth_jwt = "#{jwt_header}.#{jwt_payload}.fakesignature"

    ModelRoute.create!(
      name: "openai-api",
      compartment: "lab",
      provider: "openai",
      billing: "api_key",
      priority: 10,
      secret: "sk-valid-digest-seed"
    )

    @env.merge!("BROKER_ROUTE_OPENAI_API_API_KEY" => oauth_jwt)
    configure

    post_resolve(harness: "pi", model_id: "gpt-5.4")
    assert_response :ok
    assert_equal "openai-api", response.parsed_body["route_name"]
    assert_equal false, response.parsed_body["credential_configured"]

    internal = ModelRouteResolver.new(BrokerSettings.current).resolve_internal!(
      harness: "pi",
      model_id: "gpt-5.4"
    )
    assert_nil internal["sealed_auth_header"]

    assert_raises(ArgumentError) do
      InferenceRoute::Dynamic.new(
        route: "chat/completions",
        model_id: "gpt-5.4",
        resolved: {
          "route_name" => "openai-api",
          "provider" => "openai",
          "auth_mode" => "api_key",
          "upstream_url" => "https://api.openai.com/v1/chat/completions",
          "auth_header" => "Authorization: Bearer #{oauth_jwt}"
        }
      )
    end

    post "/v1/credentials/introspect",
      params: JSON.generate({}),
      headers: headers(@env.fetch("BROKER_DISPATCHER_TOKEN"))
    assert_response :ok
    entry = response.parsed_body.fetch("credentials").find { |c| c["name"] == "route:openai-api" }
    refute_nil entry
    assert_equal "issue", entry["status"]
    assert_equal "oauth_token_not_allowed", entry["introspection_error"]
    assert_equal false, response.parsed_body["healthy"]
  end

  private

  def post_resolve(payload_hash)
    post "/v1/inference/resolve",
      params: JSON.generate(payload_hash),
      headers: headers(@gateway_token)
  end

  def init_resolve_catalog(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "routes.yml"), <<~YAML)
      openrouter-api:
        provider: openrouter
        billing: api_key
        priority: 10
        inference_policies: [unrestricted]
        allowed_harnesses: [pi, claude]
      anthropic-api:
        provider: anthropic
        billing: api_key
        priority: 20
        inference_policies: [zero_data_retention, unrestricted]
        allowed_harnesses: [pi, claude]
    YAML
    File.write(File.join(dir, "models.yml"), <<~YAML)
      models:
        - id: claude-opus-4-6
          route: openrouter-api
          harnesses: [pi, claude]
        - id: claude-opus-4-6
          route: anthropic-api
          harnesses: [pi, claude]
    YAML
    File.write(File.join(dir, "templates/github.yml"), <<~YAML)
      name: github
      scope: reusable
      inference_policy: unrestricted
      harness: pi
      model: claude-opus-4-6
      model_set: ["claude-*"]
    YAML
    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: github
      project_rules:
        - owner: speedshop
          compartment: speedshop
          inference_policy: zero_data_retention
          default_template: github
      projects: []
    YAML

    git(dir, "init", "-b", "main")
    git(dir, "config", "user.name", "Test")
    git(dir, "config", "user.email", "test@example.com")
    git(dir, "add", ".")
    git(dir, "commit", "-m", "initial resolve catalog")
    git(dir, "rev-parse", "HEAD").strip
  end

  def git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
