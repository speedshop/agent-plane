require_relative "../support/placements_test_case"
require "open3"
require "socket"

class ModelDiscoveryTest < PlacementsTest
  setup do
    ModelRoute.delete_all
    @catalog_dir = Dir.mktmpdir("ap-broker-discovery-catalog-")
    @servers = []
  end

  teardown do
    @servers.each do |entry|
      entry[:server].close unless entry[:server].closed?
      entry[:thread].kill
      entry[:thread].join
    end
    ModelRoute.delete_all
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
  end

  test "requires dispatcher bearer authentication and validates query parameters" do
    get "/v1/models/discover"
    assert_error 401, "unauthorized"
    assert_equal "Bearer", response.headers["WWW-Authenticate"]
    assert_equal "no-store", response.headers["Cache-Control"]

    get "/v1/models/discover", headers: headers("wrong-token")
    assert_error 401, "unauthorized"

    get "/v1/models/discover?unknown=1", headers: headers
    assert_error 400, "invalid_request"

    get "/v1/models/discover?compartment=unauthorized-comp", headers: headers
    assert_error 403, "compartment_not_authorized"
  end

  test "discovers live models across providers, filters non-chat models, caches by TTL, and merges with models.yml without leaking secrets" do
    baseten_key = "test-baseten-cred-#{SecureRandom.hex(8)}"
    openai_key = "test-openai-cred-#{SecureRandom.hex(8)}"
    vercel_key = "test-vercel-cred-#{SecureRandom.hex(8)}"
    anthropic_key = "test-anthropic-cred-#{SecureRandom.hex(8)}"
    google_key = "test-google-cred-#{SecureRandom.hex(8)}"

    hits = Hash.new(0)
    captured_headers = {}
    baseten_version = 1

    upstream = start_stub_server do |path, req_headers|
      hits[path] += 1
      captured_headers[path] = req_headers

      case path
      when "/baseten/v1/models"
        models = [
          {"id" => "deepseek-ai/DeepSeek-V3"},
          {"id" => "decision-models/router-v1"},
          {"id" => "text-embedding-3-large"}
        ]
        models << {"id" => "deepseek-ai/DeepSeek-V4"} if baseten_version >= 2
        [200, JSON.generate({"data" => models})]
      when "/openai/v1/models"
        [200, JSON.generate({"data" => [
          {"id" => "gpt-5.4-live"},
          {"id" => "whisper-1"},
          {"id" => "tts-1-hd"},
          {"id" => "dall-e-3"},
          {"id" => "text-embedding-3-small"},
          {"id" => "omni-moderation-latest"},
          {"id" => "babbage-002"},
          {"id" => "davinci-002"}
        ]})]
      when "/vercel/v1/models"
        [200, JSON.generate({"data" => [
          {"id" => "claude-opus-5-5"},
          {"id" => "xai/grok-4-live"},
          {"id" => "openai/whisper-1"},
          {"id" => "openai/embedding-3-large"}
        ]})]
      when "/anthropic/v1/models"
        [200, JSON.generate({"data" => [
          {"id" => "claude-sonnet-4-6-live"}
        ]})]
      when "/google/v1beta/models"
        [200, JSON.generate({"models" => [
          {"name" => "models/gemini-2.5-pro", "supportedGenerationMethods" => ["generateContent", "countTokens"]},
          {"name" => "models/embedding-001", "supportedGenerationMethods" => ["embedContent"]},
          {"name" => "models/text-embedding-004", "supportedGenerationMethods" => ["embedContent"]},
          {"name" => "models/imagen-3.0-generate-002", "supportedGenerationMethods" => ["predict"]}
        ]})]
      when "/revoked/v1/models"
        [200, JSON.generate({"data" => [{"id" => "should-never-be-fetched"}]})]
      else
        [404, JSON.generate({"error" => "not_found"})]
      end
    end

    rev = init_discovery_catalog(@catalog_dir)
    @env.merge!(
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_POLICY_REVISION" => rev,
      "BROKER_ROUTE_BASETEN_API_KEY" => baseten_key,
      "BROKER_ROUTE_BASETEN_MODELS_URL" => "#{upstream}/baseten/v1/models",
      "BROKER_ROUTE_OPENAI_API_API_KEY" => openai_key,
      "BROKER_ROUTE_OPENAI_API_MODELS_URL" => "#{upstream}/openai/v1/models",
      "BROKER_ROUTE_VERCEL_API_KEY" => vercel_key,
      "BROKER_ROUTE_VERCEL_MODELS_URL" => "#{upstream}/vercel/v1/models",
      "BROKER_ROUTE_ANTHROPIC_API_API_KEY" => anthropic_key,
      "BROKER_ROUTE_ANTHROPIC_API_MODELS_URL" => "#{upstream}/anthropic/v1/models",
      "BROKER_ROUTE_GOOGLE_API_API_KEY" => google_key,
      "BROKER_ROUTE_GOOGLE_API_MODELS_URL" => "#{upstream}/google/v1beta/models",
      "BROKER_ROUTE_REVOKED_ROUTE_API_KEY" => "test-revoked-cred",
      "BROKER_ROUTE_REVOKED_ROUTE_MODELS_URL" => "#{upstream}/revoked/v1/models"
    )
    configure

    get "/v1/models/discover", headers: headers
    assert_response :ok
    assert_equal "no-store", response.headers["Cache-Control"]

    [baseten_key, openai_key, vercel_key, anthropic_key, google_key].each do |secret|
      refute_includes response.body, secret
    end

    assert_equal "Bearer #{baseten_key}", captured_headers["/baseten/v1/models"]["authorization"]
    assert_equal "Bearer #{openai_key}", captured_headers["/openai/v1/models"]["authorization"]
    assert_equal "Bearer #{vercel_key}", captured_headers["/vercel/v1/models"]["authorization"]
    assert_equal anthropic_key, captured_headers["/anthropic/v1/models"]["x-api-key"]
    assert_equal "2023-06-01", captured_headers["/anthropic/v1/models"]["anthropic-version"]
    assert_equal google_key, captured_headers["/google/v1beta/models"]["x-goog-api-key"]

    assert_equal 0, hits["/revoked/v1/models"]

    body = response.parsed_body
    models = body.fetch("models")
    by_id_route = models.index_by { |m| [m["id"], m["route"]] }

    assert by_id_route.key?(["deepseek-ai/DeepSeek-V3", "baseten"])
    assert_equal %w[pi claude], by_id_route[["deepseek-ai/DeepSeek-V3", "baseten"]]["harnesses"]
    assert_equal "live", by_id_route[["deepseek-ai/DeepSeek-V3", "baseten"]]["source"]

    assert by_id_route.key?(["gpt-5.4-live", "openai-api"])
    assert by_id_route.key?(["xai/grok-4-live", "vercel"])
    assert by_id_route.key?(["claude-sonnet-4-6-live", "anthropic-api"])
    assert by_id_route.key?(["gemini-2.5-pro", "google-api"])

    vercel_opus = by_id_route[["claude-opus-5-5", "vercel"]]
    assert vercel_opus
    assert_equal "live", vercel_opus["source"]
    assert_equal %w[low medium high xhigh max], vercel_opus["thinking_levels"]
    assert_equal %w[anthropic fallback], vercel_opus["tags"]

    assert by_id_route.key?(["claude-opus-5-5", "claude-code"])
    assert_equal "catalog", by_id_route[["claude-opus-5-5", "claude-code"]]["source"]
    assert by_id_route.key?(["gemini-4-neon", "agy"])
    assert_equal "catalog", by_id_route[["gemini-4-neon", "agy"]]["source"]

    all_ids = models.map { |m| m["id"] }
    %w[
      whisper-1 tts-1-hd dall-e-3 text-embedding-3-small text-embedding-3-large
      omni-moderation-latest babbage-002 davinci-002 decision-models/router-v1
      openai/whisper-1 openai/embedding-3-large embedding-001 text-embedding-004
      imagen-3.0-generate-002 should-never-be-fetched revoked-model
    ].each do |excluded|
      refute_includes all_ids, excluded
    end

    baseten_version = 2
    get "/v1/models/discover", headers: headers
    assert_response :ok
    assert_equal 1, hits["/baseten/v1/models"]
    refute_includes response.parsed_body["models"].map { |m| m["id"] }, "deepseek-ai/DeepSeek-V4"

    travel 6.minutes do
      get "/v1/models/discover", headers: headers
      assert_response :ok
      assert_equal 2, hits["/baseten/v1/models"]
      assert_includes response.parsed_body["models"].map { |m| m["id"] }, "deepseek-ai/DeepSeek-V4"
    end
  end

  test "gracefully handles upstream errors and works when models.yml is omitted" do
    upstream = start_stub_server do |path, _req_headers|
      case path
      when "/baseten/v1/models"
        [200, JSON.generate({"data" => [{"id" => "deepseek-ai/DeepSeek-R1"}]})]
      when "/failing/v1/models"
        [500, JSON.generate({"error" => "upstream_down"})]
      else
        [404, "{}"]
      end
    end

    rev = init_discovery_catalog(@catalog_dir, include_models_yml: false)
    @env.merge!(
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_POLICY_REVISION" => rev,
      "BROKER_ROUTE_BASETEN_API_KEY" => "test-baseten-key",
      "BROKER_ROUTE_BASETEN_MODELS_URL" => "#{upstream}/baseten/v1/models",
      "BROKER_ROUTE_OPENAI_API_API_KEY" => "test-openai-key",
      "BROKER_ROUTE_OPENAI_API_MODELS_URL" => "#{upstream}/failing/v1/models"
    )
    configure

    get "/v1/models/discover", headers: headers
    assert_response :ok
    models = response.parsed_body.fetch("models")
    assert_equal ["deepseek-ai/DeepSeek-R1"], models.map { |m| m["id"] }
    assert_equal "baseten", models.first["route"]
  end

  test "discovers subscription and host-auth routes without models.yml via sibling live discovery and models.dev" do
    openai_url = start_stub_server do |_path, _headers|
      [200, JSON.generate({"data" => [{"id" => "gpt-6.3-astra"}, {"id" => "whisper-1"}]})]
    end

    models_dev = ModelsDevCatalog.new(data: {
      "anthropic" => {"models" => {"claude-opus-5-5" => {"family" => "claude-opus"}}},
      "google" => {"models" => {"gemini-4-neon" => {"family" => "gemini-4"}}},
      "openai" => {"models" => {"gpt-6.2-sol" => {"family" => "gpt-6"}}}
    })

    Dir.mktmpdir do |dir|
      FileUtils.mkdir_p(File.join(dir, "templates"))
      File.write(File.join(dir, "routes.yml"), <<~YAML)
        openai:
          provider: openai
          inference_provider: openai
          auth_mode: api_key
          priority: 20
          allowed_harnesses: [pi, codex]
          inference_policies: [usa-no-train, unrestricted]
        chatgpt:
          provider: openai
          inference_provider: openai
          auth_mode: oauth_egress
          priority: 10
          allowed_harnesses: [pi, codex]
          inference_policies: [usa-no-train, unrestricted]
        claude-code:
          provider: claude-code
          inference_provider: anthropic
          auth_mode: oauth_egress
          priority: 10
          allowed_harnesses: [claude]
          inference_policies: [usa-no-train, unrestricted]
        agy:
          provider: agy
          inference_provider: google
          models_providers: [google, anthropic]
          auth_mode: host_auth
          priority: 10
          allowed_harnesses: [agy]
          inference_policies: [usa-no-train, unrestricted]
      YAML
      File.write(File.join(dir, "templates/default.yml"), <<~YAML)
        name: default
        scope: reusable
        inference_policy: unrestricted
        harnesses: [pi, claude, codex, agy]
        model: gpt-6.3-astra
        model_set: ["*"]
      YAML
      File.write(File.join(dir, "projects.yml"), <<~YAML)
        default_template: default
        projects:
          - name: scratch
            compartment: lab
            inference_policy: unrestricted
            repositories: []
            default_template: default
      YAML

      env = @env.merge(
        "BROKER_CATALOG_PATH" => dir,
        "BROKER_CATALOG_REVISION" => "local",
        "BROKER_OPENAI_API_KEY" => "sk-test",
        "BROKER_OPENAI_MODELS_URL" => openai_url
      )
      settings = BrokerSettings.new(env)
      result = ModelDiscovery.new(settings, env: env, models_dev: models_dev).discover(compartment: "lab")

      models = result["models"]
      assert models.any? { |m| m["id"] == "gpt-6.3-astra" && m["route"] == "openai" && m["source"] == "live" }
      assert models.any? { |m| m["id"] == "gpt-6.3-astra" && m["route"] == "chatgpt" && m["source"] == "discovered" }
      assert models.any? { |m| m["id"] == "gpt-6.2-sol" && m["route"] == "chatgpt" }
      assert models.any? { |m| m["id"] == "claude-opus-5-5" && m["route"] == "claude-code" && m["harnesses"] == ["claude"] }
      assert models.any? { |m| m["id"] == "gemini-4-neon" && m["route"] == "agy" && m["harnesses"] == ["agy"] }
      assert models.any? { |m| m["id"] == "claude-opus-5-5" && m["route"] == "agy" && m["harnesses"] == ["agy"] }
      refute models.any? { |m| m["id"] == "whisper-1" }
    end
  end

  test "discovers chatgpt codex models live from codex/models endpoint and routes unsupported models to openai" do
    openai_url = start_stub_server do |_path, _headers|
      [200, JSON.generate({"data" => [{"id" => "gpt-6.3-astra"}, {"id" => "gpt-5.4-mini"}]})]
    end

    codex_requests = []
    codex_url = start_stub_server do |path, req_headers|
      codex_requests << {path: path, headers: req_headers}
      [200, JSON.generate({
        "models" => [
          {"slug" => "gpt-6.3-astra", "visibility" => "list", "supported_in_api" => true},
          {"slug" => "gpt-hidden", "visibility" => "hide", "supported_in_api" => true},
          {"slug" => "gpt-no-api", "visibility" => "list", "supported_in_api" => false}
        ]
      })]
    end

    models_dev = ModelsDevCatalog.new(data: {
      "openai" => {
        "models" => {
          "gpt-6.3-astra" => {"family" => "gpt-6"},
          "gpt-5.4-mini" => {"family" => "gpt-5.4"}
        }
      }
    })

    Dir.mktmpdir do |dir|
      FileUtils.mkdir_p(File.join(dir, "templates"))
      File.write(File.join(dir, "routes.yml"), <<~YAML)
        chatgpt:
          provider: openai
          inference_provider: openai
          auth_mode: oauth_egress
          priority: 10
          allowed_harnesses: [pi, codex]
          inference_policies: [usa-no-train, unrestricted]
        openai:
          provider: openai
          inference_provider: openai
          auth_mode: api_key
          priority: 20
          allowed_harnesses: [pi, codex]
          inference_policies: [usa-no-train, unrestricted]
      YAML
      File.write(File.join(dir, "templates/default.yml"), <<~YAML)
        name: default
        scope: reusable
        inference_policy: unrestricted
        harnesses: [pi, codex]
        model: gpt-6.3-astra
        model_set: ["*"]
        grants:
          inference:
            routes: [chatgpt, openai]
            models: ["*"]
            policy: unrestricted
      YAML
      File.write(File.join(dir, "projects.yml"), <<~YAML)
        default_template: default
        projects:
          - name: scratch
            compartment: lab
            inference_policy: unrestricted
            repositories: []
            default_template: default
      YAML

      env = @env.merge(
        "BROKER_CATALOG_PATH" => dir,
        "BROKER_CATALOG_REVISION" => "local",
        "BROKER_OPENAI_API_KEY" => "sk-test-openai",
        "BROKER_OPENAI_MODELS_URL" => openai_url,
        "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => JSON.generate("access_token" => "oauth-test-chatgpt", "refresh_token" => "refresh-test-chatgpt"),
        "BROKER_ROUTE_CHATGPT_MODELS_URL" => "#{codex_url}/backend-api/codex/models?client_version=0.177.4"
      )
      settings = BrokerSettings.new(env)
      result = ModelDiscovery.new(settings, env: env, models_dev: models_dev).discover(compartment: "lab")
      models = result["models"]

      assert_equal 1, codex_requests.size
      assert_equal "Bearer oauth-test-chatgpt", codex_requests.first[:headers]["authorization"]
      assert_equal "codex_cli_rs", codex_requests.first[:headers]["originator"]
      assert_equal ModelDiscovery::CODEX_USER_AGENT, codex_requests.first[:headers]["user-agent"]
      assert_nil codex_requests.first[:headers]["chatgpt-account-id"]
      assert models.any? { |m| m["id"] == "gpt-6.3-astra" && m["route"] == "chatgpt" && m["source"] == "live" }
      refute models.any? { |m| m["id"] == "gpt-5.4-mini" && m["route"] == "chatgpt" }, "chatgpt must not claim models absent from codex/models"
      refute models.any? { |m| m["id"] == "gpt-hidden" && m["route"] == "chatgpt" }
      refute models.any? { |m| m["id"] == "gpt-no-api" && m["route"] == "chatgpt" }
      assert models.any? { |m| m["id"] == "gpt-5.4-mini" && m["route"] == "openai" && m["source"] == "live" }

      resolver = ModelRouteResolver.new(settings, env: env)
      astra_route = resolver.resolve!(harness: "codex", model_id: "gpt-6.3-astra", compartment: "lab", template: "default")
      mini_route = resolver.resolve!(harness: "codex", model_id: "gpt-5.4-mini", compartment: "lab", template: "default")
      assert_equal "chatgpt", astra_route["route_name"]
      assert_equal "openai", mini_route["route_name"]
    end
  end

  test "preserves last-known-good discovered models when upstream refresh transiently fails after TTL expiry" do
    fail_refresh = false
    upstream = start_stub_server do |path, _req_headers|
      case path
      when "/baseten/v1/models"
        if fail_refresh
          [503, JSON.generate({"error" => "upstream_unavailable"})]
        else
          [200, JSON.generate({"data" => [{"id" => "deepseek-ai/DeepSeek-V4-StaleOk"}]})]
        end
      else
        [404, "{}"]
      end
    end

    rev = init_discovery_catalog(@catalog_dir, include_models_yml: false)
    @env.merge!(
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_POLICY_REVISION" => rev,
      "BROKER_ROUTE_BASETEN_API_KEY" => "test-baseten-key",
      "BROKER_ROUTE_BASETEN_MODELS_URL" => "#{upstream}/baseten/v1/models"
    )
    configure

    get "/v1/models/discover", headers: headers
    assert_response :ok
    assert_includes response.parsed_body.fetch("models").map { |m| m["id"] }, "deepseek-ai/DeepSeek-V4-StaleOk"

    fail_refresh = true
    travel 6.minutes do
      get "/v1/models/discover", headers: headers
      assert_response :ok
      assert_includes response.parsed_body.fetch("models").map { |m| m["id"] }, "deepseek-ai/DeepSeek-V4-StaleOk"
    end
  end

  test "SWARM-003: api_key route whose live /v1/models fails does not fall back to models.dev" do
    failing_openai_url = start_stub_server do |_path, _headers|
      [400, JSON.generate({"error" => {"message" => "invalid api key"}})]
    end

    models_dev = ModelsDevCatalog.new(data: {
      "openai" => {"models" => {"gpt-5.4-mini" => {"family" => "gpt-5"}, "gpt-6.3-astra" => {"family" => "gpt-6"}}}
    })

    Dir.mktmpdir do |dir|
      FileUtils.mkdir_p(File.join(dir, "templates"))
      File.write(File.join(dir, "routes.yml"), <<~YAML)
        openai:
          provider: openai
          inference_provider: openai
          auth_mode: api_key
          priority: 20
          allowed_harnesses: [pi, codex]
          inference_policies: [unrestricted]
      YAML
      File.write(File.join(dir, "templates/default.yml"), <<~YAML)
        name: default
        scope: reusable
        inference_policy: unrestricted
        harnesses: [pi, codex]
        model: gpt-6.3-astra
        model_set: ["*"]
      YAML
      File.write(File.join(dir, "projects.yml"), <<~YAML)
        default_template: default
        projects:
          - name: scratch
            compartment: lab
            inference_policy: unrestricted
            repositories: []
            default_template: default
      YAML

      env = @env.merge(
        "BROKER_CATALOG_PATH" => dir,
        "BROKER_CATALOG_REVISION" => "local",
        "BROKER_ROUTE_OPENAI_API_KEY" => "not-a-valid-key",
        "BROKER_ROUTE_OPENAI_MODELS_URL" => failing_openai_url
      )
      settings = BrokerSettings.new(env)
      result = ModelDiscovery.new(settings, env: env, models_dev: models_dev).discover(compartment: "lab")
      openai_models = result["models"].select { |m| m["route"] == "openai" }
      assert_empty openai_models, "expected failed api_key route not to advertise models.dev fallback, got #{openai_models.inspect}"
    end
  end

  test "SWARM-002: route allowed_models globs filter out unsupported models from discovery" do
    models_dev = ModelsDevCatalog.new(data: {
      "google" => {
        "models" => {
          "gemini-4-neon" => {"family" => "gemini-4"},
          "gemini-4-hydrogen" => {"family" => "gemini-4"},
          "gemini-3.8-flash" => {"family" => "gemini-3"}
        }
      },
      "anthropic" => {
        "models" => {
          "claude-opus-5-5" => {"family" => "claude-opus"},
          "claude-sonnet-5-5" => {"family" => "claude-sonnet"},
          "claude-haiku-5-5" => {"family" => "claude-haiku"}
        }
      }
    })

    Dir.mktmpdir do |dir|
      FileUtils.mkdir_p(File.join(dir, "templates"))
      File.write(File.join(dir, "routes.yml"), <<~YAML)
        agy:
          provider: agy
          inference_provider: google
          models_providers: [google, anthropic]
          allowed_models: ["gemini-4-*", "claude-opus-*", "claude-sonnet-*"]
          auth_mode: host_auth
          priority: 10
          allowed_harnesses: [agy]
          inference_policies: [unrestricted]
      YAML
      File.write(File.join(dir, "templates/default.yml"), <<~YAML)
        name: default
        scope: reusable
        inference_policy: unrestricted
        harnesses: [agy]
        model: gemini-4-neon
        model_set: ["*"]
      YAML
      File.write(File.join(dir, "projects.yml"), <<~YAML)
        default_template: default
        projects:
          - name: scratch
            compartment: lab
            inference_policy: unrestricted
            repositories: []
            default_template: default
      YAML

      env = @env.merge("BROKER_CATALOG_PATH" => dir, "BROKER_CATALOG_REVISION" => "local")
      settings = BrokerSettings.new(env)
      result = ModelDiscovery.new(settings, env: env, models_dev: models_dev).discover(compartment: "lab")
      agy_ids = result["models"].select { |m| m["route"] == "agy" }.map { |m| m["id"] }.sort
      assert_equal %w[claude-opus-5-5 claude-sonnet-5-5 gemini-4-hydrogen gemini-4-neon], agy_ids
    end
  end

  test "discovers per-model thinking_levels from codex supported_reasoning_levels and structured models.dev reasoning_options" do
    codex_headers = nil
    codex_url = start_stub_server do |_path, req_headers|
      codex_headers = req_headers
      [200, JSON.generate(models: [
        {
          slug: "gpt-6.3-astra",
          visibility: "list",
          supported_in_api: true,
          supported_reasoning_levels: [
            {effort: "low", description: "Fast"},
            {effort: "medium", description: "Balanced"},
            {effort: "high", description: "Deep"},
            {effort: "xhigh", description: "Extra high"},
            {effort: "max", description: "Maximum"},
            {effort: "ultra", description: "Ultra"},
            {effort: "persistent", description: "Keep working"}
          ]
        }
      ])]
    end

    models_dev = ModelsDevCatalog.new(data: {
      "openai" => {
        "models" => {
          "gpt-6.3-astra" => {
            "family" => "gpt-astra",
            "reasoning" => true,
            "reasoning_options" => [
              {"type" => "effort", "values" => %w[low medium high xhigh max]}
            ]
          }
        }
      },
      "anthropic" => {
        "models" => {
          "claude-opus-5-5" => {
            "family" => "claude-opus",
            "reasoning" => true,
            "reasoning_options" => [
              {"type" => "toggle"},
              {"type" => "effort", "values" => %w[low medium high xhigh max]}
            ]
          }
        }
      },
      "google" => {
        "models" => {
          "gemini-3.8-flash" => {
            "family" => "gemini-3",
            "reasoning" => true,
            "reasoning_options" => [
              {"type" => "effort", "values" => %w[low medium high]}
            ]
          }
        }
      }
    })

    Dir.mktmpdir do |dir|
      FileUtils.mkdir_p(File.join(dir, "templates"))
      File.write(File.join(dir, "routes.yml"), <<~YAML)
        chatgpt:
          provider: openai
          inference_provider: openai
          auth_mode: oauth_egress
          priority: 10
          allowed_harnesses: [codex, pi]
          inference_policies: [unrestricted]
        claude-code:
          provider: claude-code
          inference_provider: anthropic
          auth_mode: oauth_egress
          priority: 10
          allowed_harnesses: [claude, pi]
          inference_policies: [unrestricted]
        agy:
          provider: agy
          inference_provider: google
          models_providers: [google]
          auth_mode: host_auth
          priority: 10
          allowed_harnesses: [agy]
          inference_policies: [unrestricted]
      YAML
      File.write(File.join(dir, "templates/default.yml"), <<~YAML)
        name: default
        scope: reusable
        inference_policy: unrestricted
        harnesses: [codex, claude, agy, pi]
        model: gpt-6.3-astra
        model_set: ["*"]
      YAML
      File.write(File.join(dir, "projects.yml"), <<~YAML)
        default_template: default
        projects:
          - name: scratch
            compartment: lab
            inference_policy: unrestricted
            repositories: []
            default_template: default
      YAML

      jwt_header = Base64.urlsafe_encode64(JSON.generate(alg: "RS256", typ: "JWT"), padding: false)
      jwt_claims = Base64.urlsafe_encode64(
        JSON.generate(sub: "discovery-user", "https://api.openai.com/auth" => {"chatgpt_account_id" => "acct_discovery_99"}),
        padding: false
      )
      codex_jwt = "#{jwt_header}.#{jwt_claims}.sig"

      env = @env.merge(
        "BROKER_CATALOG_PATH" => dir,
        "BROKER_CATALOG_REVISION" => "local",
        "BROKER_ROUTE_CHATGPT_MODELS_URL" => codex_url,
        "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => codex_jwt
      )
      settings = BrokerSettings.new(env)
      result = ModelDiscovery.new(settings, env: env, models_dev: models_dev).discover(compartment: "lab")

      assert_equal "codex_cli_rs", codex_headers["originator"]
      assert_equal ChatgptOauthAuth::CODEX_USER_AGENT, codex_headers["user-agent"]
      assert_equal "acct_discovery_99", codex_headers["chatgpt-account-id"]

      astra = result["models"].find { |m| m["id"] == "gpt-6.3-astra" && m["route"] == "chatgpt" }
      assert astra, "expected gpt-6.3-astra on chatgpt route"
      assert_equal %w[low medium high xhigh max ultra persistent], astra["thinking_levels"]

      opus = result["models"].find { |m| m["id"] == "claude-opus-5-5" && m["route"] == "claude-code" }
      assert opus, "expected claude-opus-5-5 on claude-code route"
      assert_equal %w[low medium high xhigh max], opus["thinking_levels"]

      flash = result["models"].find { |m| m["id"] == "gemini-3.8-flash" && m["route"] == "agy" }
      assert flash, "expected gemini-3.8-flash on agy route"
      assert_equal %w[low medium high], flash["thinking_levels"]
    end
  end

  private

  def start_stub_server(&handler)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    thread = Thread.new do
      loop do
        client = server.accept
        begin
          request_line = client.gets
          next unless request_line

          _method, path, _version = request_line.split(" ", 3)
          req_headers = {}
          while (line = client.gets) && line != "\r\n"
            k, v = line.split(":", 2)
            req_headers[k.downcase] = v.strip if k && v
          end
          status, body = handler.call(path, req_headers)
          client.write("HTTP/1.1 #{status} OK\r\nContent-Type: application/json\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
        ensure
          client.close unless client.closed?
        end
      end
    rescue IOError, Errno::EBADF
      raise unless server.closed?
    end
    @servers << {server: server, thread: thread}
    "http://127.0.0.1:#{port}"
  end

  def init_discovery_catalog(dir, include_models_yml: true)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "routes.yml"), <<~YAML)
      baseten:
        provider: baseten
        billing: api_key
        priority: 12
        inference_policies: [usa-no-train, unrestricted]
        allowed_harnesses: [pi, claude]
      openai-api:
        provider: openai
        billing: api_key
        priority: 15
        inference_policies: [usa-no-train, unrestricted]
        allowed_harnesses: [pi, codex]
      vercel:
        provider: vercel-ai-gateway
        billing: api_key
        priority: 30
        inference_policies: [unrestricted]
      anthropic-api:
        provider: anthropic
        billing: api_key
        priority: 14
        inference_policies: [usa-no-train, unrestricted]
        allowed_harnesses: [pi, claude]
      google-api:
        provider: google-api
        billing: api_key
        priority: 18
        inference_policies: [usa-no-train, unrestricted]
      claude-code:
        provider: claude-code
        billing: subscription
        priority: 10
        inference_policies: [usa-no-train, unrestricted]
        allowed_harnesses: [claude]
      agy:
        provider: agy
        billing: subscription
        priority: 20
        inference_policies: [unrestricted]
        allowed_harnesses: [agy]
      revoked-route:
        provider: openai
        billing: api_key
        priority: 5
        status: revoked
    YAML

    if include_models_yml
      File.write(File.join(dir, "models.yml"), <<~YAML)
        models:
          - id: claude-opus-5-5
            route: vercel
            thinking_levels: [low, medium, high, xhigh, max]
            tags: [anthropic, fallback]
          - id: claude-opus-5-5
            route: claude-code
            harnesses: [claude]
            thinking_levels: [low, medium, high, xhigh, max]
            tags: [anthropic, usa-no-train]
          - id: gemini-4-neon
            route: agy
            harnesses: [agy]
            thinking_levels: [low, medium, high]
            tags: [google, agy]
          - id: revoked-model
            route: revoked-route
      YAML
    end

    File.write(File.join(dir, "templates/default.yml"), <<~YAML)
      name: default
      scope: reusable
      inference_policy: unrestricted
      harness: pi
      model: claude-opus-5-5
      model_set: ["*"]
    YAML

    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: default
      projects:
        - name: scratch
          compartment: lab
          inference_policy: unrestricted
          repositories: []
          default_template: default
    YAML

    git(dir, "init", "-b", "main")
    git(dir, "config", "user.name", "Test")
    git(dir, "config", "user.email", "test@example.com")
    git(dir, "add", ".")
    git(dir, "commit", "-m", "discovery catalog")
    git(dir, "rev-parse", "HEAD").strip
  end

  test "discovers live models from an unauthenticated auth_mode none route and extracts llama-swap reasoning efforts" do
    captured_headers = nil
    upstream = start_stub_server do |path, req_headers|
      if path == "/v1/models"
        captured_headers = req_headers
        [200, JSON.generate({
          "data" => [
            {
              "id" => "unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M",
              "meta" => {
                "llamaswap" => {
                  "aliases" => ["qwen4-35b-a3b"],
                  "reasoning" => {
                    "efforts" => %w[minimal low medium high xhigh]
                  }
                }
              }
            },
            {
              "id" => "metazero/Inkling-2-Mini-pi-adapted-GGUF:UD-Q4_K_XL",
              "meta" => {
                "llamaswap" => {
                  "reasoning" => {
                    "efforts" => %w[low medium high]
                  }
                }
              }
            }
          ]
        })]
      else
        [404, JSON.generate({"error" => "not_found"})]
      end
    end

    FileUtils.mkdir_p(File.join(@catalog_dir, "templates"))
    File.write(File.join(@catalog_dir, "routes.yml"), <<~YAML)
      server-2:
        provider: server-2
        inference_provider: local
        auth_mode: none
        priority: 50
        allowed_harnesses: [pi, claude, codex]
        inference_policies:
          - usa-no-train
          - unrestricted
    YAML
    File.write(File.join(@catalog_dir, "templates/default.yml"), <<~YAML)
      name: default
      scope: reusable
      inference_policy: unrestricted
      harness: pi
      model: unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M
      model_set: ["*"]
    YAML
    File.write(File.join(@catalog_dir, "projects.yml"), <<~YAML)
      default_template: default
      projects:
        - name: scratch
          compartment: lab
          inference_policy: unrestricted
          repositories: []
          default_template: default
    YAML
    git(@catalog_dir, "init", "-b", "main")
    git(@catalog_dir, "config", "user.name", "Test")
    git(@catalog_dir, "config", "user.email", "test@example.com")
    git(@catalog_dir, "add", ".")
    git(@catalog_dir, "commit", "-m", "local inference catalog")
    rev = git(@catalog_dir, "rev-parse", "HEAD").strip

    @env.merge!(
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_POLICY_REVISION" => rev,
      "BROKER_ROUTE_SERVER_2_BASE_URL" => upstream
    )
    configure

    get "/v1/models/discover", headers: headers
    assert_response :ok

    refute_nil captured_headers
    assert_nil captured_headers["authorization"]
    assert_nil captured_headers["x-api-key"]

    models = response.parsed_body.fetch("models")
    qwen = models.find { |m| m["id"] == "unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M" }
    inkling = models.find { |m| m["id"] == "metazero/Inkling-2-Mini-pi-adapted-GGUF:UD-Q4_K_XL" }
    refute_nil qwen
    refute_nil inkling
    assert_equal "server-2", qwen["route"]
    assert_equal "live", qwen["source"]
    assert_equal %w[pi claude codex], qwen["harnesses"]
    assert_equal %w[minimal low medium high xhigh], qwen["thinking_levels"]
    assert_equal %w[low medium high], inkling["thinking_levels"]
  end

  test "rejects OAuth JWTs, Anthropic OAuth tokens, and OAuth JSON bundles on api_key routes during discovery and route listing" do
    jwt_header = Base64.urlsafe_encode64(JSON.generate(alg: "RS256", typ: "JWT"), padding: false)
    jwt_payload = Base64.urlsafe_encode64(JSON.generate(sub: "chatgpt-user", exp: Time.now.to_i + 3600), padding: false)
    oauth_jwt = "#{jwt_header}.#{jwt_payload}.fakesignature"
    anthropic_oauth = "sk-ant-oat01-test-#{SecureRandom.hex(8)}"
    oauth_json = JSON.generate(tokens: {access_token: oauth_jwt, refresh_token: "rt_test"})

    hits = Hash.new(0)
    upstream = start_stub_server do |path, _req_headers|
      hits[path] += 1
      case path
      when "/openai/v1/models"
        [400, JSON.generate(error: {message: "Bad Request"})]
      when "/anthropic/v1/models"
        [401, JSON.generate(error: {message: "Unauthorized"})]
      when "/openai-json/v1/models"
        [400, JSON.generate(error: {message: "Bad Request"})]
      when "/codex/models"
        [200, JSON.generate(models: [{"slug" => "gpt-5.4-codex"}])]
      else
        [404, JSON.generate(error: "not_found")]
      end
    end

    FileUtils.mkdir_p(File.join(@catalog_dir, "templates"))
    File.write(File.join(@catalog_dir, "routes.yml"), <<~YAML)
      openai:
        provider: openai
        billing: api_key
        priority: 10
        allowed_harnesses: [pi, codex]
      openai-json:
        provider: openai
        billing: api_key
        priority: 15
        allowed_harnesses: [pi, codex]
      anthropic-api:
        provider: anthropic
        billing: api_key
        priority: 20
        allowed_harnesses: [pi, claude]
      chatgpt:
        provider: openai
        auth_mode: oauth_egress
        billing: subscription
        priority: 5
        allowed_harnesses: [pi, codex]
    YAML
    File.write(File.join(@catalog_dir, "templates/default.yml"), <<~YAML)
      name: default
      scope: reusable
      inference_policy: unrestricted
      harness: pi
      model: gpt-5.4-codex
      model_set: ["*"]
    YAML
    File.write(File.join(@catalog_dir, "projects.yml"), <<~YAML)
      default_template: default
      projects:
        - name: scratch
          compartment: lab
          inference_policy: unrestricted
          repositories: []
          default_template: default
    YAML
    git(@catalog_dir, "init", "-b", "main")
    git(@catalog_dir, "config", "user.name", "Test")
    git(@catalog_dir, "config", "user.email", "test@example.com")
    git(@catalog_dir, "add", ".")
    git(@catalog_dir, "commit", "-m", "oauth isolation catalog")
    rev = git(@catalog_dir, "rev-parse", "HEAD").strip

    @env.merge!(
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_POLICY_REVISION" => rev,
      "BROKER_ROUTE_OPENAI_API_KEY" => oauth_jwt,
      "BROKER_ROUTE_OPENAI_MODELS_URL" => "#{upstream}/openai/v1/models",
      "BROKER_ROUTE_OPENAI_JSON_API_KEY" => oauth_json,
      "BROKER_ROUTE_OPENAI_JSON_MODELS_URL" => "#{upstream}/openai-json/v1/models",
      "BROKER_ROUTE_ANTHROPIC_API_API_KEY" => anthropic_oauth,
      "BROKER_ROUTE_ANTHROPIC_API_MODELS_URL" => "#{upstream}/anthropic/v1/models",
      "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => oauth_jwt,
      "BROKER_ROUTE_CHATGPT_MODELS_URL" => "#{upstream}/codex/models"
    )
    configure

    get "/v1/models/discover", headers: headers
    assert_response :ok

    assert_equal 0, hits["/openai/v1/models"], "api_key route must not send an OAuth JWT upstream"
    assert_equal 0, hits["/openai-json/v1/models"], "api_key route must not send an OAuth JSON bundle upstream"
    assert_equal 0, hits["/anthropic/v1/models"], "api_key route must not send an sk-ant-oat token upstream"
    assert_equal 1, hits["/codex/models"], "oauth_egress route must continue to use its OAuth JWT"

    get "/v1/routes", headers: headers
    assert_response :ok
    listed_names = response.parsed_body.fetch("routes").map { |r| r["name"] }
    assert_includes listed_names, "chatgpt"
    refute_includes listed_names, "openai"
    refute_includes listed_names, "openai-json"
    refute_includes listed_names, "anthropic-api"
  end

  def git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
