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

    # Secrets must never appear in response
    [baseten_key, openai_key, vercel_key, anthropic_key, google_key].each do |secret|
      refute_includes response.body, secret
    end

    # Verify provider-specific upstream auth headers
    assert_equal "Bearer #{baseten_key}", captured_headers["/baseten/v1/models"]["authorization"]
    assert_equal "Bearer #{openai_key}", captured_headers["/openai/v1/models"]["authorization"]
    assert_equal "Bearer #{vercel_key}", captured_headers["/vercel/v1/models"]["authorization"]
    assert_equal anthropic_key, captured_headers["/anthropic/v1/models"]["x-api-key"]
    assert_equal "2023-06-01", captured_headers["/anthropic/v1/models"]["anthropic-version"]
    assert_equal google_key, captured_headers["/google/v1beta/models"]["x-goog-api-key"]

    # Revoked route was never queried
    assert_equal 0, hits["/revoked/v1/models"]

    body = response.parsed_body
    models = body.fetch("models")
    by_id_route = models.index_by { |m| [m["id"], m["route"]] }

    # Live chat models discovered across all 5 providers
    assert by_id_route.key?(["deepseek-ai/DeepSeek-V3", "baseten"])
    assert_equal %w[pi claude], by_id_route[["deepseek-ai/DeepSeek-V3", "baseten"]]["harnesses"]
    assert_equal "live", by_id_route[["deepseek-ai/DeepSeek-V3", "baseten"]]["source"]

    assert by_id_route.key?(["gpt-5.4-live", "openai-api"])
    assert by_id_route.key?(["xai/grok-4-live", "vercel"])
    assert by_id_route.key?(["claude-sonnet-4-6-live", "anthropic-api"])
    assert by_id_route.key?(["gemini-2.5-pro", "google-api"])

    # Enriched with models.yml metadata when ID matches
    vercel_opus = by_id_route[["claude-opus-5-5", "vercel"]]
    assert vercel_opus
    assert_equal "live", vercel_opus["source"]
    assert_equal %w[low medium high xhigh max], vercel_opus["thinking_levels"]
    assert_equal %w[anthropic fallback], vercel_opus["tags"]

    # Fallback entries for non-HTTP routes (claude-code oauth, agy host_auth) preserved
    assert by_id_route.key?(["claude-opus-5-5", "claude-code"])
    assert_equal "catalog", by_id_route[["claude-opus-5-5", "claude-code"]]["source"]
    assert by_id_route.key?(["gemini-4-neon", "agy"])
    assert_equal "catalog", by_id_route[["gemini-4-neon", "agy"]]["source"]

    # Non-chat models and revoked models excluded
    all_ids = models.map { |m| m["id"] }
    %w[
      whisper-1 tts-1-hd dall-e-3 text-embedding-3-small text-embedding-3-large
      omni-moderation-latest babbage-002 davinci-002 decision-models/router-v1
      openai/whisper-1 openai/embedding-3-large embedding-001 text-embedding-004
      imagen-3.0-generate-002 should-never-be-fetched revoked-model
    ].each do |excluded|
      refute_includes all_ids, excluded
    end

    # Second call within TTL hits cache (no additional upstream requests)
    baseten_version = 2
    get "/v1/models/discover", headers: headers
    assert_response :ok
    assert_equal 1, hits["/baseten/v1/models"]
    refute_includes response.parsed_body["models"].map { |m| m["id"] }, "deepseek-ai/DeepSeek-V4"

    # After TTL expires, upstream is re-queried and new model appears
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

  def git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
