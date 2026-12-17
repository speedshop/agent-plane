require_relative "../support/placements_test_case"
require "open3"
require "uri"

class GoogleVertexRouteTest < PlacementsTest
  VERTEX_BASE_PATH = "/v1beta1/projects/test-project/locations/global/endpoints/openapi"
  VERTEX_CHAT_PATH = "#{VERTEX_BASE_PATH}/chat/completions"

  setup do
    ModelRoute.delete_all
    InferenceCall.delete_all
    HarnessLease.delete_all
    GoogleVertexAuth.clear_cache!

    @catalog_dir = Dir.mktmpdir("ap-broker-vertex-catalog-")
    @host_key_file = Tempfile.create("broker-vertex-host-key")
    @host_key_file.write(SecureRandom.hex(32))
    @host_key_file.flush

    @gateway_token = SecureRandom.hex(32)
    @client_id = "test-vertex-client-#{SecureRandom.hex(6)}.apps.example.test"
    @client_secret = "test-vertex-secret-#{SecureRandom.hex(12)}"
    @refresh_token = "test-vertex-refresh-#{SecureRandom.hex(12)}"
    @adc_json = JSON.generate(
      type: "authorized_user",
      client_id: @client_id,
      client_secret: @client_secret,
      refresh_token: @refresh_token
    )

    @provider.stop
    @provider = LoopbackProvisioner.new do |request|
      claims = payload(request.body.fetch("lease"))
      ["200 OK", JSON.generate(harness_id: claims.fetch("sub"), status: "running")]
    end
  end

  teardown do
    GoogleVertexAuth.clear_cache!
    ModelRoute.delete_all
    InferenceCall.delete_all
    HarnessLease.delete_all
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
    if @host_key_file
      @host_key_file.close
      File.unlink(@host_key_file.path) if File.exist?(@host_key_file.path)
    end
  end

  test "exchanges authorized_user ADC for cached OAuth2 token, prefixes google/ model, and streams Vertex chat/completions" do
    token_1 = "test-vertex-access-1-#{SecureRandom.hex(12)}"
    token_2 = "test-vertex-access-2-#{SecureRandom.hex(12)}"
    oauth_requests = []

    content = "data: {\"choices\":[{\"delta\":{\"content\":\"vertex ok\"}}]}\n\n" \
      "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":13}}\n\ndata: [DONE]\n\n"

    with_stub_oauth_server(tokens: [{access_token: token_1, expires_in: 600}, {access_token: token_2, expires_in: 600}], requests: oauth_requests) do |token_url|
      with_stub_vertex_upstream(
        responses: [
          {expected_path: VERTEX_CHAT_PATH, expected_auth: "Bearer #{token_1}", content: content},
          {expected_path: VERTEX_CHAT_PATH, expected_auth: "Bearer #{token_1}", content: content},
          {expected_path: VERTEX_CHAT_PATH, expected_auth: "Bearer #{token_2}", content: content}
        ]
      ) do |origin, captured|
        vertex_base_url = "#{origin}#{VERTEX_BASE_PATH}"

        configure_vertex_catalog(
          default_model: "gemini-4-neon",
          models_yaml: <<~YAML,
            models:
              - id: gemini-4-neon
                route: google-vertex
                harnesses: [pi, codex]
          YAML
          extra_env: {
            "BROKER_ROUTE_GOOGLE_VERTEX_API_KEY" => @adc_json,
            "BROKER_ROUTE_GOOGLE_VERTEX_BASE_URL" => vertex_base_url,
            "GOOGLE_OAUTH_TOKEN_URL" => token_url
          }
        )

        # Resolve endpoint returns normalized URL, google/ prefixed model, and exchanged Bearer token
        post "/v1/inference/resolve",
          params: JSON.generate(harness: "pi", model_id: "gemini-4-neon", inference_policy: "zero_data_retention", compartment: "acme"),
          headers: headers(@gateway_token)
        assert_response :ok
        resolved = response.parsed_body
        assert_equal "google-vertex", resolved["route_name"]
        assert_equal "google-vertex", resolved["provider"]
        assert_equal "#{origin}#{VERTEX_CHAT_PATH}", resolved["upstream_url"]
        assert_equal "google/gemini-4-neon", resolved["upstream_model"]
        assert_equal true, resolved["credential_configured"]
        refute resolved.key?("auth_header")
        refute_includes response.body, token_1

        lease = launch_harness(
          project: "acme/app",
          compartment: "acme",
          repository: "acme/app",
          harness: "pi",
          interface: "rpc",
          model_id: "gemini-4-neon",
          lease_seconds: 900
        )

        # First streaming request uses cached token_1
        ticket_1 = exchange_ticket(lease, route: "chat/completions", model: "gemini-4-neon")
        invoke_stream(ticket_1, route: "chat/completions", model: "gemini-4-neon")
        assert_response :ok
        assert_equal content, response.body

        # Second streaming request within TTL reuses cached token_1 without hitting OAuth2 server again
        ticket_2 = exchange_ticket(lease, route: "chat/completions", model: "gemini-4-neon")
        invoke_stream(ticket_2, route: "chat/completions", model: "gemini-4-neon")
        assert_response :ok
        assert_equal 1, oauth_requests.size

        # Traveling past expires_in - 120s (480s) triggers refresh to token_2
        travel 485.seconds
        ticket_3 = exchange_ticket(lease, route: "chat/completions", model: "gemini-4-neon")
        invoke_stream(ticket_3, route: "chat/completions", model: "gemini-4-neon")
        assert_response :ok
        assert_equal 2, oauth_requests.size

        # Verify OAuth2 form payload
        oauth_form = oauth_requests.first
        assert_equal "refresh_token", oauth_form["grant_type"]
        assert_equal @client_id, oauth_form["client_id"]
        assert_equal @client_secret, oauth_form["client_secret"]
        assert_equal @refresh_token, oauth_form["refresh_token"]

        # Verify upstream payloads had google/ model prefix and usage tracking
        assert_equal 3, captured.size
        captured.each do |payload|
          assert_equal "google/gemini-4-neon", payload.fetch("model")
          assert_equal({"include_usage" => true}, payload.fetch("stream_options"))
        end

        InferenceCall.find_each do |call|
          assert_equal [11, 13, "completed"], call.values_at(:input_tokens, :output_tokens, :outcome)
          refute_includes call.attributes.to_s, token_1
          refute_includes call.attributes.to_s, token_2
          refute_includes call.attributes.to_s, @refresh_token
          refute_includes call.attributes.to_s, @client_secret
        end
      end
    end
  end

  test "supports direct bearer token via OAUTH_TOKEN, preserves existing slash in model ID, blocks reflected token, and fails closed when base URL is missing" do
    direct_token = "test-vertex-direct-#{SecureRandom.hex(12)}"
    content = "data: {\"choices\":[{\"delta\":{\"content\":\"direct ok\"}}]}\n\ndata: [DONE]\n\n"
    reflected = "data: {\"choices\":[{\"delta\":{\"content\":\"leaked #{direct_token}\"}}]}\n\ndata: [DONE]\n\n"

    with_stub_vertex_upstream(
      responses: [
        {expected_path: VERTEX_CHAT_PATH, expected_auth: "Bearer #{direct_token}", content: content},
        {expected_path: VERTEX_CHAT_PATH, expected_auth: "Bearer #{direct_token}", content: reflected}
      ]
    ) do |origin, captured|
      vertex_base_url = "#{origin}#{VERTEX_BASE_PATH}"

      configure_vertex_catalog(
        default_model: "google/gemini-2.5-pro",
        models_yaml: <<~YAML,
          models:
            - id: google/gemini-2.5-pro
              route: google-vertex
              harnesses: [pi]
        YAML
        extra_env: {
          "BROKER_ROUTE_GOOGLE_VERTEX_OAUTH_TOKEN" => direct_token,
          "BROKER_ROUTE_GOOGLE_VERTEX_BASE_URL" => vertex_base_url
        }
      )

      lease = launch_harness(
        project: "acme/app",
        compartment: "acme",
        repository: "acme/app",
        harness: "pi",
        interface: "rpc",
        model_id: "google/gemini-2.5-pro"
      )

      ticket = exchange_ticket(lease, route: "chat/completions", model: "google/gemini-2.5-pro")
      invoke_stream(ticket, route: "chat/completions", model: "google/gemini-2.5-pro")
      assert_response :ok
      assert_equal "google/gemini-2.5-pro", captured.first.fetch("model")

      # Reflected bearer token in upstream SSE is blocked
      ticket_2 = exchange_ticket(lease, route: "chat/completions", model: "google/gemini-2.5-pro")
      invoke_stream(ticket_2, route: "chat/completions", model: "google/gemini-2.5-pro")
      assert_error 502, "inference_unavailable"
      refute_includes response.body, direct_token

      # Missing base URL fails closed with 403
      @env.delete("BROKER_ROUTE_GOOGLE_VERTEX_BASE_URL")
      configure
      post_exchange(lease, route: "chat/completions", model: "google/gemini-2.5-pro")
      assert_error 403, "inference_not_authorized"
    end
  end

  private

  def configure_vertex_catalog(default_model:, models_yaml:, extra_env: {})
    FileUtils.rm_rf(@catalog_dir)
    @catalog_dir = Dir.mktmpdir("ap-broker-vertex-catalog-")
    FileUtils.mkdir_p(File.join(@catalog_dir, "templates"))
    File.write(File.join(@catalog_dir, "routes.yml"), <<~YAML)
      google-vertex:
        provider: google-vertex
        billing: api_key
        priority: 10
        inference_policies: [zero_data_retention, unrestricted]
        allowed_harnesses: [pi, codex]
    YAML
    File.write(File.join(@catalog_dir, "models.yml"), models_yaml)
    File.write(File.join(@catalog_dir, "templates/default.yml"), <<~YAML)
      name: default
      scope: reusable
      inference_policy: zero_data_retention
      harness: pi
      model: #{default_model}
      model_set: ["*"]
    YAML
    File.write(File.join(@catalog_dir, "projects.yml"), <<~YAML)
      default_template: default
      project_rules:
        - owner: acme
          compartment: acme
          inference_policy: zero_data_retention
          default_template: default
      projects: []
    YAML

    git(@catalog_dir, "init", "-b", "main")
    git(@catalog_dir, "config", "user.name", "Test")
    git(@catalog_dir, "config", "user.email", "test@example.com")
    git(@catalog_dir, "add", ".")
    git(@catalog_dir, "commit", "-m", "vertex inference catalog")
    @rev = git(@catalog_dir, "rev-parse", "HEAD").strip

    @env.reject! { |k, _| k.start_with?("BROKER_ROUTE_", "BROKER_PI_", "BROKER_CLAUDE_", "GOOGLE_OAUTH_") }
    @env.merge!(
      "BROKER_PROVISIONER_URL" => @provider.origin,
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_POLICY_REVISION" => @rev,
      "BROKER_MAX_CPUS" => "4",
      "BROKER_MAX_MEMORY_MIB" => "2048",
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_SESSION_REQUEST_LIMIT" => "10"
    ).merge!(extra_env)
    configure
  end

  def launch_harness(project:, compartment:, repository:, harness:, interface:, model_id:, session_id: SecureRandom.hex(16), lease_seconds: 300)
    now = Time.now.to_i
    claims = {
      "aud" => "lab-broker",
      "jti" => SecureRandom.hex(16),
      "session_id" => session_id,
      "project" => project,
      "compartment" => compartment,
      "repository" => repository,
      "policy_revision" => @rev,
      "harness" => harness,
      "interface" => interface,
      "model_id" => model_id,
      "lease_seconds" => lease_seconds,
      "sandbox_id" => nil,
      "resume_from" => nil,
      "iat" => now,
      "exp" => now + 120
    }
    token = CompactJws.sign(claims, @operator, type: "ap-host+jwt")
    post "/v1/harnesses", params: JSON.generate(launch: token), headers: headers
    assert_response :ok
    HarnessLease.order(:id).last
  end

  def post_exchange(lease, route:, model:)
    now = Time.now.to_i
    nonce = SecureRandom.hex(16)
    message = ["ap-model-request-v1", lease.harness_id, route, model, now.to_s, nonce].join("\n")
    sig = OpenSSL::HMAC.hexdigest("SHA256", lease.token(BrokerSettings.current, "model"), message)
    proof = "v1.#{now}.#{nonce}.#{sig}"

    post "/v1/inference/exchange",
      params: JSON.generate(harness_id: lease.harness_id, route: route, model: model, proof: proof),
      headers: headers(@gateway_token)
  end

  def exchange_ticket(lease, route:, model:)
    post_exchange(lease, route: route, model: model)
    assert_response :ok
    response.parsed_body.fetch("ticket")
  end

  def invoke_stream(ticket, route:, model:)
    post "/v1/inference/#{route}",
      params: JSON.generate(model: model, stream: true, messages: []),
      headers: headers(@gateway_token).merge("X-Agent-Plane-Ticket" => ticket)
  end

  def with_stub_oauth_server(tokens:, requests:)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.local_address.ip_port
    idx = 0
    thread = Thread.new do
      loop do
        socket = server.accept
        begin
          head = +""
          while (line = socket.gets)
            head << line
            break if head.end_with?("\r\n\r\n")
          end
          next unless head.end_with?("\r\n\r\n")
          length = Integer(head[/content-length: (\d+)/i, 1] || "0")
          body = length > 0 ? socket.read(length) : ""
          form = URI.decode_www_form(body).to_h
          requests << form

          entry = tokens[idx] || tokens.last
          idx += 1
          payload = JSON.generate(access_token: entry[:access_token], expires_in: entry[:expires_in], token_type: "Bearer")
          socket.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{payload.bytesize}\r\nConnection: close\r\n\r\n#{payload}")
        ensure
          socket.close
        end
      end
    rescue IOError, Errno::EBADF
      nil
    end

    Timeout.timeout(10) { yield "http://127.0.0.1:#{port}/token" }
  ensure
    thread&.kill
    server&.close
    begin
      thread&.join
    rescue IOError
      nil
    end
  end

  def with_stub_vertex_upstream(responses:)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.local_address.ip_port
    captured = []
    error = nil
    thread = Thread.new do
      responses.each do |spec|
        socket = server.accept
        begin
          head = +""
          while (line = socket.gets)
            head << line
            break if head.end_with?("\r\n\r\n")
          end
          next unless head.end_with?("\r\n\r\n")
          request_line = head.lines.first.to_s.strip
          actual_path = request_line.split(" ")[1]
          raise "wrong path: #{actual_path.inspect} != #{spec[:expected_path].inspect}" unless actual_path == spec[:expected_path]

          actual_auth = head[/^authorization: ([^\r\n]+)/i, 1]
          raise "wrong auth: #{actual_auth.inspect} != #{spec[:expected_auth].inspect}" unless actual_auth == spec[:expected_auth]

          data = JSON.parse(socket.read(Integer(head[/content-length: (\d+)/i, 1])))
          captured << data
          content = spec[:content]
          socket.write("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: #{content.bytesize}\r\nConnection: close\r\n\r\n#{content}")
          raise "upstream socket not closed" unless socket.wait_readable(6) && socket.read(1).nil?
        ensure
          socket.close
        end
      end
    rescue => e
      error = e
    end

    Timeout.timeout(10) { yield "http://127.0.0.1:#{port}", captured }
    thread.join(5)
    raise error if error
  ensure
    thread&.kill
    server&.close
    begin
      thread&.join
    rescue IOError
      nil
    end
  end

  def git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
