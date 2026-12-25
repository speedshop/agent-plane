require_relative "../support/placements_test_case"

class ModelGatewayBudgetsTest < PlacementsTest
  setup do
    ModelRoute.delete_all
    InferenceCall.delete_all
    HarnessLease.delete_all
    SessionUsage.delete_all

    @catalog_dir = Dir.mktmpdir("ap-broker-budgets-catalog-")
    @host_key_file = Tempfile.create("broker-budgets-host-key")
    @host_key_file.write(SecureRandom.hex(32))
    @host_key_file.flush

    @gateway_token = SecureRandom.hex(32)
    @openai_key = "test-openai-key-#{SecureRandom.hex(12)}"
    @anthropic_key = "test-anthropic-key-#{SecureRandom.hex(12)}"

    @provider.stop
    @provider = LoopbackProvisioner.new do |request|
      claims = payload(request.body.fetch("lease"))
      ["200 OK", JSON.generate(harness_id: claims.fetch("sub"), status: "running")]
    end
  end

  teardown do
    ModelRoute.delete_all
    InferenceCall.delete_all
    HarnessLease.delete_all
    SessionUsage.delete_all
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
    if @host_key_file
      @host_key_file.close
      File.unlink(@host_key_file.path) if File.exist?(@host_key_file.path)
    end
  end

  test "enforces per-session token budget and reports cumulative usage and cost to dispatcher" do
    content = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\r\n\r\n" \
      "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":600,\"completion_tokens\":500,\"prompt_tokens_details\":{\"cached_tokens\":100}}}\n\ndata: [DONE]\n\n"

    reported = Queue.new
    with_stub_dispatcher(reported) do |dispatcher_url|
      with_stub_upstream(content, expected_path: "/v1/chat/completions") do |base_url|
        configure_catalog(
          base_url: base_url,
          template_budgets_yaml: <<~YAML,
            budgets:
              max_tokens: 1000
              max_cost_usd: 5.00
          YAML
          extra_env: {
            "BROKER_DISPATCHER_URL" => dispatcher_url,
            "BROKER_ROUTE_OPENAI_API_API_KEY" => @openai_key
          }
        )

        lease = launch_harness(harness: "pi", interface: "rpc", model_id: "gpt-5")
        assert_equal 1000, lease.token_budget
        assert_equal 5_000_000, lease.spend_budget_usd_micros

        ticket = exchange_ticket(lease, route: "chat/completions", model: "gpt-5")
        invoke_stream(ticket, route: "chat/completions", model: "gpt-5")
        assert_response :ok

        call = InferenceCall.sole
        assert_equal [600, 500, 100, "completed"], call.values_at(:input_tokens, :output_tokens, :cache_read_tokens, :outcome)
        # VENDOR: OpenAI prompt_tokens (600) includes cached_tokens (100): 500*2.5 + 100*0.25 + 500*10 = 6275 micros.
        assert_equal 6275, call.cost_usd_micros

        report = reported.pop(true)
        assert_equal "/v1/sessions/#{lease.session_id}/usage", report[:path]
        assert_equal "Bearer #{@env["BROKER_DISPATCHER_TOKEN"]}", report[:authorization]
        assert_equal(
          {
            "input_tokens" => 600,
            "output_tokens" => 500,
            "cache_read_tokens" => 100,
            "cost_usd_micros" => call.cost_usd_micros,
            "request_count" => 1
          },
          report[:body]
        )

        get "/v1/sessions/#{lease.session_id}/usage"
        assert_response :unauthorized

        get "/v1/sessions/#{lease.session_id}/usage",
          headers: {"Authorization" => "Bearer #{@env["BROKER_DISPATCHER_TOKEN"]}"}
        assert_response :ok
        body = response.parsed_body
        assert_equal lease.session_id, body["session_id"]
        assert_equal 1, body["request_count"]
        assert_equal 600, body["input_tokens"]
        assert_equal 500, body["output_tokens"]
        assert_equal 100, body["cache_read_tokens"]
        assert_equal 1100, body["total_tokens"]
        assert_equal call.cost_usd_micros, body["cost_usd_micros"]
        assert_equal 1000, body.dig("limits", "token_budget")
        assert_equal 5_000_000, body.dig("limits", "spend_budget_usd_micros")

        get "/v1/sessions/#{lease.session_id}/inference_calls"
        assert_response :unauthorized

        get "/v1/sessions/#{lease.session_id}/inference_calls",
          headers: {"Authorization" => "Bearer #{@env["BROKER_DISPATCHER_TOKEN"]}"}
        assert_response :ok
        calls_body = response.parsed_body
        assert_equal lease.session_id, calls_body["session_id"]
        assert_equal 1, calls_body["calls"].size
        first_call = calls_body["calls"].first
        assert_equal 1, first_call["number"]
        assert_equal "chat/completions", first_call["route"]
        assert_equal "gpt-5", first_call["model_id"]
        assert_equal 600, first_call["input_tokens"]
        assert_equal 500, first_call["output_tokens"]
        assert_equal 100, first_call["cache_read_tokens"]
        assert_equal true, first_call["input_includes_cache_read"]
        assert_equal 6275, first_call["cost_usd_micros"]
        assert_equal "completed", first_call["outcome"]
        assert first_call["finished_at"].present?

        get "/v1/sessions/#{lease.session_id}/inference_calls?after_number=1",
          headers: {"Authorization" => "Bearer #{@env["BROKER_DISPATCHER_TOKEN"]}"}
        assert_response :ok
        assert_equal [], response.parsed_body["calls"]

        get "/v1/sessions/#{lease.session_id}/inference_calls?after_number=bad",
          headers: {"Authorization" => "Bearer #{@env["BROKER_DISPATCHER_TOKEN"]}"}
        assert_response :bad_request

        post_exchange(lease, route: "chat/completions", model: "gpt-5")
        assert_response 429
        assert_equal "session_budget_exhausted", response.parsed_body["error"]
        assert_equal "token_budget_exceeded", response.parsed_body["reason"]
        assert_equal 1100, response.parsed_body.dig("usage", "total_tokens")
        assert_equal 1000, response.parsed_body.dig("limits", "token_budget")
      end
    end
  end

  test "enforces per-session dollar spend budget from model pricing on both exchange and consume" do
    content = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\r\n\r\n" \
      "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":1000}}\n\ndata: [DONE]\n\n"

    with_stub_upstream(content, expected_path: "/v1/chat/completions") do |base_url|
      configure_catalog(
        base_url: base_url,
        models_yaml: <<~YAML,
          models:
            - id: gpt-5
              route: openai-api
              harnesses: [pi]
              pricing:
                input_per_1m_usd: 10.0
                output_per_1m_usd: 20.0
        YAML
        extra_env: {
          "BROKER_SESSION_SPEND_BUDGET_USD" => "0.02",
          "BROKER_ROUTE_OPENAI_API_API_KEY" => @openai_key
        }
      )

      lease = launch_harness(harness: "pi", interface: "rpc", model_id: "gpt-5")
      assert_equal 20_000, lease.spend_budget_usd_micros

      ticket_one = exchange_ticket(lease, route: "chat/completions", model: "gpt-5")
      ticket_two = exchange_ticket(lease, route: "chat/completions", model: "gpt-5")

      invoke_stream(ticket_one, route: "chat/completions", model: "gpt-5")
      assert_response :ok
      assert_equal 30_000, InferenceCall.find_by!(number: 1).cost_usd_micros
      assert_equal 30_000, SessionUsage.find_by!(session_id: lease.session_id).cost_usd_micros

      invoke_stream(ticket_two, route: "chat/completions", model: "gpt-5")
      assert_response 429
      assert_equal "session_budget_exhausted", response.parsed_body["error"]
      assert_equal "spend_budget_exceeded", response.parsed_body["reason"]
      assert_equal 30_000, response.parsed_body.dig("usage", "cost_usd_micros")
      assert_equal 20_000, response.parsed_body.dig("limits", "spend_budget_usd_micros")

      post_exchange(lease, route: "chat/completions", model: "gpt-5")
      assert_response 429
      assert_equal "session_budget_exhausted", response.parsed_body["error"]
      assert_equal "spend_budget_exceeded", response.parsed_body["reason"]
    end
  end

  test "extracts Anthropic cache_read_input_tokens and enforces spend budget across messages route" do
    anthropic_stream = [
      "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"usage\":{\"input_tokens\":1000,\"cache_read_input_tokens\":500}}}\n\n",
      "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n",
      "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":200}}\n\n",
      "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
    ].join

    with_stub_upstream(anthropic_stream, expected_path: "/v1/messages") do |base_url|
      configure_catalog(
        base_url: base_url,
        default_harness: "claude",
        default_model: "claude-sonnet-4-6",
        routes_yaml: <<~YAML,
          anthropic-api:
            provider: anthropic
            billing: api_key
            priority: 10
            base_url: #{base_url}
            inference_policies: [unrestricted]
            allowed_harnesses: [claude]
        YAML
        models_yaml: <<~YAML,
          models:
            - id: claude-sonnet-4-6
              route: anthropic-api
              harnesses: [claude]
        YAML
        extra_env: {
          "BROKER_SESSION_SPEND_BUDGET_USD_MICROS" => "5000",
          "BROKER_ROUTE_ANTHROPIC_API_API_KEY" => @anthropic_key
        }
      )

      lease = launch_harness(harness: "claude", interface: "stream-json", model_id: "claude-sonnet-4-6")
      ticket = exchange_ticket(lease, route: "messages", model: "claude-sonnet-4-6")
      invoke_stream(ticket, route: "messages", model: "claude-sonnet-4-6")
      assert_response :ok

      usage = SessionUsage.find_by!(session_id: lease.session_id)
      assert_equal [1000, 200, 500, 1200], [usage.input_tokens, usage.output_tokens, usage.cache_read_tokens, usage.total_tokens]
      assert_equal 6150, usage.cost_usd_micros

      post_exchange(lease, route: "messages", model: "claude-sonnet-4-6")
      assert_response 429
      assert_equal "spend_budget_exceeded", response.parsed_body["reason"]
    end
  end

  test "extracts Anthropic cache_creation_input_tokens and prices claude-haiku-5-5 accurately" do
    anthropic_stream = [
      "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_2\",\"usage\":{\"input_tokens\":1000,\"cache_read_input_tokens\":2000,\"cache_creation_input_tokens\":4000}}}\n\n",
      "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n",
      "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":1000}}\n\n",
      "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
    ].join

    with_stub_upstream(anthropic_stream, expected_path: "/v1/messages") do |base_url|
      configure_catalog(
        base_url: base_url,
        default_harness: "claude",
        default_model: "claude-haiku-5-5",
        routes_yaml: <<~YAML,
          anthropic-api:
            provider: anthropic
            billing: api_key
            priority: 10
            base_url: #{base_url}
            inference_policies: [unrestricted]
            allowed_harnesses: [claude]
        YAML
        models_yaml: <<~YAML,
          models:
            - id: claude-haiku-5-5
              route: anthropic-api
              harnesses: [claude]
        YAML
        extra_env: {
          "BROKER_ROUTE_ANTHROPIC_API_API_KEY" => @anthropic_key
        }
      )

      lease = launch_harness(harness: "claude", interface: "stream-json", model_id: "claude-haiku-5-5")
      ticket = exchange_ticket(lease, route: "messages", model: "claude-haiku-5-5")
      invoke_stream(ticket, route: "messages", model: "claude-haiku-5-5")
      assert_response :ok

      call = InferenceCall.sole
      assert_equal [1000, 1000, 2000, 4000], [call.input_tokens, call.output_tokens, call.cache_read_tokens, call.cache_creation_tokens]
      # claude-haiku-5-5: 1000*0.10 + 1000*0.50 + 2000*0.01 + 4000*0.125 = 100 + 500 + 20 + 500 = 1120 micros
      assert_equal 1120, call.cost_usd_micros

      get "/v1/sessions/#{lease.session_id}/inference_calls",
        headers: {"Authorization" => "Bearer #{@env["BROKER_DISPATCHER_TOKEN"]}"}
      assert_response :ok
      first_call = response.parsed_body["calls"].first
      assert_equal 4000, first_call["cache_creation_tokens"]
      assert_equal 1120, first_call["cost_usd_micros"]
    end
  end

  test "prices gpt-6.3-astra with current rates and 2x long-context tier above 272k tokens" do
    short_stream = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n" \
      "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10000,\"completion_tokens\":1000,\"prompt_tokens_details\":{\"cached_tokens\":8000}}}\n\ndata: [DONE]\n\n"
    long_stream = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n" \
      "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":300000,\"completion_tokens\":1000,\"prompt_tokens_details\":{\"cached_tokens\":200000}}}\n\ndata: [DONE]\n\n"

    with_stub_upstream(short_stream, expected_path: "/v1/chat/completions") do |base_url|
      configure_catalog(
        base_url: base_url,
        default_harness: "pi",
        default_model: "gpt-6.3-astra",
        extra_env: {
          "BROKER_ROUTE_OPENAI_API_API_KEY" => @openai_key
        }
      )

      lease = launch_harness(harness: "pi", interface: "rpc", model_id: "gpt-6.3-astra")
      ticket = exchange_ticket(lease, route: "chat/completions", model: "gpt-6.3-astra")
      invoke_stream(ticket, route: "chat/completions", model: "gpt-6.3-astra")
      assert_response :ok

      # Base tier: uncached 2000*8 + cached 8000*0.4 + output 1000*40 = 16_000 + 3_200 + 40_000 = 59_200 micros
      assert_equal 59_200, InferenceCall.sole.cost_usd_micros
    end

    InferenceCall.delete_all
    SessionUsage.delete_all
    HarnessLease.delete_all

    with_stub_upstream(long_stream, expected_path: "/v1/chat/completions") do |base_url|
      configure_catalog(
        base_url: base_url,
        default_harness: "pi",
        default_model: "gpt-6.3-astra",
        extra_env: {
          "BROKER_ROUTE_OPENAI_API_API_KEY" => @openai_key
        }
      )

      lease = launch_harness(harness: "pi", interface: "rpc", model_id: "gpt-6.3-astra")
      ticket = exchange_ticket(lease, route: "chat/completions", model: "gpt-6.3-astra")
      invoke_stream(ticket, route: "chat/completions", model: "gpt-6.3-astra")
      assert_response :ok

      # >272k tier (2x): (uncached 100_000*8 + cached 200_000*0.4 + output 1_000*40) * 2 = (800_000 + 80_000 + 40_000) * 2 = 1_840_000 micros
      assert_equal 1_840_000, InferenceCall.sole.cost_usd_micros
    end
  end

  private

  def configure_catalog(base_url:, default_harness: "pi", default_model: "gpt-5", routes_yaml: nil, models_yaml: nil, template_budgets_yaml: "", extra_env: {})
    FileUtils.rm_rf(@catalog_dir)
    FileUtils.mkdir_p(File.join(@catalog_dir, "templates"))

    File.write(File.join(@catalog_dir, "routes.yml"), routes_yaml || <<~YAML)
      openai-api:
        provider: openai
        billing: api_key
        priority: 10
        base_url: #{base_url}
        inference_policies: [unrestricted]
        allowed_harnesses: [pi, codex]
    YAML

    File.write(File.join(@catalog_dir, "models.yml"), models_yaml || <<~YAML)
      models:
        - id: #{default_model}
          route: openai-api
          harnesses: [#{default_harness}]
    YAML

    File.write(File.join(@catalog_dir, "projects.yml"), <<~YAML)
      default_template: default
      project_rules:
        - owner: acme
          compartment: acme
          inference_policy: unrestricted
          default_template: default
      projects: []
    YAML

    indented_budgets = template_budgets_yaml.lines.map { |l| "  #{l}" }.join
    File.write(File.join(@catalog_dir, "templates", "default.yml"), <<~YAML)
      name: default
      scope: reusable
      harnesses: [#{default_harness}]
      inference:
        policy: unrestricted
        default:
          model: #{default_model}
        models: [#{default_model}]
      #{indented_budgets}
    YAML

    @env.merge!(
      "BROKER_PROVISIONER_URL" => @provider.origin,
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_POLICY_REVISION" => "rev-budget-1",
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_SESSION_REQUEST_LIMIT" => "10"
    ).merge!(extra_env)
    configure
  end

  def launch_harness(harness:, interface:, model_id:)
    now = Time.now.to_i
    claims = {
      "aud" => @env.fetch("BROKER_ID"),
      "project" => "acme/app",
      "compartment" => "acme",
      "repository" => "acme/app",
      "policy_revision" => "rev-budget-1",
      "session_id" => SecureRandom.hex(16),
      "harness" => harness,
      "interface" => interface,
      "model_id" => model_id,
      "sandbox_id" => nil,
      "resume_from" => nil,
      "lease_seconds" => 300,
      "jti" => SecureRandom.hex(16),
      "iat" => now - 1,
      "exp" => now + 60
    }
    token = CompactJws.sign(claims, @operator, type: "ap-host+jwt")
    post "/v1/harnesses", params: {launch: token},
      headers: {"Authorization" => "Bearer #{@env["BROKER_DISPATCHER_TOKEN"]}"}, as: :json
    assert_response :ok
    HarnessLease.find_by!(harness_id: response.parsed_body.fetch("harness_id"))
  end

  def post_exchange(lease, route:, model:)
    now = Time.now.to_i
    nonce = SecureRandom.hex(16)
    message = ["ap-model-request-v1", lease.harness_id, route, model, now.to_s, nonce].join("\n")
    sig = OpenSSL::HMAC.hexdigest("SHA256", lease.token(BrokerSettings.current, "model"), message)
    post "/v1/inference/exchange",
      params: {harness_id: lease.harness_id, route: route, model: model, proof: "v1.#{now}.#{nonce}.#{sig}"},
      headers: {"Authorization" => "Bearer #{@gateway_token}"},
      as: :json
  end

  def exchange_ticket(lease, route:, model:)
    post_exchange(lease, route: route, model: model)
    assert_response :ok
    response.parsed_body.fetch("ticket")
  end

  def invoke_stream(ticket, route:, model:)
    body = if route == "responses"
      {model: model, stream: true, input: "hello"}
    else
      {model: model, stream: true, messages: [{role: "user", content: "hello"}]}
    end
    post "/v1/inference/#{route}",
      params: body,
      headers: {"Authorization" => "Bearer #{@gateway_token}", "X-Agent-Plane-Ticket" => ticket},
      as: :json
  end

  def with_stub_upstream(sse_body, expected_path:)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    thread = Thread.new do
      loop do
        client = server.accept
        begin
          head = client.gets("\r\n\r\n")
          next unless head
          len = head[/content-length:\s*(\d+)/i, 1].to_i
          client.read(len) if len > 0
          client.write(
            "HTTP/1.1 200 OK\r\n" \
            "Content-Type: text/event-stream\r\n" \
            "Content-Length: #{sse_body.bytesize}\r\n" \
            "Connection: close\r\n\r\n" \
            "#{sse_body}"
          )
        ensure
          client.close
        end
      end
    rescue IOError, Errno::EBADF
      nil
    end
    yield "http://127.0.0.1:#{port}"
  ensure
    server&.close
    thread&.join(1)
  end

  def with_stub_dispatcher(reported)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    thread = Thread.new do
      loop do
        client = server.accept
        begin
          head = client.gets("\r\n\r\n")
          next unless head
          req_line = head.lines.first.to_s.strip
          path = req_line.split(" ")[1]
          auth = head[/authorization:\s*([^\r\n]+)/i, 1]
          len = head[/content-length:\s*(\d+)/i, 1].to_i
          raw_body = len > 0 ? client.read(len) : "{}"
          reported << {path: path, authorization: auth, body: JSON.parse(raw_body)}
          resp = JSON.generate({ok: true})
          client.write(
            "HTTP/1.1 200 OK\r\n" \
            "Content-Type: application/json\r\n" \
            "Content-Length: #{resp.bytesize}\r\n" \
            "Connection: close\r\n\r\n" \
            "#{resp}"
          )
        ensure
          client.close
        end
      end
    rescue IOError, Errno::EBADF
      nil
    end
    yield "http://127.0.0.1:#{port}"
  ensure
    server&.close
    thread&.join(1)
  end
end
