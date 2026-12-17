require_relative "../support/placements_test_case"
require "open3"

class DynamicInferenceForwardingTest < PlacementsTest
  setup do
    ModelRoute.delete_all
    InferenceCall.delete_all
    HarnessLease.delete_all

    @catalog_dir = Dir.mktmpdir("ap-broker-dyn-inf-catalog-")
    @host_key_file = Tempfile.create("broker-dyn-inf-host-key")
    @host_key_file.write(SecureRandom.hex(32))
    @host_key_file.flush

    @gateway_token = SecureRandom.hex(32)
    @openai_key = "test-openai-key-#{SecureRandom.hex(12)}"
    @anthropic_key = "test-anthropic-key-#{SecureRandom.hex(12)}"
    @claude_oauth = "test-claude-oauth-#{SecureRandom.hex(12)}"
    @chatgpt_oauth = "test-chatgpt-oauth-#{SecureRandom.hex(12)}"
    @baseten_key = "test-baseten-key-#{SecureRandom.hex(12)}"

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
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
    if @host_key_file
      @host_key_file.close
      File.unlink(@host_key_file.path) if File.exist?(@host_key_file.path)
    end
  end

  test "streams chat/completions through a dynamic OpenAI-compatible route without legacy static upstream env vars" do
    content = "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\r\n\r\n" \
      "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":7}}\n\ndata: [DONE]\n\n"

    with_stub_upstream(content, expected_path: "/v1/chat/completions", expected_headers: {"authorization" => "Bearer #{@openai_key}"}) do |base_url, peer|
      configure_dynamic_catalog(
        default_model: "gpt-5",
        routes_yaml: <<~YAML,
          openai-api:
            provider: openai
            billing: api_key
            priority: 10
            base_url: #{base_url}
            inference_policies: [zero_data_retention, unrestricted]
            allowed_harnesses: [pi, codex]
        YAML
        models_yaml: <<~YAML,
          models:
            - id: gpt-5
              upstream_model: gpt-5-2026-01
              route: openai-api
              harnesses: [pi, codex]
        YAML
        extra_env: {"BROKER_ROUTE_OPENAI_API_API_KEY" => @openai_key}
      )

      assert_empty BrokerSettings.current.inference

      lease = launch_harness(
        project: "acme/app",
        compartment: "acme",
        repository: "acme/app",
        harness: "pi",
        interface: "rpc",
        model_id: "gpt-5"
      )
      assert_nil lease.inference_digest
      assert_equal 5, lease.request_limit

      ticket = exchange_ticket(lease, route: "chat/completions", model: "gpt-5")
      invoke_stream(ticket, route: "chat/completions", model: "gpt-5")
      assert_response :ok
      assert_equal content.gsub("\r\n", "\n"), response.body

      forwarded = peer.value
      assert_equal "gpt-5-2026-01", forwarded.fetch("model")
      assert_equal({"include_usage" => true}, forwarded.fetch("stream_options"))
      assert_equal [5, 7, "completed"], InferenceCall.sole.values_at(:input_tokens, :output_tokens, :outcome)
      refute_includes InferenceCall.sole.attributes.to_s, @openai_key
    end
  end

  test "streams codex responses via dynamic route with env base URL override and blocks reflected secret" do
    reflected = [
      "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"leaked #{@baseten_key}\"}\n\n",
      "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\"}}\n\n"
    ].join

    with_stub_upstream(reflected, expected_path: "/v1/responses", expected_headers: {"authorization" => "Bearer #{@baseten_key}"}) do |base_url, peer|
      configure_dynamic_catalog(
        default_model: "qwen-coder",
        default_harness: "codex",
        template_policy: "zero_data_retention",
        routes_yaml: <<~YAML,
          baseten-zdr:
            provider: baseten
            billing: api_key
            priority: 10
            inference_policies: [zero_data_retention]
            allowed_harnesses: [codex, pi]
        YAML
        models_yaml: <<~YAML,
          models:
            - id: qwen-coder
              route: baseten-zdr
              harnesses: [codex, pi]
        YAML
        extra_env: {
          "BROKER_ROUTE_BASETEN_ZDR_API_KEY" => @baseten_key,
          "BROKER_ROUTE_BASETEN_ZDR_BASE_URL" => base_url
        }
      )

      lease = launch_harness(
        project: "acme/app",
        compartment: "acme",
        repository: "acme/app",
        harness: "codex",
        interface: "rpc",
        model_id: "qwen-coder"
      )

      ticket = exchange_ticket(lease, route: "responses", model: "qwen-coder")
      invoke_stream(ticket, route: "responses", model: "qwen-coder", input: "hello")
      assert_error 502, "inference_unavailable"
      refute_includes response.body, @baseten_key
      assert_equal "qwen-coder", peer.value.fetch("model")
    end
  end

  test "streams claude messages through dynamic Anthropic API key and OAuth subscription routes" do
    content = "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":9}}}\n\n" \
      "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":4}}\n\n" \
      "data: {\"type\":\"message_stop\"}\n\n"

    with_stub_upstream(content, expected_path: "/v1/messages", expected_headers: {"x-api-key" => @anthropic_key, "anthropic-version" => "2023-06-01"}) do |base_url, peer|
      configure_dynamic_catalog(
        default_model: "claude-sonnet-4-6",
        routes_yaml: <<~YAML,
          anthropic-api:
            provider: anthropic
            billing: api_key
            priority: 10
            base_url: #{base_url}
            inference_policies: [zero_data_retention, unrestricted]
            allowed_harnesses: [claude, pi]
        YAML
        models_yaml: <<~YAML,
          models:
            - id: claude-sonnet-4-6
              route: anthropic-api
              harnesses: [claude, pi]
        YAML
        extra_env: {"BROKER_ROUTE_ANTHROPIC_API_API_KEY" => @anthropic_key}
      )

      lease = launch_harness(
        project: "acme/app",
        compartment: "acme",
        repository: "acme/app",
        harness: "claude",
        interface: "stream-json",
        model_id: "claude-sonnet-4-6"
      )

      ticket = exchange_ticket(lease, route: "messages", model: "claude-sonnet-4-6")
      invoke_stream(ticket, route: "messages", model: "claude-sonnet-4-6")
      assert_response :ok
      assert_equal "claude-sonnet-4-6", peer.value.fetch("model")
      assert_equal [9, 4, "completed"], InferenceCall.order(:id).last.values_at(:input_tokens, :output_tokens, :outcome)
    end

    with_stub_upstream(
      content,
      expected_path: "/v1/messages",
      expected_headers: {
        "authorization" => "Bearer #{@claude_oauth}",
        "anthropic-version" => "2023-06-01",
        "anthropic-beta" => "claude-code-20250219,oauth-2025-04-20,interleaved-thinking-2025-05-14,context-management-2025-06-27,per-turn-control-2026-07-01,thinking-token-count-2026-05-13,effort-2025-11-24,thinking-display-updates-2026-08-18",
        "user-agent" => "claude-cli/2.1.334 (external, cli)"
      }
    ) do |base_url, peer|
      configure_dynamic_catalog(
        default_model: "claude-sonnet-4-6",
        default_harness: "claude",
        routes_yaml: <<~YAML,
          claude-sub:
            provider: claude-code
            billing: subscription
            priority: 10
            base_url: #{base_url}
            inference_policies: [zero_data_retention, unrestricted]
            allowed_harnesses: [claude]
        YAML
        models_yaml: <<~YAML,
          models:
            - id: claude-sonnet-4-6
              route: claude-sub
              harnesses: [claude]
        YAML
        extra_env: {"BROKER_ROUTE_CLAUDE_SUB_OAUTH_TOKEN" => @claude_oauth}
      )

      lease = launch_harness(
        project: "acme/app",
        compartment: "acme",
        repository: "acme/app",
        harness: "claude",
        interface: "stream-json",
        model_id: "claude-sonnet-4-6"
      )

      ticket = exchange_ticket(lease, route: "messages", model: "claude-sonnet-4-6")
      invoke_stream(ticket, route: "messages", model: "claude-sonnet-4-6")
      assert_response :ok
      assert_equal "claude-sonnet-4-6", peer.value.fetch("model")
    end

    with_stub_upstream(
      content,
      expected_path: "/v1/messages",
      expected_headers: {
        "authorization" => "Bearer #{@claude_oauth}",
        "anthropic-version" => "2023-06-01",
        "anthropic-beta" => "claude-code-20250219,oauth-2025-04-20,interleaved-thinking-2025-05-14,context-management-2025-06-27,per-turn-control-2026-07-01,thinking-token-count-2026-05-13,effort-2025-11-24,thinking-display-updates-2026-08-18",
        "user-agent" => "claude-cli/2.1.334 (external, cli)"
      }
    ) do |base_url, peer|
      configure_dynamic_catalog(
        default_model: "claude-sonnet-4-6",
        default_harness: "claude",
        routes_yaml: <<~YAML,
          claude-oauth:
            provider: anthropic
            billing: subscription
            auth_mode: oauth_egress
            priority: 10
            base_url: #{base_url}
            inference_policies: [zero_data_retention, unrestricted]
            allowed_harnesses: [claude]
        YAML
        models_yaml: <<~YAML,
          models:
            - id: claude-sonnet-4-6
              route: claude-oauth
              harnesses: [claude]
        YAML
        extra_env: {"BROKER_ROUTE_CLAUDE_OAUTH_OAUTH_TOKEN" => @claude_oauth}
      )

      lease = launch_harness(
        project: "acme/app",
        compartment: "acme",
        repository: "acme/app",
        harness: "claude",
        interface: "stream-json",
        model_id: "claude-sonnet-4-6"
      )

      ticket = exchange_ticket(lease, route: "messages", model: "claude-sonnet-4-6")
      invoke_stream(ticket, route: "messages", model: "claude-sonnet-4-6")
      assert_response :ok
      assert_equal "claude-sonnet-4-6", peer.value.fetch("model")
    end
  end

  test "translates chatgpt OAuth chat/completions requests to codex responses API and translates SSE back" do
    configure_dynamic_catalog(
      default_model: "gpt-5.4",
      routes_yaml: <<~YAML,
        chatgpt:
          provider: openai
          billing: subscription
          priority: 10
          inference_policies: [zero_data_retention, unrestricted]
          allowed_harnesses: [pi, codex]
      YAML
      models_yaml: <<~YAML,
        models:
          - id: gpt-5.4
            route: chatgpt
            harnesses: [pi, codex]
      YAML
      extra_env: {"BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => @chatgpt_oauth}
    )
    resolved = ModelRouteResolver.new(BrokerSettings.current).resolve!(
      harness: "pi",
      model_id: "gpt-5.4",
      inference_policy: "zero_data_retention",
      compartment: "acme"
    )
    assert_equal "https://chatgpt.com/backend-api/codex/responses", resolved.fetch("upstream_url")
    assert_equal "oauth_egress", resolved.fetch("auth_mode")

    codex_sse = [
      "event: response.created\ndata: #{JSON.generate({type: "response.created", response: {id: "resp_abc123", model: "gpt-5.4", created_at: 1_700_000_000}})}\n\n",
      "event: response.output_text.delta\ndata: #{JSON.generate({type: "response.output_text.delta", output_index: 0, content_index: 0, delta: "Hello "})}\n\n",
      "event: response.output_text.delta\ndata: #{JSON.generate({type: "response.output_text.delta", output_index: 0, content_index: 0, delta: "world"})}\n\n",
      "event: response.output_item.added\ndata: #{JSON.generate({type: "response.output_item.added", output_index: 1, item: {id: "fc_1", type: "function_call", call_id: "call_read_1", name: "read_file", arguments: ""}})}\n\n",
      "event: response.function_call_arguments.delta\ndata: #{JSON.generate({type: "response.function_call_arguments.delta", output_index: 1, item_id: "fc_1", delta: "{\"path\":"})}\n\n",
      "event: response.function_call_arguments.delta\ndata: #{JSON.generate({type: "response.function_call_arguments.delta", output_index: 1, item_id: "fc_1", delta: "\"foo.rb\"}"})}\n\n",
      "event: response.completed\ndata: #{JSON.generate({type: "response.completed", response: {id: "resp_abc123", model: "gpt-5.4", status: "completed", usage: {input_tokens: 14, output_tokens: 9, total_tokens: 23}}})}\n\n"
    ].join

    with_stub_upstream(
      codex_sse,
      expected_path: "/backend-api/codex/responses",
      expected_headers: {"authorization" => "Bearer #{@chatgpt_oauth}"}
    ) do |base_url, peer|
      configure_dynamic_catalog(
        default_model: "gpt-5.4",
        routes_yaml: <<~YAML,
          chatgpt:
            provider: openai
            billing: subscription
            priority: 10
            inference_policies: [zero_data_retention, unrestricted]
            allowed_harnesses: [pi, codex]
        YAML
        models_yaml: <<~YAML,
          models:
            - id: gpt-5.4
              route: chatgpt
              harnesses: [pi, codex]
        YAML
        extra_env: {
          "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => @chatgpt_oauth,
          "BROKER_ROUTE_CHATGPT_BASE_URL" => base_url
        }
      )

      lease = launch_harness(
        project: "acme/app",
        compartment: "acme",
        repository: "acme/app",
        harness: "pi",
        interface: "rpc",
        model_id: "gpt-5.4"
      )

      ticket = exchange_ticket(lease, route: "chat/completions", model: "gpt-5.4")
      invoke_stream(
        ticket,
        route: "chat/completions",
        model: "gpt-5.4",
        messages: [
          {role: "system", content: "You are a coding assistant."},
          {role: "developer", content: "Be concise."},
          {role: "user", content: "Inspect foo.rb"},
          {
            role: "assistant",
            content: "Checking now.",
            tool_calls: [{id: "call_prev", type: "function", function: {name: "list_files", arguments: "{}"}}]
          },
          {role: "tool", tool_call_id: "call_prev", content: "foo.rb"}
        ],
        tools: [{
          type: "function",
          function: {
            name: "read_file",
            description: "Read a file",
            parameters: {type: "object", properties: {path: {type: "string"}}}
          }
        }],
        tool_choice: "auto"
      )
      assert_response :ok

      forwarded = peer.value
      assert_equal "gpt-5.4", forwarded.fetch("model")
      assert_equal "You are a coding assistant.\n\nBe concise.", forwarded.fetch("instructions")
      assert_equal false, forwarded.fetch("store")
      assert_equal true, forwarded.fetch("stream")
      refute forwarded.key?("stream_options")
      assert_equal [
        {"role" => "user", "content" => [{"type" => "input_text", "text" => "Inspect foo.rb"}]},
        {"type" => "message", "role" => "assistant", "content" => [{"type" => "output_text", "text" => "Checking now."}]},
        {"type" => "function_call", "call_id" => "call_prev", "name" => "list_files", "arguments" => "{}"},
        {"type" => "function_call_output", "call_id" => "call_prev", "output" => "foo.rb"}
      ], forwarded.fetch("input")
      assert_equal [{
        "type" => "function",
        "name" => "read_file",
        "description" => "Read a file",
        "parameters" => {"type" => "object", "properties" => {"path" => {"type" => "string"}}}
      }], forwarded.fetch("tools")
      assert_equal "auto", forwarded.fetch("tool_choice")

      frames = response.body.split("\n\n")
      assert_equal "data: [DONE]", frames.last
      chunks = frames[0...-1].map { |frame| JSON.parse(frame.delete_prefix("data: ")) }
      assert_equal 6, chunks.size

      assert_equal({"role" => "assistant", "content" => "Hello "}, chunks[0].dig("choices", 0, "delta"))
      assert_equal({"content" => "world"}, chunks[1].dig("choices", 0, "delta"))
      assert_equal([{
        "index" => 0,
        "id" => "call_read_1",
        "type" => "function",
        "function" => {"name" => "read_file", "arguments" => ""}
      }], chunks[2].dig("choices", 0, "delta", "tool_calls"))
      assert_equal([{"index" => 0, "function" => {"arguments" => "{\"path\":"}}], chunks[3].dig("choices", 0, "delta", "tool_calls"))
      assert_equal([{"index" => 0, "function" => {"arguments" => "\"foo.rb\"}"}}], chunks[4].dig("choices", 0, "delta", "tool_calls"))

      assert_equal "tool_calls", chunks[5].dig("choices", 0, "finish_reason")
      assert_equal({"prompt_tokens" => 14, "completion_tokens" => 9, "total_tokens" => 23}, chunks[5]["usage"])
      assert_equal [14, 9, "completed"], InferenceCall.order(:id).last.values_at(:input_tokens, :output_tokens, :outcome)
    end
  end

  test "enforces policy, missing auth, route revocation, key rotation, and session resume in dynamic mode" do
    content = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n"

    with_stub_upstream(content, expected_path: "/v1/chat/completions", expected_headers: {"authorization" => "Bearer #{@openai_key}"}) do |base_url, peer|
      configure_dynamic_catalog(
        default_model: "gpt-5",
        routes_yaml: <<~YAML,
          unrestricted-cheap:
            provider: vercel-ai-gateway
            billing: api_key
            priority: 5
            base_url: http://127.0.0.1:1
            inference_policies: [unrestricted]
            allowed_harnesses: [pi]
          zdr-missing-auth:
            provider: google
            billing: api_key
            priority: 10
            base_url: http://127.0.0.1:1
            inference_policies: [zero_data_retention]
            allowed_harnesses: [pi]
          zdr-openai:
            provider: openai
            billing: api_key
            priority: 20
            base_url: #{base_url}
            inference_policies: [zero_data_retention]
            allowed_harnesses: [pi]
        YAML
        models_yaml: <<~YAML,
          models:
            - id: gpt-5
              route: unrestricted-cheap
              harnesses: [pi]
            - id: gpt-5
              route: zdr-missing-auth
              harnesses: [pi]
            - id: gpt-5
              route: zdr-openai
              harnesses: [pi]
        YAML
        extra_env: {
          "BROKER_ROUTE_UNRESTRICTED_CHEAP_API_KEY" => "test-vercel-key-#{SecureRandom.hex(12)}",
          "BROKER_ROUTE_ZDR_OPENAI_API_KEY" => @openai_key
        }
      )

      session_id = SecureRandom.hex(16)
      lease = launch_harness(
        project: "acme/app",
        compartment: "acme",
        repository: "acme/app",
        harness: "pi",
        interface: "rpc",
        model_id: "gpt-5",
        session_id: session_id,
        lease_seconds: 60
      )

      ticket = exchange_ticket(lease, route: "chat/completions", model: "gpt-5")
      invoke_stream(ticket, route: "chat/completions", model: "gpt-5")
      assert_response :ok
      assert_equal "gpt-5", peer.value.fetch("model")

      stale_ticket = exchange_ticket(lease, route: "chat/completions", model: "gpt-5")
      @env["BROKER_ROUTE_ZDR_OPENAI_API_KEY"] = "test-openai-rotated-#{SecureRandom.hex(12)}"
      configure
      invoke_stream(stale_ticket, route: "chat/completions", model: "gpt-5")
      assert_error 403, "inference_not_authorized"

      ModelRoute.create!(
        name: "zdr-openai",
        compartment: "acme",
        provider: "openai",
        billing: "api_key",
        priority: 20,
        inference_policies: %w[zero_data_retention],
        allowed_harnesses: %w[pi],
        secret: "zdr-openai-digest",
        revoked_at: Time.current
      )
      post_exchange(lease, route: "chat/completions", model: "gpt-5")
      assert_error 403, "inference_not_authorized"

      ModelRoute.delete_all
      lease.update!(status: "suspended")
      resumed = launch_harness(
        project: "acme/app",
        compartment: "acme",
        repository: "acme/app",
        harness: "pi",
        interface: "rpc",
        model_id: "gpt-5",
        session_id: session_id,
        resume_from: lease.harness_id
      )
      assert_nil resumed.inference_digest
      assert_equal 5, resumed.request_limit
      post_exchange(resumed, route: "chat/completions", model: "gpt-5")
      assert_response :ok
    end
  end

  test "allows mid-session model switching via POST /v1/harnesses/:id/model while keeping SEC-P18 enforced" do
    configure_dynamic_catalog(
      default_model: "gpt-5",
      routes_yaml: <<~YAML,
        openai-zdr:
          provider: openai
          billing: api_key
          priority: 10
          inference_policies: [zero_data_retention, unrestricted]
          allowed_harnesses: [pi]
          upstream_url: http://127.0.0.1:4443/v1/chat/completions
      YAML
      models_yaml: <<~YAML,
        models:
          - id: gpt-5
            route: openai-zdr
            harnesses: [pi]
          - id: gpt-5-mini
            route: openai-zdr
            harnesses: [pi]
      YAML
      extra_env: {"BROKER_ROUTE_OPENAI_ZDR_API_KEY" => "sk-switch-secret"}
    )

    lease = launch_harness(
      project: "acme/app",
      compartment: "acme",
      repository: "acme/app",
      harness: "pi",
      interface: "rpc",
      model_id: "gpt-5"
    )

    post_exchange(lease, route: "chat/completions", model: "gpt-5-mini")
    assert_response :forbidden

    post "/v1/harnesses/#{lease.harness_id}/model",
      params: JSON.generate(model_id: "gpt-5-mini"),
      headers: headers
    assert_response :ok
    assert_equal "gpt-5-mini", response.parsed_body["model_id"]

    post_exchange(lease, route: "chat/completions", model: "gpt-5-mini")
    assert_response :ok

    post "/v1/harnesses/#{lease.harness_id}/model",
      params: JSON.generate(model_id: "gpt-5"),
      headers: headers
    assert_response :ok

    post_exchange(lease, route: "chat/completions", model: "gpt-5")
    assert_response :ok

    post "/v1/harnesses/#{lease.harness_id}/model",
      params: JSON.generate(model_id: "unlisted-model"),
      headers: headers
    assert_response :forbidden
  end

  test "preserves template request_limit and budgets across harness suspend and resume" do
    configure_dynamic_catalog(
      default_model: "gpt-5",
      routes_yaml: <<~YAML,
        openai-zdr:
          provider: openai
          billing: api_key
          priority: 10
          inference_policies: [zero_data_retention, unrestricted]
          allowed_harnesses: [pi]
          upstream_url: http://127.0.0.1:4443/v1/chat/completions
      YAML
      models_yaml: <<~YAML,
        models:
          - id: gpt-5
            route: openai-zdr
            harnesses: [pi]
      YAML
      template_budgets_yaml: <<~YAML,
        grants:
          inference:
            budgets:
              request_limit: 50
              token_budget: 25000
              spend_budget_usd: 2.5
      YAML
      extra_env: {
        "BROKER_ROUTE_OPENAI_ZDR_API_KEY" => "sk-resume-budget-secret",
        "BROKER_SESSION_REQUEST_LIMIT" => "100"
      }
    )

    session_id = SecureRandom.hex(16)
    lease = launch_harness(
      project: "acme/app",
      compartment: "acme",
      repository: "acme/app",
      harness: "pi",
      interface: "rpc",
      model_id: "gpt-5",
      session_id: session_id
    )
    assert_equal 50, lease.request_limit
    assert_equal 25_000, lease.token_budget
    assert_equal 2_500_000, lease.spend_budget_usd_micros

    post_exchange(lease, route: "chat/completions", model: "gpt-5")
    assert_response :ok

    lease.update!(status: "suspended")
    resumed = launch_harness(
      project: "acme/app",
      compartment: "acme",
      repository: "acme/app",
      harness: "pi",
      interface: "rpc",
      model_id: "gpt-5",
      session_id: session_id,
      resume_from: lease.harness_id
    )
    assert_equal 50, resumed.request_limit
    assert_equal 25_000, resumed.token_budget
    assert_equal 2_500_000, resumed.spend_budget_usd_micros

    post_exchange(resumed, route: "chat/completions", model: "gpt-5")
    assert_response :ok
  end

  test "sanitizes OpenAI-API-only fields on codex /v1/responses requests to ChatGPT backend" do
    codex_sse = [
      "event: response.output_text.delta\ndata: #{JSON.generate({type: "response.output_text.delta", output_index: 0, content_index: 0, delta: "OK"})}\n\n",
      "event: response.completed\ndata: #{JSON.generate({type: "response.completed", response: {id: "resp_mini_1", model: "gpt-5.4-mini", status: "completed", usage: {input_tokens: 5, output_tokens: 2, total_tokens: 7}}})}\n\n"
    ].join

    with_stub_upstream(
      codex_sse,
      expected_path: "/backend-api/codex/responses",
      expected_headers: {"authorization" => "Bearer #{@chatgpt_oauth}"}
    ) do |base_url, peer|
      configure_dynamic_catalog(
        default_model: "gpt-5.4-mini",
        routes_yaml: <<~YAML,
          chatgpt:
            provider: openai
            billing: subscription
            priority: 10
            inference_policies: [zero_data_retention, unrestricted]
            allowed_harnesses: [pi, codex]
        YAML
        models_yaml: <<~YAML,
          models:
            - id: gpt-5.4-mini
              route: chatgpt
              harnesses: [pi, codex]
        YAML
        extra_env: {
          "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => @chatgpt_oauth,
          "BROKER_ROUTE_CHATGPT_BASE_URL" => base_url
        }
      )

      lease = launch_harness(
        project: "acme/app",
        compartment: "acme",
        repository: "acme/app",
        harness: "codex",
        interface: "rpc",
        model_id: "gpt-5.4-mini"
      )

      ticket = exchange_ticket(lease, route: "responses", model: "gpt-5.4-mini")
      post "/v1/inference/responses",
        params: JSON.generate(
          model: "gpt-5.4-mini",
          stream: true,
          store: true,
          max_output_tokens: 4096,
          service_tier: "auto",
          prompt_cache_retention: "24h",
          previous_response_id: "resp_prev",
          temperature: 0.2,
          top_p: 0.9,
          metadata: {trace: "x"},
          user: "u1",
          input: [{"role" => "user", "content" => "hi"}]
        ),
        headers: headers(@gateway_token).merge("X-Agent-Plane-Ticket" => ticket)

      assert_response :ok
      upstream_body = peer.value.is_a?(String) ? JSON.parse(peer.value) : peer.value
      assert_equal "gpt-5.4-mini", upstream_body["model"]
      assert_equal false, upstream_body["store"]
      assert_equal true, upstream_body["stream"]
      assert_equal "You are a helpful assistant.", upstream_body["instructions"]
      %w[max_output_tokens service_tier prompt_cache_retention previous_response_id temperature top_p metadata user].each do |field|
        refute upstream_body.key?(field), "expected #{field} to be stripped for ChatGPT codex responses backend"
      end
    end
  end

  test "logs upstream_rejected with status and error body when codex backend returns 400 JSON error" do
    error_body = JSON.generate(detail: "The 'gpt-5.4-mini' model is not supported when using Codex with a ChatGPT account.")

    with_stub_upstream(
      error_body,
      status: "400 Bad Request",
      content_type: "application/json",
      expected_path: "/backend-api/codex/responses",
      expected_headers: {"authorization" => "Bearer #{@chatgpt_oauth}"}
    ) do |base_url, _peer|
      configure_dynamic_catalog(
        default_model: "gpt-5.4-mini",
        routes_yaml: <<~YAML,
          chatgpt:
            provider: openai
            billing: subscription
            priority: 10
            inference_policies: [zero_data_retention, unrestricted]
            allowed_harnesses: [pi, codex]
        YAML
        models_yaml: <<~YAML,
          models:
            - id: gpt-5.4-mini
              route: chatgpt
              harnesses: [pi, codex]
        YAML
        extra_env: {
          "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => @chatgpt_oauth,
          "BROKER_ROUTE_CHATGPT_BASE_URL" => base_url
        }
      )

      lease = launch_harness(
        project: "acme/app",
        compartment: "acme",
        repository: "acme/app",
        harness: "codex",
        interface: "rpc",
        model_id: "gpt-5.4-mini"
      )

      ticket = exchange_ticket(lease, route: "responses", model: "gpt-5.4-mini")
      logs = capture_rails_logs do
        invoke_stream(ticket, route: "responses", model: "gpt-5.4-mini")
      end

      assert_response :bad_gateway
      assert_equal "inference_unavailable", response.parsed_body["error"]
      assert_equal "upstream_error", InferenceCall.sole.outcome
      assert_includes logs, "inference upstream_rejected"
      assert_includes logs, "status=400"
      assert_includes logs, 'content_type="application/json"'
      assert_includes logs, 'model="gpt-5.4-mini"'
      assert_includes logs, "The 'gpt-5.4-mini' model is not supported"
      refute_includes logs, @chatgpt_oauth
    end
  end

  test "logs upstream_error_detail when codex backend returns an SSE response.failed event" do
    failed_sse = "event: response.failed\ndata: #{JSON.generate({type: "response.failed", response: {status: "failed", error: {code: "model_not_supported", message: "model unavailable"}}})}\n\n"

    with_stub_upstream(
      failed_sse,
      expected_path: "/backend-api/codex/responses",
      expected_headers: {"authorization" => "Bearer #{@chatgpt_oauth}"}
    ) do |base_url, _peer|
      configure_dynamic_catalog(
        default_model: "gpt-5.4-mini",
        routes_yaml: <<~YAML,
          chatgpt:
            provider: openai
            billing: subscription
            priority: 10
            inference_policies: [zero_data_retention, unrestricted]
            allowed_harnesses: [pi, codex]
        YAML
        models_yaml: <<~YAML,
          models:
            - id: gpt-5.4-mini
              route: chatgpt
              harnesses: [pi, codex]
        YAML
        extra_env: {
          "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => @chatgpt_oauth,
          "BROKER_ROUTE_CHATGPT_BASE_URL" => base_url
        }
      )

      lease = launch_harness(
        project: "acme/app",
        compartment: "acme",
        repository: "acme/app",
        harness: "codex",
        interface: "rpc",
        model_id: "gpt-5.4-mini"
      )

      ticket = exchange_ticket(lease, route: "responses", model: "gpt-5.4-mini")
      logs = capture_rails_logs do
        invoke_stream(ticket, route: "responses", model: "gpt-5.4-mini")
      end

      assert_response :bad_gateway
      assert_equal "inference_unavailable", response.parsed_body["error"]
      assert_equal "upstream_error", InferenceCall.sole.outcome
      assert_includes logs, "inference upstream_error_detail"
      assert_includes logs, "error_class=InferenceStream::Interrupted"
      assert_includes logs, 'model="gpt-5.4-mini"'
    end
  end

  private

  def configure_dynamic_catalog(default_model:, routes_yaml:, models_yaml:, default_harness: "pi", template_policy: "unrestricted", template_budgets_yaml: "", extra_env: {})
    FileUtils.rm_rf(@catalog_dir)
    @catalog_dir = Dir.mktmpdir("ap-broker-dyn-inf-catalog-")
    FileUtils.mkdir_p(File.join(@catalog_dir, "templates"))
    File.write(File.join(@catalog_dir, "routes.yml"), routes_yaml)
    File.write(File.join(@catalog_dir, "models.yml"), models_yaml)
    File.write(File.join(@catalog_dir, "templates/default.yml"), <<~YAML)
      name: default
      scope: reusable
      inference_policy: #{template_policy}
      harness: #{default_harness}
      model: #{default_model}
      model_set: ["*"]
      #{template_budgets_yaml}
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
    git(@catalog_dir, "commit", "-m", "dynamic inference catalog")
    @rev = git(@catalog_dir, "rev-parse", "HEAD").strip

    @env.reject! { |k, _| k.start_with?("BROKER_ROUTE_", "BROKER_PI_", "BROKER_CLAUDE_", "BROKER_OPENAI_", "BROKER_ANTHROPIC_") }
    @env.merge!(
      "BROKER_PROVISIONER_URL" => @provider.origin,
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_POLICY_REVISION" => @rev,
      "BROKER_MAX_CPUS" => "4",
      "BROKER_MAX_MEMORY_MIB" => "2048",
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_SESSION_REQUEST_LIMIT" => "5"
    ).merge!(extra_env)
    configure
  end

  def launch_harness(project:, compartment:, repository:, harness:, interface:, model_id:, session_id: SecureRandom.hex(16), lease_seconds: 300, resume_from: nil)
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
      "resume_from" => resume_from,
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

  def invoke_stream(ticket, route:, model:, messages: [], input: nil, tools: nil, tool_choice: nil)
    body = if route == "responses"
      {model: model, stream: true, input: input || [{"role" => "user", "content" => "hi"}]}
    else
      {model: model, stream: true, messages: messages}
    end
    body[:tools] = tools unless tools.nil?
    body[:tool_choice] = tool_choice unless tool_choice.nil?
    post "/v1/inference/#{route}",
      params: JSON.generate(body),
      headers: headers(@gateway_token).merge("X-Agent-Plane-Ticket" => ticket)
  end

  def capture_rails_logs
    io = StringIO.new
    original = Rails.logger
    Rails.logger = ActiveSupport::Logger.new(io)
    yield
    io.string
  ensure
    Rails.logger = original
  end

  def with_stub_upstream(content, expected_path:, expected_headers: {}, status: "200 OK", content_type: "text/event-stream")
    server = TCPServer.new("127.0.0.1", 0)
    port = server.local_address.ip_port
    peer = Thread.new do
      socket = server.accept
      begin
        head = +""
        head << socket.gets until head.end_with?("\r\n\r\n")
        request_line = head.lines.first.to_s.strip
        actual_path = request_line.split(" ")[1]
        raise "wrong path: #{actual_path.inspect} != #{expected_path.inspect}" unless actual_path == expected_path

        all_headers = head.scan(/^([A-Za-z0-9-]+): ([^\r\n]+)/).to_h { |k, v| [k.downcase, v] }
        credentials = head.scan(/^(authorization|x-api-key|x-agent-plane-ticket|anthropic-version|anthropic-beta): ([^\r\n]+)/i)
        actual_headers = credentials.to_h.transform_keys(&:downcase)
        expected_auth = expected_headers.slice("authorization", "x-api-key", "x-agent-plane-ticket", "anthropic-version", "anthropic-beta")
        unless credentials.size == expected_auth.size && actual_headers == expected_auth
          raise "wrong headers: #{actual_headers.inspect} != #{expected_auth.inspect}"
        end
        expected_headers.each do |k, v|
          raise "wrong header #{k}: #{all_headers[k].inspect} != #{v.inspect}" unless all_headers[k] == v
        end

        data = JSON.parse(socket.read(Integer(head[/content-length: (\d+)/i, 1])))
        socket.write("HTTP/1.1 #{status}\r\nContent-Type: #{content_type}\r\nContent-Length: #{content.bytesize}\r\nConnection: close\r\n\r\n#{content}")
        raise "upstream socket not closed" unless socket.wait_readable(6) && socket.read(1).nil?
        data
      ensure
        socket.close
      end
    end
    Timeout.timeout(10) { yield "http://127.0.0.1:#{port}", peer }
  ensure
    peer&.kill
    server&.close
    begin
      peer&.join
    rescue IOError
      nil
    end
  end

  test "streams chat/completions, responses, and messages through an auth_mode none route without auth headers" do
    chat_sse = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n" \
      "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n"
    responses_sse = [
      "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\n\n",
      "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"usage\":{\"input_tokens\":4,\"output_tokens\":2}}}\n\n"
    ].join
    messages_sse = [
      "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"usage\":{\"input_tokens\":4,\"output_tokens\":0}}}\n\n",
      "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n",
      "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n",
      "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
    ].join

    model_id = "unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M"
    [
      ["pi", "chat/completions", "/v1/chat/completions", chat_sse, {}],
      ["codex", "responses", "/v1/responses", responses_sse, {}],
      ["claude", "messages", "/v1/messages", messages_sse, {"anthropic-version" => "2023-06-01"}]
    ].each do |harness, route, expected_path, sse_body, expected_headers|
      ModelRoute.delete_all
      InferenceCall.delete_all
      HarnessLease.delete_all
      FileUtils.rm_rf(@catalog_dir)
      @catalog_dir = Dir.mktmpdir("ap-broker-dyn-inf-local-")

      with_stub_upstream(sse_body, expected_path: expected_path, expected_headers: expected_headers) do |base_url, peer|
        configure_dynamic_catalog(
          default_model: model_id,
          default_harness: harness,
          routes_yaml: <<~YAML,
            server-2:
              provider: server-2
              inference_provider: local
              auth_mode: none
              priority: 50
              inference_policies: [zero_data_retention, usa-no-train, unrestricted]
              allowed_harnesses: [pi, claude, codex]
          YAML
          models_yaml: <<~YAML,
            models:
              - id: #{model_id}
                route: server-2
                harnesses: [pi, claude, codex]
          YAML
          extra_env: {"BROKER_ROUTE_SERVER_2_BASE_URL" => base_url}
        )

        lease = launch_harness(
          project: "acme/app",
          compartment: "acme",
          repository: "acme/app",
          harness: harness,
          interface: harness == "claude" ? "stream-json" : "rpc",
          model_id: model_id
        )
        assert InferenceCall.switch_model_authorized?(BrokerSettings.current, lease, model_id)

        ticket = exchange_ticket(lease, route: route, model: model_id)
        invoke_stream(ticket, route: route, model: model_id)
        assert_response :ok, "expected 200 for harness=#{harness} route=#{route}, got #{response.status}: #{response.body}"

        forwarded = peer.value
        assert_equal model_id, forwarded.fetch("model")
        assert_equal "completed", InferenceCall.sole.outcome
      end
    end
  end

  def git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
