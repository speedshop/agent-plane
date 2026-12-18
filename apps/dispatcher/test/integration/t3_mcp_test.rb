# frozen_string_literal: true

require_relative "../test_helper"
require "base64"
require "json"
require "openssl"

class T3McpTest < ActionDispatch::IntegrationTest
  setup do
    @cap_secret = "test-t3-cap-secret"
    @prev_cap_key = ENV["BROKER_SANDBOX_CAPABILITY_KEY"]
    ENV["BROKER_SANDBOX_CAPABILITY_KEY"] = @cap_secret
    @previous_config = Rails.configuration.x.dispatcher
    @key_file = Tempfile.new("op-pub")
    @key_file.write(OpenSSL::PKey.generate_key("ED25519").public_to_pem)
    @key_file.flush
    @operator_token = SecureRandom.hex(32)
    Rails.configuration.x.dispatcher = DispatcherConfiguration.new(
      "DISPATCHER_BROKER_URL" => "http://127.0.0.1:4000",
      "DISPATCHER_BROKER_TOKEN" => SecureRandom.hex(32),
      "DISPATCHER_BROKER_ID" => "broker-test-1",
      "DISPATCHER_OPERATOR_TOKEN" => @operator_token,
      "DISPATCHER_OPERATOR_PUBLIC_KEY_FILE" => @key_file.path,
      "DISPATCHER_PROJECT" => "scratch",
      "DISPATCHER_COMPARTMENT" => "personal",
      "DISPATCHER_REPOSITORY" => "puma/puma",
      "DISPATCHER_POLICY_REVISION" => "HEAD"
    )
    HostedPlacement.delete_all
    SessionEvent.delete_all
  end

  teardown do
    Rails.configuration.x.dispatcher = @previous_config
    ENV["BROKER_SANDBOX_CAPABILITY_KEY"] = @prev_cap_key
    @key_file&.close!
  end

  def mint_t3_cap(session_id:, allowed_tools: %w[html_preview html_render send_to_user link_pull_request t3_thread_update])
    payload = {
      "session_id" => session_id,
      "toolkit" => "t3",
      "compartment" => "personal",
      "allowed_tools" => allowed_tools,
      "exp" => Time.now.to_i + 300
    }
    payload_b64 = Base64.urlsafe_encode64(JSON.generate(payload), padding: false)
    signing_input = "v1.#{payload_b64}"
    sig = OpenSSL::HMAC.hexdigest("SHA256", Rails.configuration.x.dispatcher.broker_token, signing_input)
    "#{signing_input}.#{sig}"
  end

  test "POST /mcp/t3 serves initialize and tools/list with T3 UI tools matching t3@0.1.13 schemas" do
    cap = mint_t3_cap(session_id: "a" * 32, allowed_tools: ["*"])
    post "/mcp/t3",
      params: JSON.generate(jsonrpc: "2.0", id: 1, method: "initialize", params: {}),
      headers: {"CONTENT_TYPE" => "application/json", "HTTP_AUTHORIZATION" => "Bearer #{cap}"}
    assert_response :ok
    assert_equal "agent-plane-t3-ui", response.parsed_body.dig("result", "serverInfo", "name")

    post "/mcp/t3",
      params: JSON.generate(jsonrpc: "2.0", id: 2, method: "tools/list", params: {}),
      headers: {"CONTENT_TYPE" => "application/json", "HTTP_AUTHORIZATION" => "Bearer #{cap}"}
    assert_response :ok
    tools = response.parsed_body.dig("result", "tools")
    by_name = tools.each_with_object({}) { |t, acc| acc[t["name"]] = t }

    expected_names = %w[
      html_preview
      html_render
      send_to_user
      link_pull_request
      unlink_pull_request
      list_thread_pull_requests
      t3_thread_organize
      t3_thread_update
      t3_queue
    ]
    assert_equal expected_names.sort, by_name.keys.sort

    forbidden_keys = %w[threadId thread_id threadIds thread_ids environmentId environment_id path file filePath file_path]
    by_name.each do |name, tool|
      schema = tool.fetch("inputSchema")
      assert_equal false, schema["additionalProperties"], "#{name} must set additionalProperties: false"
      prop_keys = schema.fetch("properties").keys
      assert_empty(prop_keys & forbidden_keys, "#{name} must not advertise stripped/forbidden keys")
    end

    html_preview = by_name.fetch("html_preview")
    assert_equal %w[appearance html width], html_preview.dig("inputSchema", "properties").keys.sort
    assert_equal %w[html], html_preview.dig("inputSchema", "required")
    assert_equal "integer", html_preview.dig("inputSchema", "properties", "width", "type")
    assert_equal 240, html_preview.dig("inputSchema", "properties", "width", "minimum")
    assert_equal 1600, html_preview.dig("inputSchema", "properties", "width", "maximum")
    assert_equal %w[dark light], html_preview.dig("inputSchema", "properties", "appearance", "enum")

    html_render = by_name.fetch("html_render")
    assert_equal %w[height html title], html_render.dig("inputSchema", "properties").keys.sort
    assert_equal %w[html title height], html_render.dig("inputSchema", "required")
    assert_equal "integer", html_render.dig("inputSchema", "properties", "height", "type")
    assert_equal 80, html_render.dig("inputSchema", "properties", "height", "minimum")
    assert_equal 2000, html_render.dig("inputSchema", "properties", "height", "maximum")
    assert_equal "string", html_render.dig("inputSchema", "properties", "title", "type")

    send_to_user = by_name.fetch("send_to_user")
    assert_equal %w[message], send_to_user.dig("inputSchema", "properties").keys
    assert_equal %w[message], send_to_user.dig("inputSchema", "required")

    %w[link_pull_request unlink_pull_request].each do |pr_tool_name|
      pr_tool = by_name.fetch(pr_tool_name)
      assert_equal %w[host number repository url], pr_tool.dig("inputSchema", "properties").keys.sort
      assert_nil pr_tool.dig("inputSchema", "required"), "#{pr_tool_name} allows url OR repository+number"
      assert_equal "integer", pr_tool.dig("inputSchema", "properties", "number", "type")
      assert_equal 1, pr_tool.dig("inputSchema", "properties", "number", "minimum")
    end

    list_prs = by_name.fetch("list_thread_pull_requests")
    assert_equal %w[cursor states], list_prs.dig("inputSchema", "properties").keys.sort
    assert_equal %w[open closed merged], list_prs.dig("inputSchema", "properties", "states", "items", "enum")

    organize = by_name.fetch("t3_thread_organize")
    assert_equal %w[action snoozedUntil], organize.dig("inputSchema", "properties").keys.sort
    assert_equal %w[action], organize.dig("inputSchema", "required")
    assert_equal(
      %w[pin unpin snooze unsnooze settle unsettle archive unarchive mark_unread],
      organize.dig("inputSchema", "properties", "action", "enum")
    )
    refute_includes organize["description"].downcase, "tags"

    update = by_name.fetch("t3_thread_update")
    assert_equal %w[action clientRequestId title], update.dig("inputSchema", "properties").keys.sort
    assert_equal %w[action], update.dig("inputSchema", "required")
    assert_equal %w[rename regenerate_title], update.dig("inputSchema", "properties", "action", "enum")

    queue = by_name.fetch("t3_queue")
    assert_equal %w[action cursor limit queuedRunId], queue.dig("inputSchema", "properties").keys.sort
    assert_equal %w[action], queue.dig("inputSchema", "required")
    assert_equal %w[list read], queue.dig("inputSchema", "properties", "action", "enum")
  end

  test "POST /mcp/t3 tools/call rejects unknown arguments, invalid enums, and missing required params before dispatching" do
    session_id = SecureRandom.hex(16)
    HostedPlacement.create!(
      operation_id: SecureRandom.hex(16),
      session_id: session_id,
      harness_id: SecureRandom.hex(16),
      owner: "test-operator",
      broker_id: Rails.configuration.x.dispatcher.broker_id,
      project: "scratch",
      compartment: "personal",
      repository: "scratch",
      policy_revision: "HEAD",
      harness: "pi",
      interface: "stream-json",
      model_id: "claude-haiku-5-5",
      status: "running",
      launch_digest: SecureRandom.hex(32)
    )
    cap = mint_t3_cap(session_id: session_id, allowed_tools: ["*"])

    invalid_calls = [
      {name: "html_preview", arguments: {html: "<h1>Hi</h1>", title: "Nope"}, expected: /Unknown argument.*title/},
      {name: "t3_thread_organize", arguments: {action: "pin", value: true}, expected: /Unknown argument.*value/},
      {name: "t3_thread_organize", arguments: {action: "invalid_action_test"}, expected: /action/},
      {name: "t3_thread_organize", arguments: {}, expected: /Missing required argument.*action/},
      {name: "link_pull_request", arguments: {number: "not-an-int"}, expected: /number/}
    ]

    invalid_calls.each_with_index do |tc, idx|
      post "/mcp/t3",
        params: JSON.generate(jsonrpc: "2.0", id: 100 + idx, method: "tools/call", params: {name: tc[:name], arguments: tc[:arguments]}),
        headers: {"CONTENT_TYPE" => "application/json", "HTTP_AUTHORIZATION" => "Bearer #{cap}"}
      assert_response :ok
      assert_equal true, response.parsed_body.dig("result", "isError"), "Expected error for #{tc[:name]} #{tc[:arguments]}"
      assert_match tc[:expected], response.parsed_body.dig("result", "content", 0, "text").to_s
    end

    assert_equal 0, SessionEvent.where(session_id: session_id, event_type: "client_tool_request").count
  end

  test "POST /mcp/t3 tools/call emits client_tool_request event and returns result from POST /v1/sessions/:id/client_tools/:call_id" do
    session_id = SecureRandom.hex(16)
    placement = HostedPlacement.create!(
      operation_id: SecureRandom.hex(16),
      session_id: session_id,
      harness_id: SecureRandom.hex(16),
      owner: "test-operator",
      broker_id: Rails.configuration.x.dispatcher.broker_id,
      project: "scratch",
      compartment: "personal",
      repository: "scratch",
      policy_revision: "HEAD",
      harness: "claude",
      interface: "stream-json",
      model_id: "claude-haiku-5-5",
      status: "running",
      launch_digest: SecureRandom.hex(32)
    )
    cap = mint_t3_cap(session_id: session_id)

    completer = Thread.new do
      event = nil
      50.times do
        event = SessionEvent.where(session_id: session_id, event_type: "client_tool_request").last
        break if event
        sleep 0.02
      end
      raise "client_tool_request event not emitted" unless event

      payload = JSON.parse(event.payload_json)
      ClientToolBroker.complete(
        session_id: session_id,
        call_id: payload.fetch("call_id"),
        result: {"content" => [{"type" => "text", "text" => "preview rendered"}], "isError" => false}
      )
    end

    post "/mcp/t3",
      params: JSON.generate(
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {name: "html_preview", arguments: {html: "<h1>Hi</h1>"}}
      ),
      headers: {"CONTENT_TYPE" => "application/json", "HTTP_AUTHORIZATION" => "Bearer #{cap}"}
    completer.join(5)

    assert_response :ok
    assert_equal false, response.parsed_body.dig("result", "isError")
    assert_equal "preview rendered", response.parsed_body.dig("result", "content", 0, "text")
    assert_equal 1, SessionEvent.where(session_id: session_id, event_type: "client_tool_request").count
    assert_equal placement.session_id, session_id
  end

  test "POST /v1/sessions/:id/client_tools/:call_id completes an in-flight client tool call" do
    session_id = SecureRandom.hex(16)
    owner = Rails.configuration.x.dispatcher.authenticate("Bearer #{@operator_token}")
    HostedPlacement.create!(
      operation_id: SecureRandom.hex(16),
      session_id: session_id,
      harness_id: SecureRandom.hex(16),
      owner: owner,
      broker_id: Rails.configuration.x.dispatcher.broker_id,
      project: "scratch",
      compartment: "personal",
      repository: "scratch",
      policy_revision: "HEAD",
      harness: "claude",
      interface: "stream-json",
      model_id: "claude-haiku-5-5",
      status: "running",
      launch_digest: SecureRandom.hex(32)
    )
    post "/v1/sessions/#{session_id}/client_tools/call-123",
      params: JSON.generate(result: {"content" => [{"type" => "text", "text" => "ok"}]}),
      headers: {"CONTENT_TYPE" => "application/json", "HTTP_AUTHORIZATION" => "Bearer #{@operator_token}"}
    assert_response :ok
    assert_equal true, response.parsed_body["ok"]
  end
end
