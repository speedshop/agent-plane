# frozen_string_literal: true

require_relative "../test_helper"
require "base64"
require "json"
require "openssl"

class ClientMcpRelayTest < ActionDispatch::IntegrationTest
  setup do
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
    @key_file&.close!
  end

  def mint_client_cap(session_id:, toolkit: "client")
    payload = {
      "session_id" => session_id,
      "toolkit" => toolkit,
      "compartment" => "personal",
      "allowed_tools" => ["*"],
      "exp" => Time.now.to_i + 300
    }
    payload_b64 = Base64.urlsafe_encode64(JSON.generate(payload), padding: false)
    signing_input = "v1.#{payload_b64}"
    sig = OpenSSL::HMAC.hexdigest("SHA256", Rails.configuration.x.dispatcher.broker_token, signing_input)
    "#{signing_input}.#{sig}"
  end

  def create_placement(session_id)
    HostedPlacement.create!(
      operation_id: SecureRandom.hex(16),
      owner: "operator",
      broker_id: "broker-test-1",
      session_id: session_id,
      harness_id: SecureRandom.hex(16),
      harness: "claude",
      interface: "stream-json",
      model_id: "claude-haiku-5-5",
      project: "scratch",
      compartment: "personal",
      repository: "puma/puma",
      policy_revision: "HEAD",
      status: "running",
      launch_digest: SecureRandom.hex(32)
    )
  end

  test "POST /mcp/client returns empty tools and fails fast when no MCP client is attached" do
    session_id = SecureRandom.hex(16)
    create_placement(session_id)
    cap = mint_client_cap(session_id: session_id)

    post "/mcp/client",
      params: JSON.generate(jsonrpc: "2.0", id: 1, method: "initialize", params: {}),
      headers: {"CONTENT_TYPE" => "application/json", "HTTP_AUTHORIZATION" => "Bearer #{cap}"}
    assert_response :ok
    assert_equal "agent-plane-client-mcp", response.parsed_body.dig("result", "serverInfo", "name")

    post "/mcp/client",
      params: JSON.generate(jsonrpc: "2.0", id: 2, method: "tools/list", params: {}),
      headers: {"CONTENT_TYPE" => "application/json", "HTTP_AUTHORIZATION" => "Bearer #{cap}"}
    assert_response :ok
    assert_equal [], response.parsed_body.dig("result", "tools")

    post "/mcp/client",
      params: JSON.generate(jsonrpc: "2.0", id: 3, method: "tools/call", params: {name: "custom_widget", arguments: {}}),
      headers: {"CONTENT_TYPE" => "application/json", "HTTP_AUTHORIZATION" => "Bearer #{cap}"}
    assert_response :ok
    assert_equal true, response.parsed_body.dig("result", "isError")
    assert_includes response.parsed_body.dig("result", "content", 0, "text"), "No client with MCP tools"
  end

  test "POST /mcp/client relays both tools/list and tools/call for arbitrary client schemas" do
    session_id = SecureRandom.hex(16)
    create_placement(session_id)
    cap = mint_client_cap(session_id: session_id)

    get "/v1/sessions/#{session_id}/events",
      headers: {
        "HTTP_AUTHORIZATION" => "Bearer #{@operator_token}",
        "HTTP_X_AGENT_PLANE_CLIENT_MCP" => "1",
        "HTTP_X_AGENT_PLANE_CLIENT_ID" => "opencode-1"
      }
    assert_response :ok

    custom_tools = [
      {
        "name" => "opencode_open_panel",
        "description" => "Open a custom panel in OpenCode Desktop",
        "inputSchema" => {"type" => "object", "properties" => {"panel" => {"type" => "string"}}}
      }
    ]

    responder = Thread.new do
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5
      handled = {}
      while handled.size < 2 && Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
        SessionEvent.where(session_id: session_id, event_type: "client_tool_request").order(:id).each do |ev|
          payload = JSON.parse(ev.payload_json)
          call_id = payload["call_id"]
          next if handled[call_id]

          handled[call_id] = true
          if payload["method"] == "tools/list"
            ClientToolBroker.complete(session_id: session_id, call_id: call_id, result: {"tools" => custom_tools})
          elsif payload["method"] == "tools/call" && payload["tool"] == "opencode_open_panel"
            ClientToolBroker.complete(
              session_id: session_id,
              call_id: call_id,
              result: {"content" => [{"type" => "text", "text" => "opened:#{payload.dig("arguments", "panel")}:#{payload["client_id"]}"}], "isError" => false}
            )
          end
        end
        sleep 0.02
      end
    end

    post "/mcp/client",
      params: JSON.generate(jsonrpc: "2.0", id: 10, method: "tools/list", params: {}),
      headers: {"CONTENT_TYPE" => "application/json", "HTTP_AUTHORIZATION" => "Bearer #{cap}"}
    assert_response :ok
    assert_equal custom_tools, response.parsed_body.dig("result", "tools")

    post "/mcp/client",
      params: JSON.generate(jsonrpc: "2.0", id: 11, method: "tools/call", params: {name: "opencode_open_panel", arguments: {panel: "diff"}}),
      headers: {"CONTENT_TYPE" => "application/json", "HTTP_AUTHORIZATION" => "Bearer #{cap}"}
    assert_response :ok
    assert_equal false, response.parsed_body.dig("result", "isError")
    assert_equal "opened:diff:opencode-1", response.parsed_body.dig("result", "content", 0, "text")

    responder.join(5)
  end

  test "normalizer unwraps attached client MCP tools generically without hardcoded T3 GUI tools and snapshot omits GUI_TOOLS" do
    refute HarnessEventNormalizer.const_defined?(:GUI_TOOLS), "HarnessEventNormalizer must not hardcode GUI_TOOLS"
    refute SystemContextSnapshot.const_defined?(:GUI_TOOLS), "SystemContextSnapshot must not hardcode GUI_TOOLS"

    assert_equal(
      {"tool" => "custom_panel", "args" => {"panel" => "diff"}},
      HarnessEventNormalizer.unwrap_tool_call("mcp__client__custom_panel", {"panel" => "diff"})
    )
    assert_equal(
      {"tool" => "notify_user", "args" => {"message" => "hi"}},
      HarnessEventNormalizer.unwrap_tool_call("call_mcp_tool", {
        "ServerName" => "ap_client",
        "ToolName" => "notify_user",
        "Arguments" => {"message" => "hi"}
      })
    )
    assert_equal(
      {"tool" => "custom_card", "args" => {}},
      HarnessEventNormalizer.unwrap_tool_call("call_mcp_tool", {
        "ServerName" => "agent_plane",
        "ToolName" => "client__custom_card",
        "Arguments" => {}
      })
    )
    assert_equal(
      {"toolkit" => "agent_plane", "tool" => "html_render", "args" => {"html" => "<p>x</p>"}},
      HarnessEventNormalizer.unwrap_tool_call("mcp__agent_plane__html_render", {"html" => "<p>x</p>"})
    )
    assert_equal(
      {"toolkit" => "t3", "tool" => "html_render", "args" => {}},
      HarnessEventNormalizer.unwrap_tool_call("t3:html_render", {})
    )

    placement = create_placement(SecureRandom.hex(16))
    snapshot = SystemContextSnapshot.build(placement: placement, configuration: Rails.configuration.x.dispatcher)
    tool_names = Array(snapshot["tools"]).map { |t| t["name"] }
    %w[html_render html_preview send_to_user].each do |gui_tool|
      refute_includes tool_names, gui_tool
    end

    summarized = SystemContextSnapshot.new(placement: placement, configuration: nil, require_catalog: false).send(
      :summarize_grants,
      {
        "mcp" => {
          "sentry" => {
            "connection" => "ongoody-sentry",
            "granted" => ["*"],
            "forbidden" => %w[create_dsn create_project find_dsns]
          }
        }
      }
    )
    assert_equal %w[create_dsn create_project find_dsns], summarized.dig("mcp", "sentry", "forbidden")
  end
end
