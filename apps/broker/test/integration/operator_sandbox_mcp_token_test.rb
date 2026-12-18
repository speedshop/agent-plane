require_relative "../support/placements_test_case"

class OperatorSandboxMcpTokenTest < PlacementsTest
  setup do
    McpToken.delete_all
    IdentityToken.delete_all
    ServiceIdentity.delete_all
    SandboxLease.delete_all

    @operator_token = SecureRandom.hex(24)
    @env["BROKER_OPERATOR_TOKEN"] = @operator_token
    configure
  end

  teardown do
    McpToken.delete_all
    IdentityToken.delete_all
    ServiceIdentity.delete_all
    SandboxLease.delete_all
  end

  def operator_headers(token = @operator_token)
    {
      "Authorization" => "Bearer #{token}",
      "Content-Type" => "application/json"
    }
  end

  test "operator bearer auth mints sandbox-scoped MCP token for read_file, write_file, and exec" do
    session_id = SecureRandom.hex(16)
    sandbox_id = SecureRandom.hex(16)

    post "/v1/mcp/operator_tokens",
      params: JSON.generate(session_id: session_id, sandbox_id: sandbox_id),
      headers: {"Content-Type" => "application/json"}
    assert_response :unauthorized

    post "/v1/mcp/operator_tokens",
      params: JSON.generate(session_id: session_id, sandbox_id: sandbox_id, ttl_seconds: 600),
      headers: operator_headers
    assert_response :created

    issued = response.parsed_body
    raw_token = issued.fetch("token")
    assert raw_token.start_with?("ap_mcp_")
    assert_equal "sandbox", issued["toolkit"]
    assert_equal %w[read_file write_file exec], issued["allowed_tools"]
    assert_equal sandbox_id, issued["sandbox_id"]
    assert_equal sandbox_id, issued.dig("sandbox_grant", "default_sandbox_id")

    audit = AuditEntry.where(session_id: session_id, actor: "operator", action: "create_operator_token").last
    assert audit, "expected operator audit log entry"
    assert_equal "allowed", audit.outcome

    post "/v1/services",
      params: JSON.generate(
        service_id: "mcp-gw-op-test",
        service_kind: "mcp-gateway",
        allowed_audiences: %w[broker]
      ),
      headers: headers
    assert_response :created
    gw_token = response.parsed_body.fetch("token")

    post "/v1/tokens/exchange",
      params: JSON.generate(session_token: raw_token, target_audience: "broker"),
      headers: {"Authorization" => "Bearer #{gw_token}", "Content-Type" => "application/json"}
    assert_response :created
    exchanged = response.parsed_body.fetch("token")

    %w[read_file write_file exec].each do |tool_name|
      post "/v1/mcp/authorize",
        params: JSON.generate(
          mcp_token: raw_token,
          toolkit: "sandbox",
          method: "tools/call",
          tool_name: tool_name
        ),
        headers: {"Authorization" => "Bearer #{exchanged}", "Content-Type" => "application/json"}
      assert_response :success
      assert_equal true, response.parsed_body["authorized"]
    end

    post "/v1/mcp/authorize",
      params: JSON.generate(
        mcp_token: raw_token,
        toolkit: "sandbox",
        method: "tools/call",
        tool_name: "create_sandbox"
      ),
      headers: {"Authorization" => "Bearer #{exchanged}", "Content-Type" => "application/json"}
    assert_response :forbidden

    post "/v1/identities/session/#{session_id}/close", headers: headers
    assert_response :success

    post "/v1/tokens/exchange",
      params: JSON.generate(session_token: raw_token, target_audience: "broker"),
      headers: {"Authorization" => "Bearer #{gw_token}", "Content-Type" => "application/json"}
    assert_response :unauthorized
    assert_equal "identity_closed", response.parsed_body["error"]
  end
end
