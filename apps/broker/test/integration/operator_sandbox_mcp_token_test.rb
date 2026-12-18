require_relative "../support/placements_test_case"

class OperatorSandboxMcpTokenTest < PlacementsTest
  setup do
    McpToken.delete_all
    IdentityToken.delete_all
    ServiceIdentity.delete_all
    SandboxLease.delete_all
    HarnessLease.delete_all

    @operator_token = SecureRandom.hex(24)
    @env["BROKER_OPERATOR_TOKEN"] = @operator_token
    configure
  end

  teardown do
    McpToken.delete_all
    IdentityToken.delete_all
    ServiceIdentity.delete_all
    SandboxLease.delete_all
    HarnessLease.delete_all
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

  test "operator sandbox token exchanges and authorizes even when harness session lease is inactive" do
    session_id = SecureRandom.hex(16)
    sandbox_id = SecureRandom.hex(16)

    HarnessLease.create!(
      operation_id: SecureRandom.hex(16),
      harness_id: SecureRandom.hex(16),
      launch_digest: SecureRandom.hex(32),
      project: @env.fetch("BROKER_PROJECT"),
      compartment: @env.fetch("BROKER_COMPARTMENT"),
      repository: @env.fetch("BROKER_REPOSITORY"),
      policy_revision: @env.fetch("BROKER_POLICY_REVISION"),
      template: "github",
      harness: "claude",
      interface: "stream-json",
      session_id: session_id,
      model_id: "claude-sonnet-4-6",
      runtime_id: @env.fetch("BROKER_RUNTIME_ID"),
      provisioner_url: @provider.origin,
      cpus: 1,
      memory_mib: 1536,
      status: "suspended",
      expires_at: Time.now.to_i + 600
    )

    sandbox_lease = SandboxLease.create!(
      sandbox_id: sandbox_id,
      workspace_id: sandbox_id,
      session_id: session_id,
      operation_id: SecureRandom.hex(16),
      launch_digest: SecureRandom.hex(32),
      project: @env.fetch("BROKER_PROJECT"),
      compartment: @env.fetch("BROKER_COMPARTMENT"),
      repository: @env.fetch("BROKER_REPOSITORY"),
      policy_revision: @env.fetch("BROKER_POLICY_REVISION"),
      runtime_id: @env.fetch("BROKER_RUNTIME_ID"),
      provisioner_url: @provider.origin,
      cpus: 2,
      memory_mib: 2048,
      status: "running",
      expires_at: Time.now.to_i + 3600
    )

    post "/v1/services",
      params: JSON.generate(
        service_id: "mcp-gw-op-suspended",
        service_kind: "mcp-gateway",
        allowed_audiences: %w[broker]
      ),
      headers: headers
    assert_response :created
    gw_token = response.parsed_body.fetch("token")

    post "/v1/mcp/operator_tokens",
      params: JSON.generate(session_id: session_id, sandbox_id: sandbox_id, ttl_seconds: 600),
      headers: operator_headers
    assert_response :created
    raw_token = response.parsed_body.fetch("token")

    post "/v1/tokens/exchange",
      params: JSON.generate(session_token: raw_token, target_audience: "broker"),
      headers: {"Authorization" => "Bearer #{gw_token}", "Content-Type" => "application/json"}
    assert_response :created
    exchanged = response.parsed_body.fetch("token")
    assert_equal "sandbox", response.parsed_body["identity_type"]
    assert_equal sandbox_id, response.parsed_body["identity_id"]

    post "/v1/mcp/authorize",
      params: JSON.generate(
        mcp_token: raw_token,
        toolkit: "sandbox",
        method: "tools/call",
        tool_name: "read_file"
      ),
      headers: {"Authorization" => "Bearer #{exchanged}", "Content-Type" => "application/json"}
    assert_response :success
    assert_equal true, response.parsed_body["authorized"]

    sandbox_lease.update!(status: "suspended")
    post "/v1/tokens/exchange",
      params: JSON.generate(session_token: raw_token, target_audience: "broker"),
      headers: {"Authorization" => "Bearer #{gw_token}", "Content-Type" => "application/json"}
    assert_response :unauthorized
    assert_equal "identity_closed", response.parsed_body["error"]
  end
end
