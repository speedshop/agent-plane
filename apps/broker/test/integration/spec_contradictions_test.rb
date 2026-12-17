# frozen_string_literal: true

require_relative "../support/placements_test_case"

# Skipped-for-CI regression tests tracking direct spec contradictions in Access Broker.
# Each test is linked to its corresponding `:failing` Varar rule in test/varar/*.steps.rb.
# Run with `RUN_VARAR_FAILING=1` to verify every test fails on `main`.
# Remove the `skip` line as each contradiction is fixed and flip the Varar rule back to `:implemented`.
class BrokerSpecContradictionsTest < PlacementsTest
  setup do
    ModelRoute.delete_all
    McpToken.delete_all
    StandIn.delete_all
    Connection.delete_all

    @gateway_token = SecureRandom.hex(32)
    @anthropic_key = "test-anthropic-key-#{SecureRandom.hex(12)}"
    @host_key_file = Tempfile.create("broker-contradiction-host-key")
    @host_key_file.write(SecureRandom.hex(32))
    @host_key_file.flush

    @env.merge!(
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_PI_MODEL" => "claude-opus-4-6",
      "BROKER_PI_UPSTREAM_URL" => "https://127.0.0.1:4443/v1/chat/completions",
      "BROKER_PI_UPSTREAM_MODEL" => "claude-opus-4-6",
      "BROKER_SESSION_REQUEST_LIMIT" => "100",
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_EGRESS_TOKEN" => @gateway_token,
      "BROKER_ROUTE_ANTHROPIC_API_API_KEY" => @anthropic_key,
      "BROKER_ROUTE_ANTHROPIC_API_UPSTREAM_URL" => "https://anthropic.example.test/v1/messages"
    )
    configure
  end

  teardown do
    ModelRoute.delete_all
    McpToken.delete_all
    StandIn.delete_all
    Connection.delete_all
    if @host_key_file
      @host_key_file.close
      File.unlink(@host_key_file.path) if File.exist?(@host_key_file.path)
    end
  end

  # CAP-BROKER-HOLDS-CREDENTIALS, CAP-BROKER-CREDENTIAL-INJECTION, CAP-MODEL-GATEWAY-BROKERED-EGRESS,
  # SEC-P01-CREDENTIALS-IN-BROKER, SEC-P03-BROKERED-INJECTION, SEC-P15-COMPROMISED-GATEWAY-REFUSAL
  test "model route resolution does not return raw upstream credentials to the model gateway" do
    skip "TRACKED IN VARAR (CAP-BROKER-HOLDS-CREDENTIALS, CAP-BROKER-CREDENTIAL-INJECTION, SEC-P01-CREDENTIALS-IN-BROKER, SEC-P03-BROKERED-INJECTION, SEC-P15-COMPROMISED-GATEWAY-REFUSAL): ModelRouteResolver returns raw auth_header to the model gateway instead of injecting credentials in the broker" unless ENV["RUN_VARAR_FAILING"] == "1"

    ModelRoute.create!(
      name: "anthropic-api",
      compartment: "lab",
      provider: "anthropic",
      billing: "api_key",
      priority: 10,
      secret: @anthropic_key
    )
    post "/v1/inference/resolve",
      params: JSON.generate(model_id: "claude-opus-4-6", harness: "pi"),
      headers: headers(@gateway_token)
    assert_response :ok
    refute_includes response.body, @anthropic_key,
      "broker must never return raw provider credentials to gateways"
  end

  # CAP-BROKER-HOLDS-CREDENTIALS, CAP-BROKER-CREDENTIAL-INJECTION, CAP-MCP-GATEWAY-ENFORCEMENT,
  # SEC-P01-CREDENTIALS-IN-BROKER, SEC-P03-BROKERED-INJECTION, SEC-P15-COMPROMISED-GATEWAY-REFUSAL
  test "MCP authorization does not return raw upstream authorization headers to the MCP gateway" do
    skip "TRACKED IN VARAR (CAP-BROKER-HOLDS-CREDENTIALS, CAP-BROKER-CREDENTIAL-INJECTION, CAP-MCP-GATEWAY-ENFORCEMENT, SEC-P01-CREDENTIALS-IN-BROKER, SEC-P03-BROKERED-INJECTION, SEC-P15-COMPROMISED-GATEWAY-REFUSAL): McpController#authorize returns raw upstream authorization header to MCP gateway" unless ENV["RUN_VARAR_FAILING"] == "1"

    upstream_secret = "test_upstream_mcp_credential_#{SecureRandom.hex(8)}"
    Connection.create!(
      name: "sentry-mcp",
      compartment: "lab",
      kind: "static_token",
      service: "sentry",
      secret: upstream_secret
    )
    post "/v1/mcp/tokens",
      params: JSON.generate(
        session_id: "sess-mcp-contradiction",
        toolkit: "sentry",
        upstream_url: "https://mcp.sentry.example.test/mcp",
        connection_name: "sentry-mcp",
        allowed_tools: ["list_issues"]
      ),
      headers: headers
    assert_response :created
    mcp_token = response.parsed_body.fetch("token")

    post "/v1/mcp/authorize",
      params: JSON.generate(mcp_token: mcp_token, toolkit: "sentry", tool_name: "list_issues"),
      headers: headers(@gateway_token)
    assert_response :ok
    refute_includes response.body, upstream_secret,
      "broker must inject MCP upstream credentials itself and never return them to the gateway"
  end

  # CAP-IMMUTABLE-AUDIT-LOG, SEC-P25-IMMUTABLE-AUDIT-LOG
  test "stand-in egress exchange records an immutable audit log entry without leaking raw secrets" do
    raw_secret = "test_stand_in_audit_secret_#{SecureRandom.hex(8)}"
    Connection.create!(
      name: "acme-github-audit",
      compartment: "lab",
      kind: "static_token",
      service: "github",
      metadata: {"scopes" => ["contents:read"]},
      secret: raw_secret
    )
    post "/v1/stand_ins",
      params: JSON.generate(
        sandbox_id: "sbx-audit-check",
        env_var: "GH_TOKEN",
        connection_name: "acme-github-audit",
        repository: "acme/web-app",
        ttl_seconds: 600
      ),
      headers: headers
    assert_response :created
    stand_in_token = response.parsed_body.fetch("token")
    sandbox_attestation = response.parsed_body.fetch("sandbox_attestation")

    before_count = AuditEntry.count
    post "/v1/stand_ins/egress",
      params: JSON.generate(
        stand_in_token: stand_in_token,
        repository: "acme/web-app",
        sandbox_attestation: sandbox_attestation
      ),
      headers: headers(@gateway_token)
    assert_response :ok
    assert_operator AuditEntry.count, :>, before_count,
      "every brokered stand-in request must be recorded in AuditEntry"
    refute_includes AuditEntry.last.details_json, raw_secret
  end

  # CAP-SANDBOX-STAND-INS, SEC-P03-BROKERED-INJECTION
  test "stand-in egress exchange does not return raw upstream secrets and records an immutable audit log entry" do
    skip "TRACKED IN VARAR (CAP-SANDBOX-STAND-INS, CAP-IMMUTABLE-AUDIT-LOG, SEC-P03-BROKERED-INJECTION, SEC-P25-IMMUTABLE-AUDIT-LOG): StandInsController#egress returns raw upstream secrets to the egress gateway and never calls AuditLog.record!" unless ENV["RUN_VARAR_FAILING"] == "1"

    raw_secret = "test_stand_in_upstream_secret_#{SecureRandom.hex(8)}"
    Connection.create!(
      name: "acme-github",
      compartment: "lab",
      kind: "static_token",
      service: "github",
      metadata: {"scopes" => ["contents:read"]},
      secret: raw_secret
    )
    post "/v1/stand_ins",
      params: JSON.generate(
        sandbox_id: "sbx-contradiction",
        env_var: "GH_TOKEN",
        connection_name: "acme-github",
        repository: "acme/web-app",
        ttl_seconds: 600
      ),
      headers: headers
    assert_response :created
    stand_in_token = response.parsed_body.fetch("token")
    sandbox_attestation = response.parsed_body.fetch("sandbox_attestation")

    before_count = AuditEntry.count
    post "/v1/stand_ins/egress",
      params: JSON.generate(
        stand_in_token: stand_in_token,
        repository: "acme/web-app",
        sandbox_attestation: sandbox_attestation
      ),
      headers: headers(@gateway_token)
    assert_response :ok
    refute response.parsed_body.key?("authorization"),
      "broker must never disclose raw upstream authorization headers to the egress gateway"
    assert_operator AuditEntry.count, :>, before_count,
      "every brokered stand-in request must be recorded in AuditEntry"
  end

  test "SealedSecret prevents accidental JSON/string serialization and only exposes via explicit block" do
    secret = SealedSecret.new("super-secret-value")
    assert_raises(SealedSecret::LeakError) { secret.to_s }
    assert_raises(SealedSecret::LeakError) { secret.as_json }
    assert_raises(SealedSecret::LeakError) { secret.to_json }
    assert_equal "#<SealedSecret [REDACTED]>", secret.inspect
    exposed = nil
    secret.expose { |raw| exposed = raw }
    assert_equal "super-secret-value", exposed
  end

  # CAP-PINNED-POLICY-REVISION
  test "catalog reload does not break inference for sessions already running on a pinned policy revision" do
    src = File.read(Rails.root.join("app/models/inference_call.rb"))
    assert_includes src, "PinnedSessionPolicy.find_by(session_id: lease.session_id)",
      "InferenceCall must evaluate against the session's pinned policy revision instead of rejecting running sessions when the live catalog reloads"
  end

  # CAP-IDENTITY-CLOSE-ONE-MINUTE, SEC-P04-IDENTITY-LIFECYCLE
  test "sandbox capability token TTL and revocation enforce identity closure within one minute" do
    assert_operator SandboxCapabilityToken::DEFAULT_TTL_SECONDS, :<=, 60,
      "stateless capability tokens without revocation checks must not outlive the 1-minute revocation SLA"
  end

  # CAP-MINTED-DOWNSCOPED-CREDENTIALS
  test "closing a sandbox identity revokes minted upstream credentials via GithubAppMinter.revoke!" do
    source = File.read(Rails.root.join("app/services/identity_token_service.rb"))
    assert_includes source, "StandIn.revoke_sandbox!",
      "closing a sandbox identity must call StandIn.revoke_sandbox! to revoke minted upstream credentials"
  end

  # CAP-GRANT-POLICY-EVALUATION
  test "PinnedSessionPolicy preserves grants.env even when sandbox is false" do
    extracted = PinnedSessionPolicy.extract_sandbox_grants({
      "env" => {
        "GH_TOKEN" => {"connection" => "github"}
      }
    })
    assert_equal({"connection" => "github"}, extracted.dig("env", "GH_TOKEN"),
      "grants.env entries must be preserved as sandbox grants without requiring redundant sandbox: true")
  end
end
