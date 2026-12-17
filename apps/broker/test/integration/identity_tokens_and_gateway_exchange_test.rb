require_relative "../support/placements_test_case"

class IdentityTokensAndGatewayExchangeTest < PlacementsTest
  setup do
    @provider.stop
    @provider = LoopbackProvisioner.new do |request|
      if request.path.include?("/revoke")
        ["200 OK", JSON.generate(status: "revoked")]
      else
        claims = payload(request.body.fetch("lease"))
        ["200 OK", JSON.generate(sandbox_id: claims.fetch("sub"), status: "running")]
      end
    end
    @env["BROKER_PROVISIONER_URL"] = @provider.origin
    configure

    IdentityToken.delete_all
    ServiceIdentity.delete_all
    McpToken.delete_all
    DynamicSecret.delete_all
    Connection.delete_all
    PinnedSessionPolicy.delete_all
  end

  teardown do
    IdentityToken.delete_all
    ServiceIdentity.delete_all
    McpToken.delete_all
    DynamicSecret.delete_all
    Connection.delete_all
    PinnedSessionPolicy.delete_all
  end

  test "short-lived identity tokens enforce <=60s TTL, renew while open, and refuse immediately after close" do
    session_id = "sess-short-#{SecureRandom.hex(6)}"

    # Reject TTL > 60s and TTL < 1s
    post "/v1/tokens", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      audience: "model-gateway",
      ttl_seconds: 61
    ), headers: headers
    assert_response :bad_request
    assert_equal "invalid_ttl", response.parsed_body["error"]

    post "/v1/tokens", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      audience: "model-gateway",
      ttl_seconds: 0
    ), headers: headers
    assert_response :bad_request
    assert_equal "invalid_ttl", response.parsed_body["error"]

    # Issue a short-lived token (<= 60s)
    post "/v1/tokens", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      audience: "model-gateway",
      ttl_seconds: 45
    ), headers: headers
    assert_response :created
    body = response.parsed_body
    raw_token = body.fetch("token")
    assert raw_token.start_with?(IdentityToken::TOKEN_PREFIX)
    assert_equal 60, body.fetch("max_ttl_seconds")
    assert_equal "model-gateway", body.fetch("audience")
    assert_equal session_id, body.fetch("session_id")

    tok = IdentityToken.find_by!(token_id: body.fetch("token_id"))
    assert_operator (tok.expires_at - tok.created_at), :<=, 60.0

    # Verify succeeds for matching audience
    post "/v1/tokens/verify", params: JSON.generate(
      token: raw_token,
      expected_audience: "model-gateway"
    ), headers: headers
    assert_response :ok
    assert_equal true, response.parsed_body["valid"]

    # Renew succeeds while identity is open
    post "/v1/tokens/renew", params: JSON.generate(ttl_seconds: 60), headers: headers(raw_token)
    assert_response :ok
    renewed_token = response.parsed_body.fetch("token")
    refute_equal raw_token, renewed_token
    assert_equal "model-gateway", response.parsed_body.fetch("audience")

    # Verify renewed token works
    post "/v1/tokens/verify", params: JSON.generate(
      token: renewed_token,
      expected_audience: "model-gateway"
    ), headers: headers
    assert_response :ok

    # Close the identity: immediately revokes all active tokens and guarantees <=60s propagation
    post "/v1/identities/session/#{session_id}/close", headers: headers
    assert_response :ok
    close_body = response.parsed_body
    assert_equal true, close_body["closed"]
    assert_equal 60, close_body["max_propagation_seconds"]
    assert_operator close_body["revoked_tokens"], :>=, 2

    # Both original and renewed tokens are immediately refused on verify and renew
    [raw_token, renewed_token].each do |t|
      post "/v1/tokens/verify", params: JSON.generate(
        token: t,
        expected_audience: "model-gateway"
      ), headers: headers
      assert_response :unauthorized
      assert_equal "identity_closed", response.parsed_body["error"]

      post "/v1/tokens/renew", params: JSON.generate(ttl_seconds: 30), headers: headers(t)
      assert_response :unauthorized
      assert_equal "identity_closed", response.parsed_body["error"]
    end

    # Raw token values are never written to audit_entries
    audit_payloads = AuditEntry.where(session_id: session_id).pluck(:details_json).join("\n")
    refute_includes audit_payloads, raw_token
    refute_includes audit_payloads, renewed_token
  end

  test "expired token is refused on verify and renew, enforcing the 1-minute upper bound" do
    session_id = "sess-exp-#{SecureRandom.hex(6)}"

    post "/v1/tokens", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      audience: "egress-gateway",
      ttl_seconds: 30
    ), headers: headers
    assert_response :created
    raw_token = response.parsed_body.fetch("token")
    tok = IdentityToken.find_by!(token_id: response.parsed_body.fetch("token_id"))

    # Simulate 61 seconds passing (past the 1-minute ceiling)
    tok.update!(expires_at: 2.seconds.ago)

    post "/v1/tokens/verify", params: JSON.generate(
      token: raw_token,
      expected_audience: "egress-gateway"
    ), headers: headers
    assert_response :unauthorized
    assert_equal "token_expired", response.parsed_body["error"]

    post "/v1/tokens/renew", params: JSON.generate(ttl_seconds: 30), headers: headers(raw_token)
    assert_response :unauthorized
    assert_equal "token_expired", response.parsed_body["error"]
  end

  test "strict audience binding rejects cross-service token replay" do
    session_id = "sess-aud-#{SecureRandom.hex(6)}"

    post "/v1/tokens", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      audience: "model-gateway",
      ttl_seconds: 60
    ), headers: headers
    assert_response :created
    model_token = response.parsed_body.fetch("token")

    # Accepted at model-gateway
    post "/v1/tokens/verify", params: JSON.generate(
      token: model_token,
      expected_audience: "model-gateway"
    ), headers: headers
    assert_response :ok

    # Rejected at mcp-gateway and broker
    %w[mcp-gateway broker egress-gateway provisioner].each do |wrong_audience|
      post "/v1/tokens/verify", params: JSON.generate(
        token: model_token,
        expected_audience: wrong_audience
      ), headers: headers
      assert_response :forbidden
      assert_equal "invalid_audience", response.parsed_body["error"]
    end
  end

  test "dual-principal gateway token exchange binds both gateway and session, caps expiry, and revokes on either side" do
    session_id = "sess-exch-#{SecureRandom.hex(6)}"

    # Register two gateways with distinct service identities
    post "/v1/services", params: JSON.generate(
      service_id: "mcp-gateway",
      service_kind: "mcp-gateway",
      allowed_audiences: ["broker"]
    ), headers: headers
    assert_response :created
    mcp_gw_token = response.parsed_body.fetch("token")

    post "/v1/services", params: JSON.generate(
      service_id: "model-gateway",
      service_kind: "model-gateway",
      allowed_audiences: ["broker"]
    ), headers: headers
    assert_response :created
    model_gw_token = response.parsed_body.fetch("token")

    # Issue a session token specifically for mcp-gateway with 20s TTL
    post "/v1/tokens", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      audience: "mcp-gateway",
      ttl_seconds: 20
    ), headers: headers
    assert_response :created
    session_for_mcp_token = response.parsed_body.fetch("token")
    source_record = IdentityToken.find_by!(token_id: response.parsed_body.fetch("token_id"))

    # model-gateway CANNOT exchange a token issued for mcp-gateway
    post "/v1/tokens/exchange", params: JSON.generate(
      session_token: session_for_mcp_token,
      target_audience: "broker"
    ), headers: headers(model_gw_token)
    assert_response :forbidden
    assert_equal "invalid_audience", response.parsed_body["error"]

    # mcp-gateway exchanges the session token for a dual-principal broker token
    post "/v1/tokens/exchange", params: JSON.generate(
      session_token: session_for_mcp_token,
      target_audience: "broker",
      ttl_seconds: 60
    ), headers: headers(mcp_gw_token)
    assert_response :created
    exchanged_body = response.parsed_body
    exchanged_token = exchanged_body.fetch("token")
    assert_equal true, exchanged_body["dual_principal"]
    assert_equal "mcp-gateway", exchanged_body["act_as_gateway"]
    assert_equal session_id, exchanged_body["session_id"]
    assert_equal "broker", exchanged_body["audience"]

    # Exchanged token expires no later than the session's original token
    exchanged_record = IdentityToken.find_by!(token_id: exchanged_body.fetch("token_id"))
    assert_operator exchanged_record.expires_at, :<=, source_record.expires_at + 0.001

    # Direct renewal of exchanged token is refused (gateway must re-exchange from live session)
    post "/v1/tokens/renew", params: JSON.generate(ttl_seconds: 30), headers: headers(exchanged_token)
    assert_response :forbidden
    assert_equal "exchanged_token_cannot_renew", response.parsed_body["error"]

    # Broker verifies the dual-principal token while both gateway and session are active
    post "/v1/tokens/verify", params: JSON.generate(
      token: exchanged_token,
      expected_audience: "broker"
    ), headers: headers
    assert_response :ok
    assert_equal "mcp-gateway", response.parsed_body.dig("token", "act_as_gateway")

    # Revoking the gateway immediately invalidates the exchanged token
    post "/v1/services/mcp-gateway/revoke", headers: headers
    assert_response :ok

    post "/v1/tokens/verify", params: JSON.generate(
      token: exchanged_token,
      expected_audience: "broker"
    ), headers: headers
    assert_response :unauthorized
    assert_equal "identity_closed", response.parsed_body["error"]

    # Revoked gateway can no longer exchange new session tokens
    post "/v1/tokens/exchange", params: JSON.generate(
      session_token: session_for_mcp_token,
      target_audience: "broker"
    ), headers: headers(mcp_gw_token)
    assert_response :unauthorized
    assert_equal "gateway_identity_closed", response.parsed_body["error"]

    # Also verify revoking the session invalidates an exchanged token from an active gateway
    post "/v1/services", params: JSON.generate(
      service_id: "mcp-gateway-2",
      service_kind: "mcp-gateway",
      allowed_audiences: ["broker"]
    ), headers: headers
    assert_response :created
    gw2_token = response.parsed_body.fetch("token")

    post "/v1/tokens", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      audience: "mcp-gateway-2",
      ttl_seconds: 60
    ), headers: headers
    assert_response :created
    sess_tok_2 = response.parsed_body.fetch("token")

    post "/v1/tokens/exchange", params: JSON.generate(
      session_token: sess_tok_2,
      target_audience: "broker"
    ), headers: headers(gw2_token)
    assert_response :created
    exchanged_2 = response.parsed_body.fetch("token")

    post "/v1/sessions/#{session_id}/revoke", headers: headers
    assert_response :ok
    assert_operator response.parsed_body["revoked_identity_tokens"], :>=, 2
    assert_equal 60, response.parsed_body["max_propagation_seconds"]

    post "/v1/tokens/verify", params: JSON.generate(
      token: exchanged_2,
      expected_audience: "broker"
    ), headers: headers
    assert_response :unauthorized
    assert_equal "identity_closed", response.parsed_body["error"]
  end

  test "compromised MCP gateway forwarding ungranted or spoofed calls is refused with 403 and audited" do
    session_a = "sess-mcp-a-#{SecureRandom.hex(6)}"
    session_b = "sess-mcp-b-#{SecureRandom.hex(6)}"
    ungranted_session = "sess-no-grants-#{SecureRandom.hex(6)}"

    # Register mcp-gateway service identity
    post "/v1/services", params: JSON.generate(
      service_id: "mcp-gateway",
      service_kind: "mcp-gateway",
      allowed_audiences: ["broker"]
    ), headers: headers
    assert_response :created
    gw_token = response.parsed_body.fetch("token")

    # Create a connection for sentry
    Connection.create!(
      name: "sentry-prod",
      compartment: "lab",
      kind: "static_token",
      service: "sentry",
      secret_value: "sentry-secret-value-123",
      metadata_json: JSON.generate("upstream_url" => "https://sentry.example.com/mcp")
    )

    # Pin grants for session_a: ONLY sentry list_issues is granted; delete_issue is forbidden
    PinnedSessionPolicy.pin!(
      session_id: session_a,
      compartment: "lab",
      project: "example",
      repository: "git/git",
      policy_revision: "revision-1",
      template_name: "coder",
      resolved_grants: {
        "mcp" => {
          "sentry" => {
            "connection" => "sentry-prod",
            "granted" => ["list_issues"],
            "forbidden" => ["delete_issue"]
          }
        }
      }
    )

    # Raw gateway service token (without exchanging session token) is refused
    post "/v1/mcp/authorize", params: JSON.generate(
      server: "sentry",
      tool: "list_issues",
      method: "tools/call"
    ), headers: headers(gw_token)
    assert_response :forbidden
    assert_equal "gateway_exchange_required", response.parsed_body["error"]

    # Identity with NO grants permits nothing (refused with 403 grant_denied)
    exchanged_ungranted = issue_and_exchange(session_id: ungranted_session, gateway_id: "mcp-gateway", gateway_token: gw_token)
    post "/v1/mcp/authorize", params: JSON.generate(
      server: "sentry",
      tool: "list_issues",
      method: "tools/call"
    ), headers: headers(exchanged_ungranted)
    assert_response :forbidden
    assert_equal "grant_denied", response.parsed_body["error"]

    # Exchange session_a's token for a dual-principal broker token
    exchanged_a = issue_and_exchange(session_id: session_a, gateway_id: "mcp-gateway", gateway_token: gw_token)

    # 1. Granted tool succeeds
    post "/v1/mcp/authorize", params: JSON.generate(
      server: "sentry",
      tool: "list_issues",
      method: "tools/call"
    ), headers: headers(exchanged_a)
    assert_response :ok
    assert_equal true, response.parsed_body["authorized"]
    assert_equal session_a, response.parsed_body["session_id"]
    assert_equal "mcp-gateway", response.parsed_body["gateway"]
    assert_equal true, response.parsed_body["credential_configured"]
    refute response.parsed_body.key?("authorization")
    refute_includes response.body, "sentry-secret-value-123"

    # 2. Compromised gateway forwards an ungranted tool on sentry -> 403 grant_denied
    post "/v1/mcp/authorize", params: JSON.generate(
      server: "sentry",
      tool: "create_release",
      method: "tools/call"
    ), headers: headers(exchanged_a)
    assert_response :forbidden
    assert_equal "grant_denied", response.parsed_body["error"]

    # 3. Compromised gateway forwards a forbidden tool on sentry -> 403 grant_denied
    post "/v1/mcp/authorize", params: JSON.generate(
      server: "sentry",
      tool: "delete_issue",
      method: "tools/call"
    ), headers: headers(exchanged_a)
    assert_response :forbidden
    assert_equal "grant_denied", response.parsed_body["error"]

    # 4. Compromised gateway forwards a call to an ungranted server (github) -> 403 grant_denied
    post "/v1/mcp/authorize", params: JSON.generate(
      server: "github",
      tool: "merge_pull_request",
      method: "tools/call"
    ), headers: headers(exchanged_a)
    assert_response :forbidden
    assert_equal "grant_denied", response.parsed_body["error"]

    # 5. Compromised gateway attempts to spoof session_b using session_a's exchanged token -> 403 session_mismatch
    post "/v1/mcp/authorize", params: JSON.generate(
      server: "sentry",
      tool: "list_issues",
      method: "tools/call",
      session_id: session_b
    ), headers: headers(exchanged_a)
    assert_response :forbidden
    assert_equal "session_mismatch", response.parsed_body["error"]

    # Verify all refusals were recorded in AuditEntry for session_a
    refusals = AuditEntry.where(session_id: session_a, event_type: "refusal", capability: "mcp").order(:sequence).to_a
    assert_operator refusals.size, :>=, 4
    refusal_errors = refusals.map { |e| JSON.parse(e.details_json)["error"] }
    assert_includes refusal_errors, "grant_denied"
    assert_includes refusal_errors, "session_mismatch"

    # 6. Once session_a is closed, previously valid exchanged token is immediately refused with 401
    post "/v1/identities/session/#{session_a}/close", headers: headers
    assert_response :ok

    post "/v1/mcp/authorize", params: JSON.generate(
      server: "sentry",
      tool: "list_issues",
      method: "tools/call"
    ), headers: headers(exchanged_a)
    assert_response :unauthorized
    assert_equal "identity_closed", response.parsed_body["error"]
  end

  private

  def issue_and_exchange(session_id:, gateway_id:, gateway_token:)
    post "/v1/tokens", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      audience: gateway_id,
      ttl_seconds: 60
    ), headers: headers
    assert_response :created
    session_token = response.parsed_body.fetch("token")

    post "/v1/tokens/exchange", params: JSON.generate(
      session_token: session_token,
      target_audience: "broker"
    ), headers: headers(gateway_token)
    assert_response :created
    response.parsed_body.fetch("token")
  end
end
