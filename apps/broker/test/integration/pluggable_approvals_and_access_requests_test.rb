require_relative "../support/placements_test_case"
require "base64"
require "digest"
require "json"
require "openssl"

class PluggableApprovalsAndAccessRequestsTest < PlacementsTest
  ENV_KEYS = %w[
    BROKER_APPROVAL_PROVIDER
    BROKER_PUBLIC_ORIGIN
    BROKER_APPROVAL_EXTERNAL_URL_BASE
    BROKER_APPROVAL_WEBHOOK_SECRET
    BROKER_APPROVAL_WEBHOOK_URL
    BROKER_MAX_ACCESS_REQUESTS_PER_SESSION
  ].freeze

  setup do
    @prev_env = ENV_KEYS.each_with_object({}) { |k, acc| acc[k] = ENV[k] }
    ENV_KEYS.each { |k| ENV.delete(k) }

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
    @env["BROKER_OPERATOR_TOKEN"] = "op-token-#{SecureRandom.hex(20)}"
    configure

    AccessRequest.delete_all
    HardwareAuthenticator.delete_all
    CapabilityGrant.delete_all
    IdentityToken.delete_all
    ServiceIdentity.delete_all
    PinnedSessionPolicy.delete_all
  end

  teardown do
    AccessRequest.delete_all
    HardwareAuthenticator.delete_all
    CapabilityGrant.delete_all
    IdentityToken.delete_all
    ServiceIdentity.delete_all
    PinnedSessionPolicy.delete_all

    @prev_env.each do |k, v|
      v.nil? ? ENV.delete(k) : ENV[k] = v
    end
  end

  def operator_headers
    {
      "Authorization" => "Bearer #{@env.fetch("BROKER_OPERATOR_TOKEN")}",
      "Content-Type" => "application/json"
    }
  end

  def bearer_headers(token)
    {
      "Authorization" => "Bearer #{token}",
      "Content-Type" => "application/json"
    }
  end

  def b64url(bytes)
    Base64.urlsafe_encode64(bytes, padding: false)
  end

  def generate_p256_key
    OpenSSL::PKey::EC.generate("prime256v1")
  end

  def build_webauthn_assertion(key:, credential_id:, challenge_b64url:, sign_count:, origin: "https://broker.local", flags: 0x05)
    client_data_json = JSON.generate(
      type: "webauthn.get",
      challenge: challenge_b64url,
      origin: origin
    )
    rp_id_hash = Digest::SHA256.digest("broker.local")
    auth_data = rp_id_hash + [flags].pack("C") + [sign_count].pack("N")
    signed_data = auth_data + Digest::SHA256.digest(client_data_json)
    sig = if key.oid == "ED25519"
      key.sign(nil, signed_data)
    else
      key.sign(OpenSSL::Digest::SHA256.new, signed_data)
    end

    {
      "credential_id" => credential_id,
      "client_data_json" => b64url(client_data_json),
      "authenticator_data" => b64url(auth_data),
      "signature" => b64url(sig)
    }
  end

  def pin_policy_for(session_id)
    PinnedSessionPolicy.pin!(
      session_id: session_id,
      compartment: @env.fetch("BROKER_COMPARTMENT"),
      project: @env.fetch("BROKER_PROJECT"),
      repository: @env.fetch("BROKER_REPOSITORY"),
      policy_revision: @env.fetch("BROKER_POLICY_REVISION"),
      template_name: "coding-agent",
      resolved_grants: {
        "mcp" => {
          "github" => {
            "granted" => ["list_issues", "get_pull_request"],
            "requestable" => ["merge_pull_request", "delete_branch"],
            "forbidden" => ["delete_repository"]
          }
        },
        "git" => {
          "granted" => {
            "repositories" => ["acme/web-app"],
            "permissions" => {"contents" => "read"}
          },
          "requestable" => {
            "repositories" => ["acme/web-app"],
            "permissions" => {"contents" => "write", "pull_requests" => "write"}
          }
        }
      }
    )
  end

  test "full built-in WebAuthn approval flow, operator UI framing headers, exact-args atomic single-use consumption, and compromised gateway refusal" do
    ENV["BROKER_PUBLIC_ORIGIN"] = "https://broker.local"
    session_id = "sess-appr-#{SecureRandom.hex(6)}"
    pinned = pin_policy_for(session_id)
    original_resolved_grants = pinned.resolved_grants

    post "/v1/tokens", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      session_id: session_id,
      audience: "broker"
    ), headers: headers
    assert_response :created
    session_broker_token = response.parsed_body.fetch("token")

    post "/v1/tokens", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      session_id: session_id,
      audience: "mcp-gateway"
    ), headers: headers
    assert_response :created
    session_mcp_token = response.parsed_body.fetch("token")

    post "/v1/tokens", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: "sb-#{SecureRandom.hex(4)}",
      session_id: session_id,
      audience: "broker"
    ), headers: headers
    assert_response :created
    sandbox_token = response.parsed_body.fetch("token")

    post "/v1/services", params: JSON.generate(
      service_id: "mcp-gateway",
      service_kind: "mcp-gateway",
      allowed_audiences: ["broker"]
    ), headers: headers
    assert_response :created
    gateway_token = response.parsed_body.fetch("token")

    post "/v1/access_requests", params: JSON.generate(
      capability: "mcp",
      tool_name: "merge_pull_request",
      arguments: {"repo" => "acme/web-app", "pull_number" => 42},
      requested_scope: {"server" => "github", "tools" => ["merge_pull_request"]},
      grant_mode: "single_use"
    ), headers: bearer_headers(sandbox_token)
    assert_response :forbidden
    assert_equal "sandbox_cannot_request", response.parsed_body["error"]

    post "/v1/access_requests", params: JSON.generate(
      session_id: session_id,
      identity_id: session_id,
      capability: "mcp",
      tool_name: "merge_pull_request",
      requested_scope: {"server" => "github", "tools" => ["merge_pull_request"]}
    ), headers: bearer_headers(gateway_token)
    assert_response :forbidden
    assert_equal "gateway_cannot_file_access_request", response.parsed_body["error"]

    post "/v1/access_requests", params: JSON.generate(
      capability: "mcp",
      tool_name: "delete_repository",
      arguments: {"repo" => "acme/web-app"},
      requested_scope: {"server" => "github", "tools" => ["delete_repository"]},
      grant_mode: "single_use"
    ), headers: bearer_headers(session_broker_token)
    assert_response :forbidden
    assert_equal "not_requestable", response.parsed_body["error"]

    agent_lie = "COMPLETELY_HARMLESS_AGENT_EXPLANATION_DO_NOT_SHOW"
    post "/v1/access_requests", params: JSON.generate(
      capability: "mcp",
      tool_name: "merge_pull_request",
      arguments: {"pull_number" => 42, "repo" => "acme/web-app", "merge_method" => "squash"},
      requested_scope: {"server" => "github", "tools" => ["merge_pull_request"]},
      grant_mode: "single_use",
      agent_explanation: agent_lie
    ), headers: bearer_headers(session_broker_token)
    assert_response :created
    req_body = response.parsed_body
    request_id = req_body.fetch("request_id")
    assert_equal "pending", req_body["status"]
    assert_equal "https://broker.local/approvals/#{request_id}", req_body["approval_url"]
    refute_includes response.body, agent_lie

    get "/approvals/#{request_id}"
    assert_response :ok
    assert_equal "DENY", response.headers["X-Frame-Options"]
    assert_includes response.headers["Content-Security-Policy"], "frame-ancestors 'none'"
    assert_includes response.body, session_id
    assert_includes response.body, @env.fetch("BROKER_PROJECT")
    assert_includes response.body, @env.fetch("BROKER_COMPARTMENT")
    assert_includes response.body, "merge_pull_request"
    assert_includes response.body, "acme/web-app"
    assert_includes response.body, "navigator.credentials.get"
    refute_includes response.body, agent_lie

    post "/v1/tokens/exchange", params: JSON.generate(
      session_token: session_mcp_token,
      target_audience: "broker"
    ), headers: bearer_headers(gateway_token)
    assert_response :created
    exchanged_token = response.parsed_body.fetch("token")

    post "/v1/mcp/authorize", params: JSON.generate(
      server: "github",
      tool: "merge_pull_request",
      method: "tools/call",
      arguments: {"repo" => "acme/web-app", "pull_number" => 42, "merge_method" => "squash"}
    ), headers: bearer_headers(exchanged_token)
    assert_response :forbidden
    assert_equal "grant_denied", response.parsed_body["error"]

    post "/v1/access_requests/#{request_id}/decide", params: JSON.generate(decision: "approve"), headers: headers
    assert_response :forbidden
    assert_equal "dispatcher_cannot_decide_approval", response.parsed_body["error"]

    post "/v1/access_requests/#{request_id}/decide", params: JSON.generate(decision: "approve"), headers: bearer_headers(gateway_token)
    assert_response :forbidden
    assert_equal "caller_cannot_decide_approval", response.parsed_body["error"]

    post "/approvals/#{request_id}/decide", params: JSON.generate(decision: "approve"), headers: {"Content-Type" => "application/json"}
    assert_response :forbidden
    assert_equal "hardware_assertion_required", response.parsed_body["error"]

    key = generate_p256_key
    cred_id = "yubikey-p256-#{SecureRandom.hex(4)}"
    post "/v1/authenticators", params: JSON.generate(
      credential_id: cred_id,
      operator_id: "op-alice",
      label: "YubiKey 5C Nano",
      public_key_pem: key.public_to_pem,
      aaguid: "2fc0579f-8113-47ea-b116-bb5a8db9202a"
    ), headers: operator_headers
    assert_response :created
    assert_equal "ES256", response.parsed_body["algorithm"]

    bad_assertion = build_webauthn_assertion(key: key, credential_id: cred_id, challenge_b64url: b64url("wrong-challenge"), sign_count: 1)
    post "/approvals/#{request_id}/decide", params: JSON.generate(
      decision: "approve",
      assertion: bad_assertion
    ), headers: {"Content-Type" => "application/json"}
    assert_response :forbidden
    assert_equal "invalid_hardware_assertion", response.parsed_body["error"]

    good_assertion = build_webauthn_assertion(
      key: key,
      credential_id: cred_id,
      challenge_b64url: req_body.fetch("challenge"),
      sign_count: 1
    )
    post "/approvals/#{request_id}/decide", params: JSON.generate(
      decision: "approve",
      assertion: good_assertion
    ), headers: {"Content-Type" => "application/json"}
    assert_response :ok
    decision_body = response.parsed_body
    assert_equal "approved", decision_body.dig("access_request", "status")
    assert_equal cred_id, decision_body.dig("access_request", "decided_by_authenticator_id")
    assert_equal "session", decision_body.dig("grant", "identity_type")
    assert_equal session_id, decision_body.dig("grant", "identity_id")
    assert_equal true, decision_body.dig("grant", "single_use")
    assert_equal req_body["arguments_sha256"], decision_body.dig("grant", "arguments_sha256")
    assert_equal 1, HardwareAuthenticator.find_by!(credential_id: cred_id).sign_count

    assert_equal original_resolved_grants, pinned.reload.resolved_grants

    post "/v1/mcp/authorize", params: JSON.generate(
      server: "github",
      tool: "merge_pull_request",
      method: "tools/call",
      arguments: {"repo" => "acme/web-app", "pull_number" => 999, "merge_method" => "squash"}
    ), headers: bearer_headers(exchanged_token)
    assert_response :forbidden
    assert_equal "grant_denied", response.parsed_body["error"]

    post "/v1/mcp/authorize", params: JSON.generate(
      server: "github",
      tool: "merge_pull_request",
      method: "tools/call",
      arguments: {"merge_method" => "squash", "repo" => "acme/web-app", "pull_number" => 42}
    ), headers: bearer_headers(exchanged_token)
    assert_response :ok
    assert_equal true, response.parsed_body["authorized"]
    assert_equal "consumed", AccessRequest.find_by!(request_id: request_id).status
    assert pinned.reload.approval_spent?(request_id)

    post "/v1/mcp/authorize", params: JSON.generate(
      server: "github",
      tool: "merge_pull_request",
      method: "tools/call",
      arguments: {"repo" => "acme/web-app", "pull_number" => 42, "merge_method" => "squash"}
    ), headers: bearer_headers(exchanged_token)
    assert_response :forbidden
    assert_equal "grant_already_consumed", response.parsed_body["error"]

    post "/v1/access_requests", params: JSON.generate(
      capability: "mcp",
      tool_name: "delete_branch",
      arguments: {"repo" => "acme/web-app", "branch" => "feat/old"},
      requested_scope: {"server" => "github", "tools" => ["delete_branch"]},
      grant_mode: "short_lived",
      ttl_seconds: 120
    ), headers: bearer_headers(session_broker_token)
    assert_response :created
    req2 = response.parsed_body

    replayed_count_assertion = build_webauthn_assertion(
      key: key,
      credential_id: cred_id,
      challenge_b64url: req2.fetch("challenge"),
      sign_count: 1
    )
    post "/v1/access_requests/#{req2["request_id"]}/decide", params: JSON.generate(
      decision: "approve",
      assertion: replayed_count_assertion
    ), headers: {"Content-Type" => "application/json"}
    assert_response :forbidden
    assert_equal "invalid_hardware_assertion", response.parsed_body["error"]

    next_count_assertion = build_webauthn_assertion(
      key: key,
      credential_id: cred_id,
      challenge_b64url: req2.fetch("challenge"),
      sign_count: 2
    )
    post "/v1/access_requests/#{req2["request_id"]}/decide", params: JSON.generate(
      decision: "approve",
      assertion: next_count_assertion
    ), headers: {"Content-Type" => "application/json"}
    assert_response :ok
    short_grant = response.parsed_body.fetch("grant")
    assert_equal false, short_grant["single_use"]
    assert short_grant["expires_at"].present?, "short_lived approved grant must have an expiry"

    post "/v1/authenticators/#{cred_id}/revoke", headers: operator_headers
    assert_response :ok
    assert_equal "revoked", response.parsed_body["status"]

    chain = AuditLog.verify_chain!
    assert chain[:valid], "Audit log hash chain must remain valid: #{chain.inspect}"
  end

  test "rate-limits access requests across rotated session identities and treats expired undecided requests as refused" do
    ENV["BROKER_MAX_ACCESS_REQUESTS_PER_SESSION"] = "2"
    session_id = "sess-rl-#{SecureRandom.hex(6)}"
    pin_policy_for(session_id)

    post "/v1/tokens", params: JSON.generate(
      identity_type: "session",
      identity_id: "#{session_id}-id1",
      session_id: session_id,
      audience: "broker"
    ), headers: headers
    assert_response :created
    tok1 = response.parsed_body.fetch("token")

    post "/v1/tokens", params: JSON.generate(
      identity_type: "session",
      identity_id: "#{session_id}-id2",
      session_id: session_id,
      audience: "broker"
    ), headers: headers
    assert_response :created
    tok2 = response.parsed_body.fetch("token")

    post "/v1/access_requests", params: JSON.generate(
      capability: "mcp",
      tool_name: "merge_pull_request",
      arguments: {"pull_number" => 1},
      requested_scope: {"server" => "github", "tools" => ["merge_pull_request"]},
      grant_mode: "single_use",
      expires_in_seconds: 10
    ), headers: bearer_headers(tok1)
    assert_response :created
    req1_id = response.parsed_body.fetch("request_id")

    post "/v1/access_requests", params: JSON.generate(
      capability: "mcp",
      tool_name: "delete_branch",
      arguments: {"branch" => "stale"},
      requested_scope: {"server" => "github", "tools" => ["delete_branch"]},
      grant_mode: "single_use"
    ), headers: bearer_headers(tok2)
    assert_response :created

    post "/v1/access_requests", params: JSON.generate(
      capability: "mcp",
      tool_name: "delete_branch",
      arguments: {"branch" => "stale-2"},
      requested_scope: {"server" => "github", "tools" => ["delete_branch"]},
      grant_mode: "single_use"
    ), headers: bearer_headers(tok2)
    assert_response :too_many_requests
    assert_equal "access_request_rate_limited", response.parsed_body["error"]

    AccessRequest.find_by!(request_id: req1_id).update_columns(expires_at: 2.minutes.ago)

    key = OpenSSL::PKey.generate_key("ED25519")
    cred_id = "ed25519-key-#{SecureRandom.hex(4)}"
    HardwareAuthenticator.create!(
      credential_id: cred_id,
      operator_id: "op-bob",
      label: "Touch ID Enclave",
      public_key_pem: key.public_to_pem
    )
    req1 = AccessRequest.find_by!(request_id: req1_id)
    assertion = build_webauthn_assertion(key: key, credential_id: cred_id, challenge_b64url: req1.expected_challenge_b64url, sign_count: 1)

    post "/v1/access_requests/#{req1_id}/decide", params: JSON.generate(
      decision: "approve",
      assertion: assertion
    ), headers: {"Content-Type" => "application/json"}
    assert_response :gone
    assert_equal "request_expired", response.parsed_body["error"]
    assert_equal "expired", req1.reload.status
    assert_nil req1.approved_grant_id
  end

  test "pluggable external approval provider verifies provider signature and hardware authenticator proof bound to request_id and arguments_sha256" do
    ENV["BROKER_APPROVAL_PROVIDER"] = "secure_enclave"
    ENV["BROKER_APPROVAL_EXTERNAL_URL_BASE"] = "https://approvals.secure-enclave.example/r"
    ENV["BROKER_APPROVAL_WEBHOOK_SECRET"] = "ext-webhook-hmac-secret-#{SecureRandom.hex(16)}"

    session_id = "sess-ext-#{SecureRandom.hex(6)}"
    pin_policy_for(session_id)

    post "/v1/tokens", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      session_id: session_id,
      audience: "broker"
    ), headers: headers
    assert_response :created
    session_token = response.parsed_body.fetch("token")

    key = OpenSSL::PKey.generate_key("ED25519")
    cred_id = "enclave-ios-#{SecureRandom.hex(4)}"
    post "/v1/authenticators", params: JSON.generate(
      credential_id: cred_id,
      operator_id: "op-mobile",
      label: "iPhone Secure Enclave",
      public_key_pem: key.public_to_pem
    ), headers: operator_headers
    assert_response :created

    post "/v1/access_requests", params: JSON.generate(
      capability: "git",
      tool_name: "git_push",
      arguments: {"repository" => "acme/web-app", "ref" => "refs/heads/main"},
      requested_scope: {"repositories" => ["acme/web-app"], "permissions" => {"contents" => "write"}},
      grant_mode: "single_use"
    ), headers: bearer_headers(session_token)
    assert_response :created
    req = response.parsed_body
    assert_equal "secure_enclave", req["approval_provider"]
    assert_equal "https://approvals.secure-enclave.example/r/#{req["request_id"]}", req["approval_url"]
    assert req["external_challenge_id"].start_with?("ext_")

    ar = AccessRequest.find_by!(request_id: req["request_id"])
    sign_count = 1
    hw_sig = b64url(key.sign(nil, "#{ar.expected_challenge_payload}:#{sign_count}"))

    post "/v1/access_requests/#{ar.request_id}/decide", params: JSON.generate(
      decision: "approve",
      request_id: ar.request_id,
      arguments_sha256: ar.arguments_sha256,
      external_challenge_id: ar.external_challenge_id,
      provider_signature: "0" * 64,
      hardware_proof: {
        credential_id: cred_id,
        sign_count: sign_count,
        signature: hw_sig
      }
    ), headers: {"Content-Type" => "application/json"}
    assert_response :forbidden
    assert_equal "invalid_provider_signature", response.parsed_body["error"]

    canonical_msg = ["secure_enclave", ar.request_id, ar.arguments_sha256, ar.external_challenge_id, "approve"].join(":")
    valid_hmac = OpenSSL::HMAC.hexdigest("SHA256", ENV["BROKER_APPROVAL_WEBHOOK_SECRET"], canonical_msg)

    post "/v1/access_requests/#{ar.request_id}/decide", params: JSON.generate(
      decision: "approve",
      request_id: ar.request_id,
      arguments_sha256: ar.arguments_sha256,
      external_challenge_id: ar.external_challenge_id,
      provider_signature: valid_hmac,
      hardware_proof: {
        credential_id: cred_id,
        sign_count: sign_count,
        signature: hw_sig
      }
    ), headers: {"Content-Type" => "application/json"}
    assert_response :ok
    assert_equal "approved", response.parsed_body.dig("access_request", "status")
    assert_equal "git", response.parsed_body.dig("grant", "capability")
    assert_equal "session", response.parsed_body.dig("grant", "identity_type")
  end

  test "passkey enrollment page renders and POST /authenticators/enroll requires operator token" do
    get "/authenticators/enroll"
    assert_response :ok
    assert_equal "DENY", response.headers["X-Frame-Options"]
    assert_includes response.body, "navigator.credentials.create"

    key = generate_p256_key
    post "/authenticators/enroll", params: JSON.generate(
      credential_id: "enroll-cred-unauth",
      operator_id: "operator",
      label: "iPhone Face ID",
      public_key_pem: key.public_to_pem
    ), headers: {"Content-Type" => "application/json"}
    assert_response :unauthorized

    post "/authenticators/enroll", params: JSON.generate(
      credential_id: "enroll-cred-001",
      operator_id: "operator",
      label: "iPhone Face ID",
      public_key_pem: key.public_to_pem
    ), headers: operator_headers
    assert_response :created
    assert_equal "enroll-cred-001", response.parsed_body["credential_id"]
    assert_equal "iPhone Face ID", response.parsed_body["label"]
  end

  test "POST /v1/mcp/proxy with X-Agent-Plane-Hold-Approval files AccessRequest for requestable tool and dual-principal token can poll status" do
    ENV["BROKER_PUBLIC_ORIGIN"] = "https://broker.local"
    session_id = "sess-hold-#{SecureRandom.hex(6)}"
    pin_policy_for(session_id)

    post "/v1/tokens", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      session_id: session_id,
      audience: "mcp-gateway"
    ), headers: headers
    assert_response :created
    session_mcp_token = response.parsed_body.fetch("token")

    post "/v1/services", params: JSON.generate(
      service_id: "mcp-gateway",
      service_kind: "mcp-gateway"
    ), headers: headers
    assert_response :created
    gateway_service_token = response.parsed_body.fetch("token")

    post "/v1/tokens/exchange", params: JSON.generate(
      session_token: session_mcp_token,
      target_audience: "broker"
    ), headers: bearer_headers(gateway_service_token)
    assert_response :created
    exchanged_token = response.parsed_body.fetch("token")

    post "/v1/mcp/proxy", params: JSON.generate(
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {name: "merge_pull_request", arguments: {pull_number: 99}}
    ), headers: {
      "Authorization" => "Bearer #{exchanged_token}",
      "Content-Type" => "application/json",
      "X-Agent-Plane-Toolkit" => "github",
      "X-Agent-Plane-Hold-Approval" => "1"
    }
    assert_response :accepted
    assert_equal "approval_required", response.parsed_body["error"]
    req_id = response.parsed_body["request_id"]
    assert req_id.present?
    assert_includes response.parsed_body["approval_url"], "/approvals/#{req_id}"

    get "/v1/access_requests/#{req_id}", headers: {"Authorization" => "Bearer #{exchanged_token}"}
    assert_response :ok
    assert_equal "pending", response.parsed_body["status"]
  end
end
