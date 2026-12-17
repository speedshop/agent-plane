require_relative "../support/placements_test_case"

class StandInsTest < PlacementsTest
  setup do
    StandIn.delete_all
    Connection.delete_all
  end

  test "requires proper bearer authentication on all stand-in endpoints" do
    post "/v1/stand_ins",
      params: JSON.generate(sandbox_id: "sbx-1", env_var: "GH_TOKEN", connection_name: "acme-github")
    assert_error 401, "unauthorized"
    assert_equal "Bearer", response.headers["WWW-Authenticate"]
    assert_equal "no-store", response.headers["Cache-Control"]

    post "/v1/stand_ins",
      params: JSON.generate(sandbox_id: "sbx-1", env_var: "GH_TOKEN", connection_name: "acme-github"),
      headers: headers("wrong-token")
    assert_error 401, "unauthorized"

    post "/v1/stand_ins/egress", params: JSON.generate({})
    assert_error 401, "unauthorized"
    assert_equal "Bearer", response.headers["WWW-Authenticate"]

    # Dispatcher token is NOT accepted as a stand-in bearer token for egress
    post "/v1/stand_ins/egress", params: JSON.generate({}), headers: headers
    assert_error 401, "unauthorized"

    post "/v1/stand_ins/sbx-1/revoke", headers: headers("wrong-token")
    assert_error 401, "unauthorized"
  end

  test "issues stand-in token, authorizes egress without leaking secrets, and enforces repository scope" do
    raw_secret = "broker-github-secret-1234567890"
    Connection.create!(
      name: "acme-github",
      compartment: "lab",
      kind: "github_app",
      service: "github",
      metadata: {"installation_id" => 99},
      secret: raw_secret
    )

    post "/v1/stand_ins",
      params: JSON.generate(
        sandbox_id: "sbx-alpha",
        env_var: "GH_TOKEN",
        connection_name: "acme-github",
        repository: "acme/web-app",
        ttl_seconds: 600
      ),
      headers: headers
    assert_response :created
    assert_equal "no-store", response.headers["Cache-Control"]

    issued = response.parsed_body
    stand_in_token = issued["token"]
    assert stand_in_token.start_with?("ap_si_")
    assert_equal "sbx-alpha", issued["sandbox_id"]
    assert_equal "lab", issued["compartment"]
    assert_equal "GH_TOKEN", issued["env_var"]
    assert_equal "acme-github", issued["connection_name"]
    assert_equal "acme/web-app", issued["repository"]
    assert_equal "active", issued["status"]
    refute issued.key?("token_digest")
    refute_includes response.body, raw_secret
    refute_includes response.body, Digest::SHA256.hexdigest(raw_secret)

    # Persisted record stores only SHA-256 digest, never plaintext token
    record = StandIn.find_by!(sandbox_id: "sbx-alpha", env_var: "GH_TOKEN")
    assert_equal Digest::SHA256.hexdigest(stand_in_token), record.token_digest
    refute_includes JSON.generate(record.as_json), stand_in_token
    refute_includes JSON.generate(record.as_json), record.token_digest

    # Stand-in token cannot be used to call dispatcher endpoints
    post "/v1/stand_ins/sbx-alpha/revoke", headers: headers(stand_in_token)
    assert_error 401, "unauthorized"

    # Egress with matching repository succeeds and never returns raw secrets
    post "/v1/stand_ins/egress",
      params: JSON.generate(repository: "acme/web-app"),
      headers: headers(stand_in_token)
    assert_response :ok
    assert_equal "no-store", response.headers["Cache-Control"]
    egress_body = response.parsed_body
    assert_equal true, egress_body["authorized"]
    assert_equal "sbx-alpha", egress_body["sandbox_id"]
    assert_equal "lab", egress_body["compartment"]
    assert_equal "GH_TOKEN", egress_body["env_var"]
    assert_equal "acme/web-app", egress_body["repository"]
    assert_equal(
      {"name" => "acme-github", "kind" => "github_app", "service" => "github", "secret_configured" => true},
      egress_body["connection"]
    )
    refute_includes response.body, raw_secret
    refute_includes response.body, Digest::SHA256.hexdigest(raw_secret)
    refute_includes response.body, stand_in_token
    refute_includes response.body, record.token_digest

    # Egress with out-of-scope repository fails closed with 403
    post "/v1/stand_ins/egress",
      params: JSON.generate(repository: "acme/other-repo"),
      headers: headers(stand_in_token)
    assert_error 403, "repository_not_authorized"

    # Egress omitting repository on a repository-scoped stand-in fails closed with 403
    post "/v1/stand_ins/egress",
      params: JSON.generate({}),
      headers: headers(stand_in_token)
    assert_error 403, "repository_not_authorized"
  end

  test "supports unscoped stand-ins and fails closed when backing connection is missing, revoked, or wrong compartment" do
    # Missing connection fails closed
    post "/v1/stand_ins",
      params: JSON.generate(sandbox_id: "sbx-1", env_var: "GH_TOKEN", connection_name: "missing-conn"),
      headers: headers
    assert_error 404, "connection_unavailable"
    assert_equal 0, StandIn.count

    # Connection in another compartment fails closed
    Connection.create!(name: "prod-github", compartment: "prod", kind: "github_app", service: "github")
    post "/v1/stand_ins",
      params: JSON.generate(sandbox_id: "sbx-1", env_var: "GH_TOKEN", connection_name: "prod-github"),
      headers: headers
    assert_error 404, "connection_unavailable"

    # Explicit cross-compartment issuance refused with 403
    post "/v1/stand_ins",
      params: JSON.generate(sandbox_id: "sbx-1", compartment: "prod", env_var: "GH_TOKEN", connection_name: "prod-github"),
      headers: headers
    assert_error 403, "compartment_not_authorized"

    # Revoked connection fails closed at issuance
    revoked_conn = Connection.create!(name: "revoked-sentry", compartment: "lab", kind: "static_token", service: "sentry")
    revoked_conn.revoke!
    post "/v1/stand_ins",
      params: JSON.generate(sandbox_id: "sbx-1", env_var: "SENTRY_TOKEN", connection_name: "revoked-sentry"),
      headers: headers
    assert_error 404, "connection_unavailable"

    # Active unscoped stand-in succeeds on egress with empty body
    conn = Connection.create!(
      name: "acme-sentry",
      compartment: "lab",
      kind: "static_token",
      service: "sentry",
      metadata: {"scopes" => ["event:read"]},
      secret: "sentry-secret"
    )
    post "/v1/stand_ins",
      params: JSON.generate(sandbox_id: "sbx-2", env_var: "SENTRY_TOKEN", connection_name: "acme-sentry"),
      headers: headers
    assert_response :created
    token = response.parsed_body.fetch("token")

    post "/v1/stand_ins/egress", headers: {"Authorization" => "Bearer #{token}"}
    assert_response :ok
    assert_equal true, response.parsed_body["authorized"]
    assert_nil response.parsed_body["repository"]

    # Revoking the backing connection immediately blocks egress with 403
    conn.revoke!
    post "/v1/stand_ins/egress", headers: {"Authorization" => "Bearer #{token}"}
    assert_error 403, "connection_unavailable"
  end

  test "revokes all stand-ins for a sandbox immediately and rejects expired stand-ins" do
    Connection.create!(name: "acme-github", compartment: "lab", kind: "github_app", service: "github")
    Connection.create!(
      name: "acme-sentry",
      compartment: "lab",
      kind: "static_token",
      service: "sentry",
      metadata: {"scopes" => ["event:read"]}
    )
    Connection.create!(name: "prod-github", compartment: "prod", kind: "github_app", service: "github")

    # Issue two stand-ins for sbx-target and one for sbx-other
    post "/v1/stand_ins",
      params: JSON.generate(sandbox_id: "sbx-target", env_var: "GH_TOKEN", connection_name: "acme-github", ttl_seconds: 60),
      headers: headers
    assert_response :created
    target_gh_token = response.parsed_body.fetch("token")

    post "/v1/stand_ins",
      params: JSON.generate(sandbox_id: "sbx-target", env_var: "SENTRY_TOKEN", connection_name: "acme-sentry", ttl_seconds: 60),
      headers: headers
    assert_response :created
    target_sentry_token = response.parsed_body.fetch("token")

    post "/v1/stand_ins",
      params: JSON.generate(sandbox_id: "sbx-other", env_var: "GH_TOKEN", connection_name: "acme-github", ttl_seconds: 60),
      headers: headers
    assert_response :created
    other_token = response.parsed_body.fetch("token")

    # Stand-in with same sandbox_id in another compartment must not be affected
    other_compartment_stand_in, _ = StandIn.issue!(
      sandbox_id: "sbx-target",
      compartment: "prod",
      env_var: "GH_TOKEN",
      connection_name: "prod-github",
      ttl_seconds: 60
    )

    # Revoke sbx-target in lab compartment
    post "/v1/stand_ins/sbx-target/revoke", headers: headers
    assert_response :ok
    assert_equal(
      {"sandbox_id" => "sbx-target", "compartment" => "lab", "status" => "revoked", "revoked_count" => 2},
      response.parsed_body
    )

    # Both stand-ins for sbx-target are immediately rejected on egress
    post "/v1/stand_ins/egress", params: JSON.generate({}), headers: headers(target_gh_token)
    assert_error 401, "stand_in_revoked"
    assert_equal "Bearer", response.headers["WWW-Authenticate"]

    post "/v1/stand_ins/egress", params: JSON.generate({}), headers: headers(target_sentry_token)
    assert_error 401, "stand_in_revoked"

    # Other sandbox and other compartment remain active
    post "/v1/stand_ins/egress", params: JSON.generate({}), headers: headers(other_token)
    assert_response :ok
    assert other_compartment_stand_in.reload.active?

    # Repeated revoke is idempotent
    post "/v1/stand_ins/sbx-target/revoke", headers: headers
    assert_response :ok
    assert_equal 0, response.parsed_body["revoked_count"]

    # Expired stand-in is rejected on egress with 401
    travel 61.seconds do
      post "/v1/stand_ins/egress", params: JSON.generate({}), headers: headers(other_token)
      assert_error 401, "stand_in_expired"
      assert_equal "Bearer", response.headers["WWW-Authenticate"]
    end
  end

  test "rejects invalid stand-in parameters and malformed payloads" do
    Connection.create!(name: "acme-github", compartment: "lab", kind: "github_app", service: "github")

    # Invalid env_var (lowercase)
    post "/v1/stand_ins",
      params: JSON.generate(sandbox_id: "sbx-1", env_var: "gh_token", connection_name: "acme-github"),
      headers: headers
    assert_error 422, "invalid_stand_in"

    # Invalid repository format
    post "/v1/stand_ins",
      params: JSON.generate(sandbox_id: "sbx-1", env_var: "GH_TOKEN", connection_name: "acme-github", repository: "not-a-repo"),
      headers: headers
    assert_error 422, "invalid_stand_in"

    # TTL out of bounds
    post "/v1/stand_ins",
      params: JSON.generate(sandbox_id: "sbx-1", env_var: "GH_TOKEN", connection_name: "acme-github", ttl_seconds: 0),
      headers: headers
    assert_error 422, "invalid_stand_in"

    post "/v1/stand_ins",
      params: JSON.generate(sandbox_id: "sbx-1", env_var: "GH_TOKEN", connection_name: "acme-github", ttl_seconds: 99_999),
      headers: headers
    assert_error 422, "invalid_stand_in"

    # Unknown top-level key
    post "/v1/stand_ins",
      params: JSON.generate(sandbox_id: "sbx-1", env_var: "GH_TOKEN", connection_name: "acme-github", extra: true),
      headers: headers
    assert_error 400, "invalid_request"

    # Malformed JSON
    post "/v1/stand_ins", params: "{bad", headers: headers
    assert_error 400, "invalid_request"
  end

  test "refuses unscoped personal tokens as sandbox stand-ins while allowing scoped static, oauth, and github_app connections" do
    Connection.create!(name: "unscoped-pat", compartment: "lab", kind: "static_token", service: "github", secret: "pat-unscoped")
    Connection.create!(name: "wildcard-pat", compartment: "lab", kind: "static_token", service: "github", metadata: {"scopes" => ["*"]}, secret: "pat-wild")
    Connection.create!(name: "flagged-personal", compartment: "lab", kind: "static_token", service: "linear", metadata: {"scopes" => ["read"], "personal_token" => true}, secret: "pat-personal")
    Connection.create!(name: "flagged-unscoped", compartment: "lab", kind: "static_token", service: "linear", metadata: {"repositories" => ["acme/web-app"], "unscoped" => true}, secret: "pat-flag")

    %w[unscoped-pat wildcard-pat flagged-personal flagged-unscoped].each do |conn_name|
      post "/v1/stand_ins",
        params: JSON.generate(sandbox_id: "sbx-1", env_var: "API_TOKEN", connection_name: conn_name),
        headers: headers
      assert_error 422, "unscoped_token_disallowed"
    end
    assert_equal 0, StandIn.count

    Connection.create!(name: "scoped-repos-pat", compartment: "lab", kind: "static_token", service: "github", metadata: {"repositories" => ["acme/web-app"]}, secret: "pat-scoped")
    Connection.create!(name: "oauth-linear", compartment: "lab", kind: "oauth", service: "linear", secret: "oauth-tok")
    Connection.create!(name: "gh-app", compartment: "lab", kind: "github_app", service: "github")

    %w[scoped-repos-pat oauth-linear gh-app].each do |conn_name|
      post "/v1/stand_ins",
        params: JSON.generate(sandbox_id: "sbx-allowed", env_var: "API_TOKEN", connection_name: conn_name),
        headers: headers
      assert_response :created
    end
  end

  test "mints downscoped GitHub App installation tokens on authenticated egress and revokes them on sandbox revocation" do
    rsa_key = OpenSSL::PKey::RSA.generate(2048)
    minted_secret = "ghs_test_minted_installation_token_#{SecureRandom.hex(12)}"
    minted_expires_at = (Time.now.utc + 600).iso8601
    recorded_requests = []

    github_stub = LoopbackProvisioner.new do |req|
      recorded_requests << {
        method: req.method,
        path: req.path,
        authorization: req.headers["authorization"],
        body: req.body
      }
      if req.method == "POST" && req.path == "/app/installations/4242/access_tokens"
        ["201 Created", JSON.generate(
          token: minted_secret,
          expires_at: minted_expires_at,
          permissions: {"contents" => "write", "pull_requests" => "write"}
        )]
      elsif req.method == "DELETE" && req.path == "/installation/token"
        ["204 No Content", ""]
      else
        ["404 Not Found", JSON.generate(error: "not_found")]
      end
    end

    egress_token = SecureRandom.hex(32)
    @env["BROKER_EGRESS_TOKEN"] = egress_token
    configure

    Connection.create!(
      name: "acme-gh-app",
      compartment: "lab",
      kind: "github_app",
      service: "github",
      metadata: {
        "app_id" => 12345,
        "installation_id" => 4242,
        "api_base_url" => github_stub.origin
      },
      secret: rsa_key.to_pem
    )

    # Connection listing never leaks private_key_pem
    get "/v1/connections", headers: headers
    assert_response :ok
    refute_includes response.body, "BEGIN RSA PRIVATE KEY"
    refute_includes response.body, "BEGIN PRIVATE KEY"

    post "/v1/stand_ins",
      params: JSON.generate(
        sandbox_id: "sbx-mint",
        env_var: "GH_TOKEN",
        connection_name: "acme-gh-app",
        repository: "acme/web-app",
        ttl_seconds: 600
      ),
      headers: headers
    assert_response :created
    stand_in_token = response.parsed_body.fetch("token")
    refute_includes response.body, minted_secret
    refute_includes response.body, "PRIVATE KEY"

    # Direct stand-in call without egress service token does NOT receive minted credentials
    post "/v1/stand_ins/egress",
      params: JSON.generate(repository: "acme/web-app"),
      headers: headers(stand_in_token)
    assert_response :ok
    refute response.parsed_body.key?("authorization")
    assert_empty recorded_requests

    # Authenticated egress proxy call mints a downscoped GitHub App installation token
    now = Time.now.to_i
    mint_attestation = CompactJws.sign(
      {"aud" => "egress", "sub" => "sbx-mint", "jti" => "op-mint", "iat" => now, "exp" => now + 600},
      BrokerSettings.current.lease_key,
      type: "ap-egress+jwt"
    )
    post "/v1/stand_ins/egress",
      params: JSON.generate(
        stand_in_token: stand_in_token,
        repository: "acme/web-app",
        host: "api.github.com",
        sandbox_attestation: mint_attestation
      ),
      headers: headers(egress_token)
    assert_response :ok
    assert_equal "no-store", response.headers["Cache-Control"]
    body = response.parsed_body
    assert_equal true, body["authorized"]
    assert_equal true, body["credential_configured"]
    refute body.key?("authorization")
    refute_includes response.body, minted_secret
    assert_equal minted_expires_at, body["expires_at"]
    assert_equal "acme/web-app", body["repository"]
    assert_equal "acme-gh-app", body["connection_name"]
    assert_equal ["web-app"], body["repositories"]
    assert_equal({"contents" => "write", "pull_requests" => "write"}, body["permissions"])

    # Verify the RS256 JWT sent to GitHub API
    assert_equal 1, recorded_requests.size
    mint_req = recorded_requests.first
    assert_equal "POST", mint_req[:method]
    assert_equal "/app/installations/4242/access_tokens", mint_req[:path]
    assert_equal ["web-app"], mint_req[:body]["repositories"]
    assert_equal({"contents" => "write", "pull_requests" => "write"}, mint_req[:body]["permissions"])

    jwt = mint_req[:authorization].delete_prefix("Bearer ")
    header_b64, payload_b64, sig_b64 = jwt.split(".", 3)
    jwt_header = JSON.parse(Base64.urlsafe_decode64(header_b64))
    jwt_payload = JSON.parse(Base64.urlsafe_decode64(payload_b64))
    assert_equal({"alg" => "RS256", "typ" => "JWT"}, jwt_header)
    assert_equal "12345", jwt_payload["iss"]
    assert_operator jwt_payload["exp"] - jwt_payload["iat"], :<=, 600
    assert rsa_key.public_key.verify(
      OpenSSL::Digest::SHA256.new,
      Base64.urlsafe_decode64(sig_b64),
      "#{header_b64}.#{payload_b64}"
    )

    # Out-of-scope repository is refused even when called by authenticated egress proxy
    post "/v1/stand_ins/egress",
      params: JSON.generate(stand_in_token: stand_in_token, repository: "acme/other-repo", sandbox_attestation: mint_attestation),
      headers: headers(egress_token)
    assert_error 403, "repository_not_authorized"

    # Revoking the sandbox revokes the minted installation token via DELETE /installation/token
    post "/v1/stand_ins/sbx-mint/revoke", headers: headers
    assert_response :ok
    assert_equal 1, response.parsed_body["revoked_count"]
    assert_equal 2, recorded_requests.size
    revoke_req = recorded_requests.last
    assert_equal "DELETE", revoke_req[:method]
    assert_equal "/installation/token", revoke_req[:path]
    assert_equal "Bearer #{minted_secret}", revoke_req[:authorization]
  ensure
    github_stub&.stop
  end

  test "fails closed with 502 when GitHub App minting fails" do
    rsa_key = OpenSSL::PKey::RSA.generate(2048)
    failing_stub = LoopbackProvisioner.new do |_req|
      ["500 Internal Server Error", JSON.generate(message: "upstream error")]
    end

    Connection.create!(
      name: "broken-gh-app",
      compartment: "lab",
      kind: "github_app",
      service: "github",
      metadata: {
        "app_id" => 999,
        "installation_id" => 111,
        "api_base_url" => failing_stub.origin
      },
      secret: rsa_key.to_pem
    )

    post "/v1/stand_ins",
      params: JSON.generate(sandbox_id: "sbx-fail", env_var: "GH_TOKEN", connection_name: "broken-gh-app", repository: "acme/web-app"),
      headers: headers
    assert_response :created
    token = response.parsed_body.fetch("token")

    now = Time.now.to_i
    fail_attestation = CompactJws.sign(
      {"aud" => "egress", "sub" => "sbx-fail", "jti" => "op-fail", "iat" => now, "exp" => now + 300},
      BrokerSettings.current.lease_key,
      type: "ap-egress+jwt"
    )
    post "/v1/stand_ins/egress",
      params: JSON.generate(stand_in_token: token, repository: "acme/web-app", sandbox_attestation: fail_attestation),
      headers: headers
    assert_error 502, "credential_mint_failed"
  ensure
    failing_stub&.stop
  end

  test "SEC-002: egress proxy refuses stand-in without matching sandbox attestation" do
    Connection.create!(
      name: "acme-github-bound",
      compartment: "lab",
      kind: "static_token",
      service: "github",
      metadata: {"scopes" => ["contents:write"]},
      secret: "github_pat_bound_secret_value"
    )

    post "/v1/stand_ins",
      params: JSON.generate(
        sandbox_id: "sbx-alpha",
        env_var: "GH_TOKEN",
        connection_name: "acme-github-bound",
        repository: "acme/web-app"
      ),
      headers: headers
    assert_response :created
    alpha_token = response.parsed_body.fetch("token")

    # 1. Missing sandbox attestation from egress proxy is refused (fail closed)
    post "/v1/stand_ins/egress",
      params: JSON.generate(stand_in_token: alpha_token, repository: "acme/web-app"),
      headers: headers
    assert_error 403, "sandbox_identity_required"

    # 2. Attestation for a different sandbox (Sandbox B presenting Sandbox A's stand-in) is refused
    now = Time.now.to_i
    beta_attestation = CompactJws.sign(
      {"aud" => "egress", "sub" => "sbx-beta", "jti" => "op-beta", "iat" => now, "exp" => now + 300},
      BrokerSettings.current.lease_key,
      type: "ap-egress+jwt"
    )
    post "/v1/stand_ins/egress",
      params: JSON.generate(
        stand_in_token: alpha_token,
        repository: "acme/web-app",
        sandbox_attestation: beta_attestation
      ),
      headers: headers
    assert_error 403, "sandbox_identity_mismatch"

    # 3. Matching broker-signed attestation for Sandbox A succeeds
    alpha_attestation = CompactJws.sign(
      {"aud" => "egress", "sub" => "sbx-alpha", "jti" => "op-alpha", "iat" => now, "exp" => now + 300},
      BrokerSettings.current.lease_key,
      type: "ap-egress+jwt"
    )
    post "/v1/stand_ins/egress",
      params: JSON.generate(
        stand_in_token: alpha_token,
        repository: "acme/web-app",
        sandbox_attestation: alpha_attestation
      ),
      headers: headers
    assert_response :ok
    assert_equal true, response.parsed_body["authorized"]
    assert_equal true, response.parsed_body["credential_configured"]
    refute response.parsed_body.key?("authorization")
    refute_includes response.body, "github_pat_bound_secret_value"

    # 4. Read-only identity_check with blank repository succeeds for repo-scoped stand-in (used by gh auth status)
    post "/v1/stand_ins/egress",
      params: JSON.generate(
        stand_in_token: alpha_token,
        identity_check: true,
        sandbox_attestation: alpha_attestation
      ),
      headers: headers
    assert_response :ok
    assert_equal "acme/web-app", response.parsed_body["repository"]
    refute response.parsed_body.key?("authorization")

    # 5. identity_check cannot bypass repository scoping when a different repository is requested
    post "/v1/stand_ins/egress",
      params: JSON.generate(
        stand_in_token: alpha_token,
        repository: "acme/other-repo",
        identity_check: true,
        sandbox_attestation: alpha_attestation
      ),
      headers: headers
    assert_error 403, "repository_not_authorized"
  end
end
