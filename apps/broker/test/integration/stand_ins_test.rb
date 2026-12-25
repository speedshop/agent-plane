# frozen_string_literal: true

require_relative "../support/placements_test_case"

class StandInsTest < PlacementsTest
  setup do
    StandIn.delete_all
    Connection.delete_all
    @egress_token = SecureRandom.hex(32)
    @env.merge!(
      "BROKER_EGRESS_TOKEN" => @egress_token,
      "BROKER_ALLOW_LOOPBACK_UPSTREAMS" => "1"
    )
    configure
  end

  test "requires proper bearer authentication on stand-in proxy and revoke endpoints" do
    post "/v1/stand_ins/proxy", headers: {"Content-Type" => "application/json"}
    assert_error 401, "unauthorized"

    post "/v1/stand_ins/proxy", headers: headers(@env.fetch("BROKER_DISPATCHER_TOKEN"))
    assert_error 401, "unauthorized"

    post "/v1/stand_ins/sbx-1/revoke", headers: {"Content-Type" => "application/json"}
    assert_error 401, "unauthorized"

    post "/v1/stand_ins/sbx-1/revoke", headers: headers("wrong-token")
    assert_error 401, "unauthorized"
  end

  test "proxies stand-in requests without leaking secrets and fails closed when backing connection is revoked" do
    raw_secret = "broker-github-value-#{SecureRandom.hex(8)}"
    captured_auth = nil
    github_stub = LoopbackProvisioner.new do |req|
      captured_auth = req.headers["authorization"]
      ["200 OK", JSON.generate(ok: true, echo: raw_secret)]
    end

    conn = Connection.create!(
      name: "acme-github",
      compartment: "lab",
      kind: "static_token",
      service: "github",
      metadata: {
        "scopes" => ["repo"],
        "endpoints" => {"api" => github_stub.origin, "git" => github_stub.origin}
      },
      secret: raw_secret
    )

    _stand_in, token, attestation = issue_stand_in_for_test(
      sandbox_id: "sbx-1",
      session_id: "sess-1",
      env_var: "GH_TOKEN",
      connection_name: "acme-github",
      repository: "acme/web-app"
    )

    post "/v1/stand_ins/proxy",
      headers: headers(@egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => token,
        "X-Agent-Plane-Sandbox-Attestation" => attestation,
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Target-Endpoint" => "api",
        "X-Agent-Plane-Target-Path" => "/repos/acme/web-app/pulls"
      )
    assert_response :ok
    assert_equal "Bearer #{raw_secret}", captured_auth
    refute_includes response.body, raw_secret
    assert_includes response.body, "[REDACTED]"

    conn.revoke!
    post "/v1/stand_ins/proxy",
      headers: headers(@egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => token,
        "X-Agent-Plane-Sandbox-Attestation" => attestation,
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Target-Endpoint" => "api",
        "X-Agent-Plane-Target-Path" => "/repos/acme/web-app/pulls"
      )
    assert_error 403, "connection_unavailable"
  ensure
    github_stub&.stop
  end

  test "revokes all stand-ins for a sandbox immediately and rejects expired stand-ins" do
    github_stub = LoopbackProvisioner.new { |_req| ["200 OK", JSON.generate(ok: true)] }
    Connection.create!(
      name: "acme-gh",
      compartment: "lab",
      kind: "static_token",
      service: "github",
      metadata: {
        "scopes" => ["repo"],
        "endpoints" => {"api" => github_stub.origin}
      },
      secret: "test-revoke-value-#{SecureRandom.hex(4)}"
    )

    _s1, token1, attest1 = issue_stand_in_for_test(sandbox_id: "sbx-rev", env_var: "GH_TOKEN", connection_name: "acme-gh")
    s2, token2, attest2 = issue_stand_in_for_test(sandbox_id: "sbx-exp", env_var: "GH_TOKEN", connection_name: "acme-gh")
    s2.update_column(:expires_at, 1.minute.ago)

    post "/v1/stand_ins/proxy",
      headers: headers(@egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => token2,
        "X-Agent-Plane-Sandbox-Attestation" => attest2,
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Target-Endpoint" => "api",
        "X-Agent-Plane-Target-Path" => "/user"
      )
    assert_error 401, "stand_in_expired"

    post "/v1/stand_ins/sbx-rev/revoke", headers: headers
    assert_response :ok
    assert_equal 1, response.parsed_body["revoked_count"]

    post "/v1/stand_ins/proxy",
      headers: headers(@egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => token1,
        "X-Agent-Plane-Sandbox-Attestation" => attest1,
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Target-Endpoint" => "api",
        "X-Agent-Plane-Target-Path" => "/user"
      )
    assert_error 401, "stand_in_revoked"
  ensure
    github_stub&.stop
  end

  test "refuses unscoped personal tokens as sandbox stand-ins while allowing scoped static, oauth, and github_app connections" do
    Connection.create!(name: "unscoped-pat", compartment: "lab", kind: "static_token", service: "github", metadata: {"unscoped" => true}, secret: "test-unscoped-value-#{SecureRandom.hex(4)}")
    Connection.create!(name: "bare-static", compartment: "lab", kind: "static_token", service: "github", metadata: {}, secret: "test-bare-value-#{SecureRandom.hex(4)}")
    Connection.create!(name: "scoped-static", compartment: "lab", kind: "static_token", service: "github", metadata: {"scopes" => ["repo"]}, secret: "test-scoped-value-#{SecureRandom.hex(4)}")
    Connection.create!(name: "oauth-conn", compartment: "lab", kind: "oauth", service: "github", metadata: {}, secret: "test-oauth-value-#{SecureRandom.hex(4)}")

    %w[unscoped-pat bare-static].each do |conn_name|
      assert_raises(StandIn::UnscopedTokenDisallowed) do
        StandIn.issue!(sandbox_id: "sbx-u", compartment: "lab", env_var: "GH_TOKEN", connection_name: conn_name)
      end
    end

    %w[scoped-static oauth-conn].each do |conn_name|
      stand_in, raw = StandIn.issue!(sandbox_id: "sbx-ok-#{conn_name}", compartment: "lab", env_var: "GH_TOKEN", connection_name: conn_name)
      assert stand_in.persisted?
      assert raw.start_with?("ap_si_")
    end
  end

  test "mints downscoped GitHub App installation tokens on proxy, caches them, and revokes on sandbox revocation" do
    rsa_key = OpenSSL::PKey::RSA.generate(2048)
    minted_prefix = "test-minted-#{SecureRandom.hex(6)}"
    mint_requests = []
    revoke_requests = []
    api_requests = []
    github_stub = LoopbackProvisioner.new do |req|
      if req.method == "POST" && req.path == "/app/installations/999001/access_tokens"
        mint_requests << req.body
        ["201 Created", JSON.generate(
          token: "#{minted_prefix}-#{mint_requests.size}",
          expires_at: 1.hour.from_now.utc.iso8601,
          permissions: {"contents" => "write", "pull_requests" => "write"}
        )]
      elsif req.method == "DELETE" && req.path == "/installation/token"
        revoke_requests << req.headers["authorization"]
        ["204 No Content", ""]
      else
        api_requests << {path: req.path, auth: req.headers["authorization"]}
        ["200 OK", JSON.generate(ok: true)]
      end
    end

    Connection.create!(
      name: "puma-gh-app",
      compartment: "lab",
      kind: "github_app",
      service: "github",
      metadata: {
        "app_id" => "424242",
        "installation_id" => "999001",
        "api_base_url" => github_stub.origin,
        "endpoints" => {"api" => github_stub.origin, "git" => github_stub.origin},
        "permissions" => {"contents" => "write", "pull_requests" => "write"}
      },
      secret: rsa_key.to_pem
    )

    _stand_in, token, attestation = issue_stand_in_for_test(
      sandbox_id: "sbx-ghapp-1",
      session_id: "sess-ghapp-1",
      env_var: "GH_TOKEN",
      connection_name: "puma-gh-app",
      repositories: ["puma/puma-ghsa-1234"],
      permissions: {"contents" => "write", "pull_requests" => "write"}
    )

    2.times do |i|
      post "/v1/stand_ins/proxy",
        headers: headers(@egress_token).merge(
          "X-Agent-Plane-Stand-In-Token" => token,
          "X-Agent-Plane-Sandbox-Attestation" => attestation,
          "X-Agent-Plane-Target-Method" => "GET",
          "X-Agent-Plane-Target-Endpoint" => "api",
          "X-Agent-Plane-Target-Path" => "/repos/puma/puma-ghsa-1234/pulls?page=#{i + 1}"
        )
      assert_response :ok
    end

    assert_equal 1, mint_requests.size, "expected minted GitHub App token to be cached"
    assert_equal ["puma-ghsa-1234"], mint_requests.first["repositories"]
    assert_equal 2, api_requests.size
    assert_equal "Bearer #{minted_prefix}-1", api_requests.first[:auth]

    post "/v1/stand_ins/sbx-ghapp-1/revoke", headers: headers
    assert_response :ok
    assert_equal 1, revoke_requests.size
    assert_equal "Bearer #{minted_prefix}-1", revoke_requests.first
  ensure
    github_stub&.stop
  end

  test "fails closed with 502 when GitHub App minting fails" do
    rsa_key = OpenSSL::PKey::RSA.generate(2048)
    github_stub = LoopbackProvisioner.new { |_req| ["500 Internal Server Error", JSON.generate(message: "boom")] }

    Connection.create!(
      name: "broken-gh-app",
      compartment: "lab",
      kind: "github_app",
      service: "github",
      metadata: {
        "app_id" => "424242",
        "installation_id" => "999001",
        "api_base_url" => github_stub.origin,
        "endpoints" => {"api" => github_stub.origin}
      },
      secret: rsa_key.to_pem
    )

    _stand_in, token, attestation = issue_stand_in_for_test(
      sandbox_id: "sbx-broken",
      env_var: "GH_TOKEN",
      connection_name: "broken-gh-app"
    )

    post "/v1/stand_ins/proxy",
      headers: headers(@egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => token,
        "X-Agent-Plane-Sandbox-Attestation" => attestation,
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Target-Endpoint" => "api",
        "X-Agent-Plane-Target-Path" => "/user"
      )
    assert_error 502, "credential_mint_failed"
  ensure
    github_stub&.stop
  end

  test "SEC-002: egress proxy refuses stand-in without matching sandbox attestation" do
    github_stub = LoopbackProvisioner.new { |_req| ["200 OK", JSON.generate(ok: true)] }
    Connection.create!(
      name: "attest-gh",
      compartment: "lab",
      kind: "static_token",
      service: "github",
      metadata: {
        "scopes" => ["repo"],
        "endpoints" => {"api" => github_stub.origin}
      },
      secret: "test-attest-value-#{SecureRandom.hex(4)}"
    )

    _s1, token1, _attest1 = issue_stand_in_for_test(sandbox_id: "sbx-a", env_var: "GH_TOKEN", connection_name: "attest-gh")
    _s2, _token2, attest2 = issue_stand_in_for_test(sandbox_id: "sbx-b", env_var: "GH_TOKEN", connection_name: "attest-gh")

    post "/v1/stand_ins/proxy",
      headers: headers(@egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => token1,
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Target-Endpoint" => "api",
        "X-Agent-Plane-Target-Path" => "/user"
      )
    assert_error 403, "sandbox_identity_required"

    post "/v1/stand_ins/proxy",
      headers: headers(@egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => token1,
        "X-Agent-Plane-Sandbox-Attestation" => attest2,
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Target-Endpoint" => "api",
        "X-Agent-Plane-Target-Path" => "/user"
      )
    assert_error 403, "sandbox_identity_mismatch"
  ensure
    github_stub&.stop
  end
end
