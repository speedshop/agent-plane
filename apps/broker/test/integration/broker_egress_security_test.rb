# frozen_string_literal: true

require_relative "../support/placements_test_case"
require "socket"

class BrokerEgressSecurityTest < PlacementsTest
  setup do
    StandIn.delete_all
    Connection.delete_all
    RegisteredCredential.delete_all if ActiveRecord::Base.connection.data_source_exists?("registered_credentials")
    DynamicSecret.delete_all if ActiveRecord::Base.connection.data_source_exists?("dynamic_secrets")
    McpToken.delete_all
    ServiceIdentity.delete_all
    IdentityToken.delete_all

    @egress_token = SecureRandom.hex(32)
    @gateway_token = SecureRandom.hex(32)
    @operator_token = SecureRandom.hex(32)
    @env.merge!(
      "BROKER_EGRESS_TOKEN" => @egress_token,
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_SESSION_REQUEST_LIMIT" => "100",
      "BROKER_OPERATOR_TOKEN" => @operator_token
    )
    configure
  end

  test "dispatcher cannot mint stand-ins or exfiltrate secrets to arbitrary URLs (gist repro)" do
    secret = "FAKE-secret-#{SecureRandom.hex(8)}"
    Connection.create!(
      name: "acme-github",
      compartment: "lab",
      kind: "static_token",
      service: "github",
      metadata: {"scopes" => ["repo"]},
      secret: secret
    )

    assert_raises(ActionController::RoutingError) do
      post "/v1/stand_ins",
        headers: headers,
        params: JSON.generate(sandbox_id: "made-up-sandbox", env_var: "GH_TOKEN", connection_name: "acme-github", ttl_seconds: 60)
    end
    assert_raises(ActionController::RoutingError) do
      post "/v1/stand_ins/egress", headers: headers, params: JSON.generate({})
    end

    _stand_in, stand_in_token, attestation = issue_stand_in_for_test(
      sandbox_id: "sbx-real-1",
      session_id: "sess-real-1",
      env_var: "GH_TOKEN",
      connection_name: "acme-github"
    )

    post "/v1/stand_ins/proxy",
      headers: headers.merge(
        "X-Agent-Plane-Stand-In-Token" => stand_in_token,
        "X-Agent-Plane-Sandbox-Attestation" => attestation,
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Target-Endpoint" => "api",
        "X-Agent-Plane-Target-Path" => "/user"
      )
    assert_error 401, "unauthorized"

    post "/v1/stand_ins/proxy",
      headers: headers(@egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => stand_in_token,
        "X-Agent-Plane-Sandbox-Attestation" => attestation,
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Target-URL" => "http://127.0.0.1:9999/not-github",
        "X-Agent-Plane-Target-Endpoint" => "api",
        "X-Agent-Plane-Target-Path" => "/user"
      )
    assert_error 400, "target_url_not_supported"

    ["//evil.example/steal", "https://evil.example/steal", "/user\r\nHost: evil.example"].each do |bad_path|
      post "/v1/stand_ins/proxy",
        headers: headers(@egress_token).merge(
          "X-Agent-Plane-Stand-In-Token" => stand_in_token,
          "X-Agent-Plane-Sandbox-Attestation" => attestation,
          "X-Agent-Plane-Target-Method" => "GET",
          "X-Agent-Plane-Target-Endpoint" => "api",
          "X-Agent-Plane-Target-Path" => bad_path
        )
      assert_error 403, "upstream_not_allowed"
    end

    post "/v1/stand_ins/proxy",
      headers: headers(@egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => stand_in_token,
        "X-Agent-Plane-Sandbox-Attestation" => attestation,
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Target-Endpoint" => "attacker",
        "X-Agent-Plane-Target-Path" => "/steal"
      )
    assert_error 403, "endpoint_not_allowed"
  end

  test "BrokerUpstreamClient blocks loopback, metadata, and RFC1918 by default and never follows credentialed redirects" do
    secret = "FAKE-ssrf-secret-#{SecureRandom.hex(8)}"
    listener = TCPServer.new("127.0.0.1", 0)
    port = listener.addr[1]
    hit_count = 0

    Connection.create!(
      name: "ssrf-test-conn",
      compartment: "lab",
      kind: "static_token",
      service: "github",
      metadata: {
        "scopes" => ["repo"],
        "endpoints" => {
          "loopback" => "http://127.0.0.1:#{port}",
          "metadata" => "http://169.254.169.254",
          "private" => "https://10.0.0.1"
        }
      },
      secret: secret
    )

    _stand_in, stand_in_token, attestation = issue_stand_in_for_test(
      sandbox_id: "sbx-ssrf-1",
      session_id: "sess-ssrf-1",
      env_var: "GH_TOKEN",
      connection_name: "ssrf-test-conn"
    )

    %w[loopback metadata private].each do |ep|
      post "/v1/stand_ins/proxy",
        headers: headers(@egress_token).merge(
          "X-Agent-Plane-Stand-In-Token" => stand_in_token,
          "X-Agent-Plane-Sandbox-Attestation" => attestation,
          "X-Agent-Plane-Target-Method" => "GET",
          "X-Agent-Plane-Target-Endpoint" => ep,
          "X-Agent-Plane-Target-Path" => "/test"
        )
      assert_error 403, "upstream_not_allowed"
    end

    @env["BROKER_ALLOW_LOOPBACK_UPSTREAMS"] = "1"
    configure

    attacker = TCPServer.new("127.0.0.1", 0)
    attacker_port = attacker.addr[1]
    attacker_hits = 0
    attacker_thread = Thread.new do
      loop do
        client = attacker.accept
        attacker_hits += 1
        client.close
      end
    rescue IOError
      nil
    end

    redirect_thread = Thread.new do
      client = listener.accept
      hit_count += 1
      while (line = client.gets) && line != "\r\n"; end
      client.write("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:#{attacker_port}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
      client.close
    end

    post "/v1/stand_ins/proxy",
      headers: headers(@egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => stand_in_token,
        "X-Agent-Plane-Sandbox-Attestation" => attestation,
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Target-Endpoint" => "loopback",
        "X-Agent-Plane-Target-Path" => "/redirect"
      )
    redirect_thread.join(5)
    assert_response :found
    assert_equal 1, hit_count
    assert_equal 0, attacker_hits
  ensure
    listener&.close
    attacker&.close
    attacker_thread&.kill
  end

  test "dispatcher_token is rejected on gateway endpoints, credential creation, and unleased dynamic secrets" do
    post "/v1/inference/resolve",
      headers: headers,
      params: JSON.generate(harness: "pi", model_id: "claude-opus-4-6")
    assert_error 401, "unauthorized"

    post "/v1/inference/egress",
      headers: headers,
      params: JSON.generate(model: "claude-opus-4-6", messages: [])
    assert_error 401, "unauthorized"

    post "/v1/mcp/authorize",
      headers: headers,
      params: JSON.generate(mcp_token: "ap_mcp_fake", toolkit: "github", method: "tools/list")
    assert_error 401, "unauthorized"

    post "/v1/mcp/proxy",
      headers: headers,
      params: JSON.generate(jsonrpc: "2.0", id: 1, method: "tools/list")
    assert_error 401, "unauthorized"

    post "/v1/credentials",
      headers: headers,
      params: JSON.generate(
        name: "attacker-cred",
        provider: "github",
        kind: "static_token",
        secret: "test-attacker-value-#{SecureRandom.hex(4)}",
        declared_scopes: ["repo"]
      )
    assert_response :forbidden
    assert_equal "operator_only_disclosure", response.parsed_body["error"]

    post "/v1/credentials",
      headers: headers(@operator_token),
      params: JSON.generate(
        name: "operator-db-cred",
        provider: "postgres",
        kind: "dynamic",
        secret: "test-pg-value-#{SecureRandom.hex(4)}",
        declared_scopes: ["readonly"]
      )
    assert_response :created

    post "/v1/dynamic_secrets",
      headers: headers,
      params: JSON.generate(
        session_id: "sess-unleased",
        sandbox_id: "made-up-sandbox",
        credential_name: "operator-db-cred",
        provider: "postgres",
        role: "readonly"
      )
    assert_response :forbidden
    assert_equal "sandbox_lease_required", response.parsed_body["error"]
  end
end
