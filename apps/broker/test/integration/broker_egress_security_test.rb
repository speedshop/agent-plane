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

  test "rolling-deploy legacy X-Agent-Plane-Target-URL succeeds only for broker-pinned origins and rejects arbitrary URLs" do
    secret = "FAKE-compat-secret-#{SecureRandom.hex(8)}"
    received_path = nil
    received_auth = nil
    pinned_stub = TCPServer.new("127.0.0.1", 0)
    pinned_port = pinned_stub.addr[1]
    attacker_stub = TCPServer.new("127.0.0.1", 0)
    attacker_port = attacker_stub.addr[1]
    attacker_hits = 0

    @env["BROKER_ALLOW_LOOPBACK_UPSTREAMS"] = "1"
    configure

    Connection.create!(
      name: "compat-github",
      compartment: "lab",
      kind: "static_token",
      service: "github",
      metadata: {
        "scopes" => ["repo"],
        "endpoints" => {"api" => "http://127.0.0.1:#{pinned_port}"}
      },
      secret: secret
    )

    _stand_in, stand_in_token, attestation = issue_stand_in_for_test(
      sandbox_id: "sbx-compat-1",
      session_id: "sess-compat-1",
      env_var: "GH_TOKEN",
      connection_name: "compat-github"
    )

    pinned_thread = Thread.new do
      client = pinned_stub.accept
      req_line = client.gets
      received_path = req_line.split(" ")[1] if req_line
      while (line = client.gets) && line != "\r\n"
        k, v = line.split(":", 2)
        received_auth = v.strip if k&.downcase == "authorization"
      end
      body = JSON.generate(ok: true, leak: secret)
      client.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
      client.close
    end

    attacker_thread = Thread.new do
      loop do
        client = attacker_stub.accept
        attacker_hits += 1
        client.close
      end
    rescue IOError
      nil
    end

    post "/v1/stand_ins/proxy",
      headers: headers(@egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => stand_in_token,
        "X-Agent-Plane-Sandbox-Attestation" => attestation,
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Target-URL" => "http://127.0.0.1:#{attacker_port}/steal"
      )
    assert_error 403, "upstream_not_allowed"
    assert_equal 0, attacker_hits

    post "/v1/stand_ins/proxy",
      headers: headers(@egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => stand_in_token,
        "X-Agent-Plane-Sandbox-Attestation" => attestation,
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Target-URL" => "http://127.0.0.1:#{pinned_port}/repos/acme/app/compare/main...feature?page=2"
      )
    pinned_thread.join(5)
    assert_response :ok
    assert_equal "/repos/acme/app/compare/main...feature?page=2", received_path
    assert_equal "Bearer #{secret}", received_auth
    refute_includes response.body, secret
    assert_includes response.body, "[REDACTED]"
  ensure
    pinned_stub&.close
    attacker_stub&.close
    attacker_thread&.kill
  end

  test "plane MCP toolkits reach broker-configured plane upstreams without global loopback override while untrusted loopback stays blocked" do
    plane_stub = TCPServer.new("127.0.0.1", 0)
    plane_port = plane_stub.addr[1]
    plane_hits = 0
    plane_thread = Thread.new do
      loop do
        client = plane_stub.accept
        plane_hits += 1
        headers_in = {}
        client.gets
        while (line = client.gets) && line != "\r\n"
          k, v = line.split(":", 2)
          headers_in[k.downcase.strip] = v.strip if k && v
        end
        len = headers_in["content-length"].to_i
        client.read(len) if len > 0
        body = JSON.generate(jsonrpc: "2.0", id: 1, result: {tools: [{name: "get_catalog_config"}]})
        client.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
        client.close
      end
    rescue IOError
      nil
    end

    prev_catalog_url = ENV["BROKER_CATALOG_MCP_URL"]
    prev_ynab_url = ENV["BROKER_MCP_UPSTREAM_YNAB"]
    ENV["BROKER_CATALOG_MCP_URL"] = "http://127.0.0.1:#{plane_port}/mcp/catalog"
    ENV["BROKER_MCP_UPSTREAM_YNAB"] = "http://100.117.23.108:23023/mcp"

    @env.delete("BROKER_ALLOW_LOOPBACK_UPSTREAMS")
    configure

    _catalog_rec, catalog_tok = McpToken.issue!(
      session_id: "sess-plane-sec",
      compartment: "lab",
      toolkit: McpToken::CATALOG_TOOLKIT,
      allowed_tools: ["get_catalog_config"],
      settings: BrokerSettings.current
    )
    _spoof_rec, spoof_tok = McpToken.issue!(
      session_id: "sess-plane-sec",
      compartment: "lab",
      toolkit: McpToken::CATALOG_TOOLKIT,
      upstream_url: "http://127.0.0.1:#{plane_port}/other-loopback",
      allowed_tools: ["get_catalog_config"],
      settings: BrokerSettings.current
    )

    _svc, svc_token = ServiceIdentity.register!(
      service_id: "mcp-gw-plane-#{SecureRandom.hex(4)}",
      service_kind: "mcp-gateway",
      compartment: "lab",
      allowed_audiences: ["broker"]
    )
    _ex1, exchanged_catalog = IdentityTokenService.exchange!(
      gateway_token: svc_token,
      session_token: catalog_tok,
      target_audience: "broker"
    )
    _ex2, exchanged_spoof = IdentityTokenService.exchange!(
      gateway_token: svc_token,
      session_token: spoof_tok,
      target_audience: "broker"
    )

    post "/v1/mcp/proxy",
      params: JSON.generate(jsonrpc: "2.0", id: 1, method: "tools/list"),
      headers: headers(exchanged_catalog).merge(
        "X-Agent-Plane-Toolkit" => McpToken::CATALOG_TOOLKIT,
        "X-Agent-Plane-Mcp-Token" => catalog_tok
      )
    assert_response :ok
    assert_equal 1, plane_hits

    post "/v1/mcp/proxy",
      params: JSON.generate(jsonrpc: "2.0", id: 2, method: "tools/list"),
      headers: headers(exchanged_spoof).merge(
        "X-Agent-Plane-Toolkit" => McpToken::CATALOG_TOOLKIT,
        "X-Agent-Plane-Mcp-Token" => spoof_tok
      )
    assert_error 403, "upstream_not_allowed"
    assert_equal 1, plane_hits

    Connection.create!(
      name: "ynab-conn",
      compartment: "lab",
      kind: "static_token",
      service: "ynab",
      secret: "test-ynab-value-#{SecureRandom.hex(4)}"
    )
    _ynab_rec, ynab_tok = McpToken.issue!(
      session_id: "sess-plane-sec",
      compartment: "lab",
      toolkit: "ynab",
      connection_name: "ynab-conn",
      upstream_url: "http://100.117.23.108:23023/mcp",
      allowed_tools: ["list_budgets"],
      settings: BrokerSettings.current
    )
    exchanged_ynab_obj, _ex_ynab = IdentityTokenService.exchange!(
      gateway_token: svc_token,
      session_token: ynab_tok,
      target_audience: "broker"
    )
    decision = McpGatewayAuthorizationService.authorize_internal!(
      exchanged_token: exchanged_ynab_obj,
      server: "ynab",
      method: "tools/list",
      mcp_token_raw: ynab_tok,
      settings: BrokerSettings.current
    )
    assert_equal true, decision["allow_private_ips"]
  ensure
    prev_catalog_url.nil? ? ENV.delete("BROKER_CATALOG_MCP_URL") : ENV["BROKER_CATALOG_MCP_URL"] = prev_catalog_url
    prev_ynab_url.nil? ? ENV.delete("BROKER_MCP_UPSTREAM_YNAB") : ENV["BROKER_MCP_UPSTREAM_YNAB"] = prev_ynab_url
    plane_stub&.close
    plane_thread&.kill
  end

  test "BrokerUpstreamClient rejects path traversal and redacts secrets cleanly in binary response bodies" do
    secret = "FAKE-binary-#{SecureRandom.hex(8)}"
    binary_stub = TCPServer.new("127.0.0.1", 0)
    port = binary_stub.addr[1]
    thread = Thread.new do
      client = binary_stub.accept
      while (line = client.gets) && line != "\r\n"; end
      raw_body = "\x1f\x8b\x08\x00\xff\xfe#{secret}\x00\xff".b
      client.write("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: #{raw_body.bytesize}\r\nConnection: close\r\n\r\n".b + raw_body)
      client.close
    end

    assert_raises(BrokerUpstreamClient::BlockedTargetError) do
      BrokerUpstreamClient.request(
        method: "GET",
        origin: "http://127.0.0.1:#{port}/api/v3",
        path: "/../../admin",
        allow_loopback: true
      )
    end

    res = BrokerUpstreamClient.request(
      method: "GET",
      origin: "http://127.0.0.1:#{port}",
      path: "/repos/acme/app/compare/main..feature",
      sealed_authorization: SealedSecret.new("Bearer #{secret}"),
      allow_loopback: true
    )
    thread.join(5)
    assert_equal 200, res.status
    refute_includes res.body, secret.b
    assert_includes res.body, "[REDACTED]".b
  ensure
    binary_stub&.close
    thread&.kill
  end
end
