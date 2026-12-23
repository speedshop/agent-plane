# frozen_string_literal: true

require_relative "../support/placements_test_case"
require "base64"
require "socket"

class BrokerCredentialBoundaryTest < PlacementsTest
  setup do
    ModelRoute.delete_all
    McpToken.delete_all
    StandIn.delete_all
    Connection.delete_all
    IdentityToken.delete_all
    ServiceIdentity.delete_all

    @gateway_token = SecureRandom.hex(32)
    @egress_token = SecureRandom.hex(32)
    @host_key_file = Tempfile.create("broker-boundary-host-key")
    @host_key_file.write(SecureRandom.hex(32))
    @host_key_file.flush

    @servers = []
    @env["BROKER_ALLOW_LOOPBACK_UPSTREAMS"] = "1"
    configure
  end

  teardown do
    @servers.each do |srv, thread|
      srv.close rescue nil
      thread.kill rescue nil
      thread.join(1)
    end
    ModelRoute.delete_all
    McpToken.delete_all
    StandIn.delete_all
    Connection.delete_all
    IdentityToken.delete_all
    ServiceIdentity.delete_all
    if @host_key_file
      @host_key_file.close
      File.unlink(@host_key_file.path) if File.exist?(@host_key_file.path)
    end
  end

  test "POST /v1/inference/egress injects credentials on egress, redacts leaked secrets, enforces dual-principal tokens, and audits" do
    raw_api_key = "sk-ant-broker-only-secret-#{SecureRandom.hex(8)}"
    captured = {}

    upstream_url = start_local_upstream do |req|
      captured[:api_key] = req[:headers]["x-api-key"]
      captured[:anthropic_version] = req[:headers]["anthropic-version"]
      captured[:body] = req[:body]
      [200, {"Content-Type" => "application/json"}, JSON.generate(id: "msg_1", echo: "leaked #{raw_api_key} here")]
    end

    @env.merge!(
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_PI_MODEL" => "claude-opus-4-6",
      "BROKER_SESSION_REQUEST_LIMIT" => "100",
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_ROUTE_ANTHROPIC_API_API_KEY" => raw_api_key,
      "BROKER_ROUTE_ANTHROPIC_API_UPSTREAM_URL" => "#{upstream_url}/v1/messages"
    )
    configure

    ModelRoute.create!(
      name: "anthropic-api",
      compartment: "lab",
      provider: "anthropic",
      billing: "api_key",
      priority: 10,
      secret: raw_api_key
    )

    _svc, svc_token = ServiceIdentity.register!(
      service_id: "model-gateway",
      service_kind: "model-gateway",
      compartment: "lab",
      allowed_audiences: ["broker"]
    )
    _tok, session_token = IdentityTokenService.issue!(
      identity_type: "session",
      identity_id: "sess-inf-1",
      session_id: "sess-inf-1",
      audience: "model-gateway",
      compartment: "lab"
    )

    post "/v1/inference/egress",
      params: JSON.generate(model: "claude-opus-4-6", messages: []),
      headers: headers(svc_token).merge("X-Agent-Plane-Harness" => "pi", "X-Agent-Plane-Route-Path" => "messages")
    assert_error 403, "gateway_exchange_required"

    post "/v1/tokens/exchange",
      params: JSON.generate(session_token: session_token, target_audience: "broker"),
      headers: headers(svc_token)
    assert_response :created
    exchanged = response.parsed_body.fetch("token")

    post "/v1/inference/egress",
      params: JSON.generate(model: "claude-opus-4-6", messages: []),
      headers: headers(exchanged).merge(
        "X-Agent-Plane-Harness" => "pi",
        "X-Agent-Plane-Route-Path" => "messages",
        "X-Agent-Plane-Session-Id" => "sess-other"
      )
    assert_error 403, "session_mismatch"

    before_audit = AuditEntry.count
    post "/v1/inference/egress",
      params: JSON.generate(model: "claude-opus-4-6", messages: [{role: "user", content: "hi"}]),
      headers: headers(exchanged).merge("X-Agent-Plane-Harness" => "pi", "X-Agent-Plane-Route-Path" => "messages")
    assert_response :ok
    assert_equal "anthropic-api", response.headers["X-Agent-Plane-Route"]
    assert_equal raw_api_key, captured[:api_key]
    assert_equal "2023-06-01", captured[:anthropic_version]
    refute_includes response.body, raw_api_key
    assert_includes response.body, "[REDACTED]"
    assert_operator AuditEntry.count, :>, before_audit
    refute_includes AuditEntry.last.details_json, raw_api_key
  end

  test "POST /v1/mcp/proxy enforces dual-principal exchange, injects upstream credentials, redacts secrets, and refuses revoked tokens" do
    raw_mcp_secret = "sentry_upstream_secret_#{SecureRandom.hex(10)}"
    captured = {}

    upstream_url = start_local_upstream do |req|
      captured[:authorization] = req[:headers]["authorization"]
      captured[:body] = req[:body]
      [
        200,
        {"Content-Type" => "application/json", "Mcp-Session-Id" => "upstream-mcp-sess-9"},
        JSON.generate(jsonrpc: "2.0", id: 1, result: {ok: true, leak: raw_mcp_secret})
      ]
    end

    @env.merge!(
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_PI_MODEL" => "claude-opus-4-6",
      "BROKER_SESSION_REQUEST_LIMIT" => "100",
      "BROKER_GATEWAY_TOKEN" => @gateway_token
    )
    configure

    Connection.create!(
      name: "sentry-proxy-conn",
      compartment: "lab",
      kind: "static_token",
      service: "sentry",
      secret: raw_mcp_secret
    )

    post "/v1/mcp/tokens",
      params: JSON.generate(
        session_id: "sess-mcp-proxy",
        toolkit: "sentry",
        upstream_url: upstream_url,
        connection_name: "sentry-proxy-conn",
        allowed_tools: ["list_issues"],
        forbidden_tools: ["delete_issue"]
      ),
      headers: headers
    assert_response :created
    mcp_token = response.parsed_body.fetch("token")

    _svc, svc_token = ServiceIdentity.register!(
      service_id: "mcp-gateway",
      service_kind: "mcp-gateway",
      compartment: "lab",
      allowed_audiences: ["broker"]
    )

    rpc_body = JSON.generate(jsonrpc: "2.0", id: 1, method: "tools/call", params: {name: "list_issues", arguments: {}})

    post "/v1/mcp/proxy",
      params: rpc_body,
      headers: headers(@gateway_token).merge("X-Agent-Plane-Toolkit" => "sentry", "X-Agent-Plane-Mcp-Token" => mcp_token)
    assert_error 403, "gateway_exchange_required"

    post "/v1/tokens/exchange",
      params: JSON.generate(session_token: mcp_token, target_audience: "broker"),
      headers: headers(svc_token)
    assert_response :created
    exchanged = response.parsed_body.fetch("token")

    post "/v1/mcp/proxy",
      params: rpc_body,
      headers: headers(exchanged).merge("X-Agent-Plane-Toolkit" => "sentry", "X-Agent-Plane-Mcp-Token" => mcp_token)
    assert_response :ok
    assert_equal "Bearer #{raw_mcp_secret}", captured[:authorization]
    assert_equal "upstream-mcp-sess-9", response.headers["Mcp-Session-Id"]
    assert_equal ["list_issues"], JSON.parse(response.headers["X-Agent-Plane-Allowed-Tools"])
    assert_equal ["delete_issue"], JSON.parse(response.headers["X-Agent-Plane-Forbidden-Tools"])
    refute_includes response.body, raw_mcp_secret
    assert_includes response.body, "[REDACTED]"

    captured.clear
    post "/v1/mcp/proxy",
      params: JSON.generate(jsonrpc: "2.0", id: 2, method: "tools/call", params: {name: "delete_issue", arguments: {}}),
      headers: headers(exchanged).merge("X-Agent-Plane-Toolkit" => "sentry", "X-Agent-Plane-Mcp-Token" => mcp_token)
    assert_error 403, "grant_denied"
    assert_nil captured[:authorization]

    post "/v1/mcp/tokens/sess-mcp-proxy/revoke", headers: headers
    assert_response :ok
    post "/v1/mcp/proxy",
      params: rpc_body,
      headers: headers(exchanged).merge("X-Agent-Plane-Toolkit" => "sentry", "X-Agent-Plane-Mcp-Token" => mcp_token)
    assert_error 403, "invalid_mcp_token"
  end

  test "POST /v1/mcp/proxy authorizes plane-provided sandbox toolkit even when session has a PinnedSessionPolicy" do
    captured = {}
    upstream_url = start_local_upstream do |req|
      captured[:authorization] = req[:headers]["authorization"]
      [200, {"Content-Type" => "application/json"}, JSON.generate(jsonrpc: "2.0", id: 1, result: {tools: [{name: "exec"}]})]
    end

    @env.merge!(
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_PI_MODEL" => "claude-opus-4-6",
      "BROKER_SESSION_REQUEST_LIMIT" => "100",
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_SANDBOX_CAPABILITY_SECRET" => SecureRandom.hex(32)
    )
    configure

    session_id = "sess-pinned-sandbox"
    PinnedSessionPolicy.pin!(
      session_id: session_id,
      project: "demo",
      compartment: "lab",
      repository: "acme/web-app",
      template_name: "dev",
      policy_revision: "rev-1",
      resolved_grants: {"sandbox" => {"granted" => {"cpu" => 2}}}
    )

    post "/v1/mcp/tokens",
      params: JSON.generate(
        session_id: session_id,
        toolkit: "sandbox",
        upstream_url: upstream_url,
        allowed_tools: ["*"],
        sandbox_grant: {max_cpus: 2, max_memory_mib: 1024}
      ),
      headers: headers
    assert_response :created
    sandbox_mcp_token = response.parsed_body.fetch("token")

    _svc, svc_token = ServiceIdentity.register!(
      service_id: "mcp-gateway-pinned",
      service_kind: "mcp-gateway",
      compartment: "lab",
      allowed_audiences: ["broker"]
    )
    post "/v1/tokens/exchange",
      params: JSON.generate(session_token: sandbox_mcp_token, target_audience: "broker"),
      headers: headers(svc_token)
    assert_response :created
    exchanged = response.parsed_body.fetch("token")

    post "/v1/mcp/proxy",
      params: JSON.generate(jsonrpc: "2.0", id: 1, method: "tools/list"),
      headers: headers(exchanged).merge("X-Agent-Plane-Toolkit" => "sandbox", "X-Agent-Plane-Mcp-Token" => sandbox_mcp_token)
    assert_response :ok
    assert captured[:authorization]&.start_with?("Bearer v1."), "expected Broker to inject signed SandboxCapabilityToken"
  ensure
    PinnedSessionPolicy.where(session_id: "sess-pinned-sandbox").delete_all
  end

  test "POST /v1/stand_ins/proxy injects Bearer and Basic credentials, redacts secrets, audits, and refuses revoked stand-ins" do
    raw_gh_secret = "ghp_broker_only_stand_in_#{SecureRandom.hex(10)}"
    captured_auths = []

    upstream_url = start_local_upstream do |req|
      captured_auths << req[:headers]["authorization"]
      [200, {"Content-Type" => "application/json"}, JSON.generate(ok: true, accidental_echo: raw_gh_secret)]
    end

    @env.merge!("BROKER_EGRESS_TOKEN" => @egress_token)
    configure

    Connection.create!(
      name: "acme-gh-proxy",
      compartment: "lab",
      kind: "static_token",
      service: "github",
      metadata: {
        "scopes" => ["contents:write"],
        "endpoints" => {"api" => upstream_url, "git" => upstream_url}
      },
      secret: raw_gh_secret
    )

    _stand_in, stand_in_token, attestation = issue_stand_in_for_test(
      sandbox_id: "sbx-proxy-1",
      session_id: "sess-proxy-1",
      env_var: "GH_TOKEN",
      connection_name: "acme-gh-proxy",
      repository: "acme/web-app",
      ttl_seconds: 600
    )

    before_audit = AuditEntry.count
    post "/v1/stand_ins/proxy",
      params: JSON.generate(title: "PR"),
      headers: headers(@egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => stand_in_token,
        "X-Agent-Plane-Sandbox-Attestation" => attestation,
        "X-Agent-Plane-Repository" => "acme/web-app",
        "X-Agent-Plane-Target-Endpoint" => "api",
        "X-Agent-Plane-Target-Path" => "/repos/acme/web-app/pulls",
        "X-Agent-Plane-Target-Method" => "POST",
        "X-Agent-Plane-Auth-Mode" => "bearer"
      )
    assert_response :ok
    assert_equal "Bearer #{raw_gh_secret}", captured_auths.last
    refute_includes response.body, raw_gh_secret
    assert_includes response.body, "[REDACTED]"
    assert_operator AuditEntry.count, :>, before_audit
    assert_equal "sess-proxy-1", AuditEntry.last.session_id
    refute_includes AuditEntry.last.details_json, raw_gh_secret

    post "/v1/stand_ins/proxy",
      params: "",
      headers: headers(@egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => stand_in_token,
        "X-Agent-Plane-Sandbox-Attestation" => attestation,
        "X-Agent-Plane-Repository" => "acme/web-app",
        "X-Agent-Plane-Target-Endpoint" => "git",
        "X-Agent-Plane-Target-Path" => "/acme/web-app.git/info/refs",
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Auth-Mode" => "basic"
      )
    assert_response :ok
    expected_basic = "Basic #{Base64.strict_encode64("x-access-token:#{raw_gh_secret}")}"
    assert_equal expected_basic, captured_auths.last

    post "/v1/stand_ins/sbx-proxy-1/revoke", headers: headers
    assert_response :ok
    post "/v1/stand_ins/proxy",
      params: "",
      headers: headers(@egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => stand_in_token,
        "X-Agent-Plane-Sandbox-Attestation" => attestation,
        "X-Agent-Plane-Repository" => "acme/web-app",
        "X-Agent-Plane-Target-Endpoint" => "api",
        "X-Agent-Plane-Target-Path" => "/repos/acme/web-app",
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Auth-Mode" => "bearer"
      )
    assert_error 401, "stand_in_revoked"
  end

  test "POST /v1/mcp/proxy injects static upstream_headers, custom auth_header, and multi-header auth_headers secrets with full redaction" do
    dd_api_key = "dd_api_secret_#{SecureRandom.hex(10)}"
    dd_app_key = "dd_app_secret_#{SecureRandom.hex(10)}"
    nr_api_key = "NRAK-secret-#{SecureRandom.hex(10)}"
    dd_mcp_token = "dd_mcp_oauth_#{SecureRandom.hex(10)}"
    captured = {}

    upstream_url = start_local_upstream do |req|
      captured[:headers] = req[:headers]
      [
        200,
        {"Content-Type" => "application/json"},
        JSON.generate(
          jsonrpc: "2.0",
          id: 1,
          result: {ok: true, echo: "#{dd_api_key} #{dd_app_key} #{nr_api_key} #{dd_mcp_token}"}
        )
      ]
    end

    @env.merge!(
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_PI_MODEL" => "claude-opus-4-6",
      "BROKER_SESSION_REQUEST_LIMIT" => "100",
      "BROKER_GATEWAY_TOKEN" => @gateway_token
    )
    configure

    bad_conn = Connection.new(
      name: "bad-headers-conn",
      compartment: "lab",
      kind: "static_token",
      service: "datadog",
      secret: dd_mcp_token,
      metadata: {"upstream_headers" => {"Authorization" => "Bearer spoofed"}}
    )
    refute bad_conn.valid?, "upstream_headers must reject Authorization override"

    Connection.create!(
      name: "datadog-mcp-conn",
      compartment: "lab",
      kind: "static_token",
      service: "datadog",
      secret: dd_mcp_token,
      metadata: {"upstream_headers" => {"X-Datadog-MCP-Toolsets" => "all"}}
    )
    Connection.create!(
      name: "datadog-api-conn",
      compartment: "lab",
      kind: "static_token",
      service: "datadog",
      secret: JSON.generate("DD-API-KEY" => dd_api_key, "DD-APPLICATION-KEY" => dd_app_key),
      metadata: {"auth_headers" => true, "upstream_headers" => {"X-Custom-Source" => "agent-plane"}}
    )
    Connection.create!(
      name: "newrelic-conn",
      compartment: "lab",
      kind: "static_token",
      service: "newrelic",
      secret: nr_api_key,
      metadata: {"auth_header" => "API-Key"}
    )

    _svc, svc_token = ServiceIdentity.register!(
      service_id: "mcp-gateway-headers",
      service_kind: "mcp-gateway",
      compartment: "lab",
      allowed_audiences: ["broker"]
    )
    rpc_body = JSON.generate(jsonrpc: "2.0", id: 1, method: "tools/call", params: {name: "list_metrics", arguments: {}})

    post "/v1/mcp/tokens",
      params: JSON.generate(session_id: "sess-hdr-1", toolkit: "datadog", upstream_url: upstream_url, connection_name: "datadog-mcp-conn", allowed_tools: ["*"]),
      headers: headers
    assert_response :created
    tok1 = response.parsed_body.fetch("token")
    post "/v1/tokens/exchange", params: JSON.generate(session_token: tok1, target_audience: "broker"), headers: headers(svc_token)
    assert_response :created
    ex1 = response.parsed_body.fetch("token")

    captured.clear
    post "/v1/mcp/proxy", params: rpc_body, headers: headers(ex1).merge("X-Agent-Plane-Toolkit" => "datadog", "X-Agent-Plane-Mcp-Token" => tok1)
    assert_response :ok
    assert_equal "Bearer #{dd_mcp_token}", captured.dig(:headers, "authorization")
    assert_equal "all", captured.dig(:headers, "x-datadog-mcp-toolsets")
    refute_includes response.body, dd_mcp_token

    post "/v1/mcp/tokens",
      params: JSON.generate(session_id: "sess-hdr-2", toolkit: "datadog_api", upstream_url: upstream_url, connection_name: "datadog-api-conn", allowed_tools: ["*"]),
      headers: headers
    assert_response :created
    tok2 = response.parsed_body.fetch("token")
    post "/v1/tokens/exchange", params: JSON.generate(session_token: tok2, target_audience: "broker"), headers: headers(svc_token)
    assert_response :created
    ex2 = response.parsed_body.fetch("token")

    captured.clear
    post "/v1/mcp/proxy", params: rpc_body, headers: headers(ex2).merge("X-Agent-Plane-Toolkit" => "datadog_api", "X-Agent-Plane-Mcp-Token" => tok2)
    assert_response :ok
    assert_nil captured.dig(:headers, "authorization")
    assert_equal dd_api_key, captured.dig(:headers, "dd-api-key")
    assert_equal dd_app_key, captured.dig(:headers, "dd-application-key")
    assert_equal "agent-plane", captured.dig(:headers, "x-custom-source")
    refute_includes response.body, dd_api_key
    refute_includes response.body, dd_app_key

    post "/v1/mcp/tokens",
      params: JSON.generate(session_id: "sess-hdr-3", toolkit: "newrelic", upstream_url: upstream_url, connection_name: "newrelic-conn", allowed_tools: ["*"]),
      headers: headers
    assert_response :created
    tok3 = response.parsed_body.fetch("token")
    post "/v1/tokens/exchange", params: JSON.generate(session_token: tok3, target_audience: "broker"), headers: headers(svc_token)
    assert_response :created
    ex3 = response.parsed_body.fetch("token")

    captured.clear
    post "/v1/mcp/proxy", params: rpc_body, headers: headers(ex3).merge("X-Agent-Plane-Toolkit" => "newrelic", "X-Agent-Plane-Mcp-Token" => tok3)
    assert_response :ok
    assert_nil captured.dig(:headers, "authorization")
    assert_equal nr_api_key, captured.dig(:headers, "api-key")
    refute_includes response.body, nr_api_key
  end

  test "POST /v1/mcp/authorize and /v1/mcp/proxy return progressive exposure by default for external MCPs and direct for opt-out or plane toolkits" do
    upstream_url = start_local_upstream do |_req|
      [200, {"Content-Type" => "application/json"}, JSON.generate(jsonrpc: "2.0", id: 1, result: {tools: []})]
    end

    @env.merge!(
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_PI_MODEL" => "claude-opus-4-6",
      "BROKER_SESSION_REQUEST_LIMIT" => "100",
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_SANDBOX_CAPABILITY_SECRET" => SecureRandom.hex(32)
    )
    configure

    Connection.create!(
      name: "ext-sentry",
      compartment: "lab",
      kind: "static_token",
      service: "sentry",
      secret: "sentry-secret-token-12345"
    )
    Connection.create!(
      name: "ext-small",
      compartment: "lab",
      kind: "static_token",
      service: "small",
      secret: "small-secret-token-12345"
    )

    session_id = "sess-exposure-modes"
    PinnedSessionPolicy.pin!(
      session_id: session_id,
      project: "demo",
      compartment: "lab",
      repository: "acme/demo",
      template_name: "dev",
      policy_revision: "rev-exposure",
      resolved_grants: {
        "mcp" => {
          "sentry" => {
            "connection" => "ext-sentry",
            "upstream_url" => upstream_url,
            "granted" => ["list_*"],
            "forbidden" => ["delete_*"]
          },
          "small" => {
            "connection" => "ext-small",
            "upstream_url" => upstream_url,
            "granted" => ["ping"],
            "exposure" => "direct"
          }
        }
      }
    )

    post "/v1/mcp/tokens",
      params: JSON.generate(
        session_id: session_id,
        toolkit: "sandbox",
        upstream_url: upstream_url,
        allowed_tools: ["exec"]
      ),
      headers: headers
    assert_response :created
    sandbox_token = response.parsed_body.fetch("token")

    _svc, svc_token = ServiceIdentity.register!(
      service_id: "mcp-gateway-exposure",
      service_kind: "mcp-gateway",
      compartment: "lab",
      allowed_audiences: ["broker"]
    )
    _tok, session_token = IdentityTokenService.issue!(
      identity_type: "session",
      identity_id: session_id,
      session_id: session_id,
      audience: "mcp-gateway-exposure",
      compartment: "lab"
    )

    post "/v1/tokens/exchange",
      params: JSON.generate(session_token: session_token, target_audience: "broker"),
      headers: headers(svc_token)
    assert_response :created
    exchanged = response.parsed_body.fetch("token")

    post "/v1/mcp/authorize",
      params: JSON.generate(server: "sentry", method: "tools/list"),
      headers: headers(exchanged)
    assert_response :ok
    assert_equal "progressive", response.parsed_body["exposure"]

    post "/v1/mcp/authorize",
      params: JSON.generate(server: "small", method: "tools/list"),
      headers: headers(exchanged)
    assert_response :ok
    assert_equal "direct", response.parsed_body["exposure"]

    post "/v1/mcp/authorize",
      params: JSON.generate(server: "sandbox", method: "tools/list", mcp_token: sandbox_token),
      headers: headers(exchanged)
    assert_response :ok
    assert_equal "direct", response.parsed_body["exposure"]

    post "/v1/mcp/proxy",
      params: JSON.generate(jsonrpc: "2.0", id: 1, method: "tools/list"),
      headers: headers(exchanged).merge("X-Agent-Plane-Toolkit" => "sentry")
    assert_response :ok
    assert_equal "progressive", response.headers["X-Agent-Plane-Mcp-Exposure"]

    post "/v1/mcp/proxy",
      params: JSON.generate(jsonrpc: "2.0", id: 2, method: "tools/list"),
      headers: headers(exchanged).merge("X-Agent-Plane-Toolkit" => "small")
    assert_response :ok
    assert_equal "direct", response.headers["X-Agent-Plane-Mcp-Exposure"]
  end

  test "POST /v1/mcp/proxy forwards template grant and McpToken upstream_headers merged with connection upstream_headers and rejects disallowed headers" do
    dd_secret = "dd_oauth_token_#{SecureRandom.hex(10)}"
    captured = {}

    upstream_url = start_local_upstream do |req|
      captured[:headers] = req[:headers]
      [200, {"Content-Type" => "application/json"}, JSON.generate(jsonrpc: "2.0", id: 1, result: {tools: []})]
    end

    @env.merge!(
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_PI_MODEL" => "claude-opus-4-6",
      "BROKER_SESSION_REQUEST_LIMIT" => "100",
      "BROKER_GATEWAY_TOKEN" => @gateway_token
    )
    configure

    bad_cookie_conn = Connection.new(
      name: "bad-cookie-conn",
      compartment: "lab",
      kind: "static_token",
      service: "datadog",
      secret: dd_secret,
      metadata: {"upstream_headers" => {"Cookie" => "sid=evil"}}
    )
    refute bad_cookie_conn.valid?, "Connection upstream_headers must reject Cookie"

    Connection.create!(
      name: "datadog-grant-hdrs-conn",
      compartment: "lab",
      kind: "static_token",
      service: "datadog",
      secret: dd_secret,
      metadata: {
        "upstream_headers" => {
          "X-Shared-Header" => "from-connection",
          "X-Conn-Only" => "conn-value"
        }
      }
    )

    %w[Authorization Cookie Host Proxy-Authorization].each do |forbidden|
      post "/v1/mcp/tokens",
        params: JSON.generate(
          session_id: "sess-bad-hdr",
          toolkit: "datadog",
          upstream_url: upstream_url,
          connection_name: "datadog-grant-hdrs-conn",
          allowed_tools: ["*"],
          metadata: {"upstream_headers" => {forbidden => "spoofed"}}
        ),
        headers: headers
      assert_error 422, "invalid_mcp_token"
    end

    post "/v1/mcp/tokens",
      params: JSON.generate(
        session_id: "sess-bad-crlf",
        toolkit: "datadog",
        upstream_url: upstream_url,
        connection_name: "datadog-grant-hdrs-conn",
        allowed_tools: ["*"],
        metadata: {"upstream_headers" => {"X-Datadog-MCP-Toolsets" => "all\r\nX-Injected: bad"}}
      ),
      headers: headers
    assert_error 422, "invalid_mcp_token"

    _svc, svc_token = ServiceIdentity.register!(
      service_id: "mcp-gateway-grant-hdrs",
      service_kind: "mcp-gateway",
      compartment: "lab",
      allowed_audiences: ["broker"]
    )

    rpc_body = JSON.generate(jsonrpc: "2.0", id: 1, method: "tools/list")

    post "/v1/mcp/tokens",
      params: JSON.generate(
        session_id: "sess-token-hdrs",
        toolkit: "datadog",
        upstream_url: upstream_url,
        connection_name: "datadog-grant-hdrs-conn",
        allowed_tools: ["*"],
        metadata: {
          "upstream_headers" => {
            "X-Datadog-MCP-Toolsets" => "all",
            "x-shared-header" => "from-token"
          }
        }
      ),
      headers: headers
    assert_response :created
    tok = response.parsed_body.fetch("token")

    post "/v1/tokens/exchange",
      params: JSON.generate(session_token: tok, target_audience: "broker"),
      headers: headers(svc_token)
    assert_response :created
    exchanged_tok = response.parsed_body.fetch("token")

    captured.clear
    post "/v1/mcp/proxy",
      params: rpc_body,
      headers: headers(exchanged_tok).merge("X-Agent-Plane-Toolkit" => "datadog", "X-Agent-Plane-Mcp-Token" => tok)
    assert_response :ok
    assert_equal "Bearer #{dd_secret}", captured.dig(:headers, "authorization")
    assert_equal "all", captured.dig(:headers, "x-datadog-mcp-toolsets")
    assert_equal "from-connection", captured.dig(:headers, "x-shared-header")
    assert_equal "conn-value", captured.dig(:headers, "x-conn-only")

    pinned_sid = "sess-pinned-grant-hdrs"
    PinnedSessionPolicy.pin!(
      session_id: pinned_sid,
      project: "demo",
      compartment: "lab",
      repository: "acme/demo",
      template_name: "dev",
      policy_revision: "rev-grant-hdrs",
      resolved_grants: {
        "mcp" => {
          "datadog" => {
            "connection" => "datadog-grant-hdrs-conn",
            "upstream_url" => upstream_url,
            "upstream_headers" => {
              "X-Datadog-MCP-Toolsets" => "all",
              "x-shared-header" => "from-grant",
              "Authorization" => "Bearer must-be-ignored"
            },
            "granted" => ["*"]
          }
        }
      }
    )

    _id_tok, session_token = IdentityTokenService.issue!(
      identity_type: "session",
      identity_id: pinned_sid,
      session_id: pinned_sid,
      audience: "mcp-gateway-grant-hdrs",
      compartment: "lab"
    )
    post "/v1/tokens/exchange",
      params: JSON.generate(session_token: session_token, target_audience: "broker"),
      headers: headers(svc_token)
    assert_response :created
    exchanged_pinned = response.parsed_body.fetch("token")

    captured.clear
    post "/v1/mcp/proxy",
      params: rpc_body,
      headers: headers(exchanged_pinned).merge("X-Agent-Plane-Toolkit" => "datadog")
    assert_response :ok
    assert_equal "Bearer #{dd_secret}", captured.dig(:headers, "authorization")
    assert_equal "all", captured.dig(:headers, "x-datadog-mcp-toolsets")
    assert_equal "from-connection", captured.dig(:headers, "x-shared-header")
    assert_equal "conn-value", captured.dig(:headers, "x-conn-only")
  ensure
    PinnedSessionPolicy.where(session_id: "sess-pinned-grant-hdrs").delete_all
  end

  private

  def start_local_upstream(&block)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    thread = Thread.new do
      loop do
        client = server.accept
        begin
          request_line = client.gets
          next unless request_line

          method, path, _proto = request_line.strip.split(" ", 3)
          hdrs = {}
          while (line = client.gets)
            break if line == "\r\n" || line == "\n"
            k, v = line.split(":", 2)
            hdrs[k.strip.downcase] = v.strip if k && v
          end
          content_length = hdrs["content-length"].to_i
          body = content_length > 0 ? client.read(content_length) : ""

          status, resp_headers, resp_body = block.call({method: method, path: path, headers: hdrs, body: body})
          resp_body = resp_body.to_s
          client.write("HTTP/1.1 #{status} OK\r\n")
          resp_headers.each { |k, v| client.write("#{k}: #{v}\r\n") }
          client.write("Content-Length: #{resp_body.bytesize}\r\n")
          client.write("Connection: close\r\n\r\n")
          client.write(resp_body)
        rescue IOError, Errno::EPIPE, Errno::ECONNRESET
        ensure
          client.close rescue nil
        end
      end
    rescue IOError
    end
    @servers << [server, thread]
    "http://127.0.0.1:#{port}"
  end
end
