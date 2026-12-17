require_relative "../support/placements_test_case"

class UnifiedSandboxCapabilityTest < PlacementsTest
  setup do
    McpToken.delete_all
    StandIn.delete_all
    Connection.delete_all
    SandboxLease.delete_all
    HarnessLease.delete_all

    @host_key_file = Tempfile.create("broker-unified-sandbox-host-key")
    @host_key_file.write(SecureRandom.hex(32))
    @host_key_file.flush

    @gateway_token = SecureRandom.hex(32)
    @env.merge!(
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_PI_MODEL" => "claude-opus-5-5",
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_SESSION_REQUEST_LIMIT" => "100",
      "BROKER_PI_UPSTREAM_URL" => "https://127.0.0.1:4443/v1/chat/completions",
      "BROKER_PI_UPSTREAM_MODEL" => "claude-opus-5-5"
    )
    configure

    Connection.create!(
      name: "acme-github",
      compartment: "lab",
      kind: "github_app",
      service: "github",
      metadata: {"installation_id" => 42},
      secret: "test-github-app-secret-value"
    )
  end

  teardown do
    if @host_key_file
      @host_key_file.close
      File.unlink(@host_key_file.path) if File.exist?(@host_key_file.path)
    end
    McpToken.delete_all
    StandIn.delete_all
    Connection.delete_all
    SandboxLease.delete_all
    HarnessLease.delete_all
  end

  test "issues built-in sandbox MCP token without a connection and authorizes with signed capability token" do
    freeze_time do
      post "/v1/mcp/tokens",
        params: JSON.generate(
          session_id: "sess-sbx-1",
          toolkit: "sandbox",
          allowed_tools: ["sandbox_*"],
          forbidden_tools: ["sandbox_admin_*"],
          sandbox_grant: {
            "project" => "example",
            "repository" => "git/git",
            "compartment" => "lab",
            "max_cpus" => 2,
            "max_memory_mib" => 1024,
            "max_concurrent" => 3,
            "allowed_features" => ["docker", "network-egress"],
            "default_sandbox_id" => "sbx-default-1"
          },
          ttl_seconds: 600
        ),
        headers: headers
      assert_response :created

      issued = response.parsed_body
      mcp_token = issued.fetch("token")
      assert mcp_token.start_with?("ap_mcp_")
      assert_equal "sandbox", issued["toolkit"]
      assert_nil issued["connection_name"]
      assert_equal "#{@provider.origin}/mcp/sandbox", issued["upstream_url"]
      assert_equal 3, issued.dig("sandbox_grant", "max_concurrent")

      # Authorize an allowed sandbox tool
      post "/v1/mcp/authorize",
        params: JSON.generate(
          mcp_token: mcp_token,
          toolkit: "sandbox",
          method: "tools/call",
          tool_name: "sandbox_run"
        ),
        headers: headers(@gateway_token)
      assert_response :ok

      auth_body = response.parsed_body
      assert_equal true, auth_body["authorized"]
      assert_equal "sandbox", auth_body["toolkit"]
      assert_equal "#{@provider.origin}/mcp/sandbox", auth_body["upstream_url"]
      assert_equal ["sandbox_*"], auth_body["allowed_tools"]
      assert_equal ["sandbox_admin_*"], auth_body["forbidden_tools"]
      assert_equal true, auth_body["credential_configured"]
      refute auth_body.key?("authorization"), "broker must never return raw authorization headers to gateways"

      # Verify Broker internally mints the signed SandboxCapabilityToken for broker-proxied egress
      _svc, svc_token = ServiceIdentity.register!(service_id: "mcp-gateway-sbx-#{SecureRandom.hex(4)}", service_kind: "mcp-gateway", compartment: "lab", allowed_audiences: ["broker"])
      exchanged_record, _raw = IdentityTokenService.exchange!(gateway_token: svc_token, session_token: mcp_token, target_audience: "broker")
      internal_decision = McpGatewayAuthorizationService.authorize_internal!(
        exchanged_token: exchanged_record,
        server: "sandbox",
        tool: "sandbox_run",
        method: "tools/call",
        mcp_token_raw: mcp_token,
        settings: BrokerSettings.current
      )
      auth_header = nil
      internal_decision.fetch("sealed_authorization").expose { |raw| auth_header = raw }
      assert auth_header.start_with?("Bearer v1.")
      cap_token = auth_header.delete_prefix("Bearer ")

      claims = SandboxCapabilityToken.verify(cap_token)
      assert_not_nil claims
      assert_equal "sess-sbx-1", claims["session_id"]
      assert_equal "lab", claims["compartment"]
      assert_equal "example", claims["project"]
      assert_equal "git/git", claims["repository"]
      assert_equal "sbx-default-1", claims["default_sandbox_id"]
      assert_equal 2, claims["max_cpus"]
      assert_equal 1024, claims["max_memory_mib"]
      assert_equal 3, claims["max_concurrent"]
      assert_equal ["docker", "network-egress"], claims["allowed_features"]
      assert_equal "lab-broker", claims["broker_id"]
      assert_equal Time.now.to_i, claims["iat"]
      assert_equal claims["iat"] + SandboxCapabilityToken::DEFAULT_TTL_SECONDS, claims["exp"]

      # Tampered token and wrong secret fail verification
      assert_nil SandboxCapabilityToken.verify("#{cap_token}x")
      assert_nil SandboxCapabilityToken.verify(cap_token, secret: "wrong-secret")

      # Forbidden tool is rejected even on built-in sandbox toolkit
      post "/v1/mcp/authorize",
        params: JSON.generate(
          mcp_token: mcp_token,
          toolkit: "sandbox",
          method: "tools/call",
          tool_name: "sandbox_admin_destroy"
        ),
        headers: headers(@gateway_token)
      assert_error 403, "tool_forbidden"
    end
  end

  test "creates parented child sandboxes enforcing max_concurrent, supersede_key, and stand-in revocation" do
    post "/v1/mcp/tokens",
      params: JSON.generate(
        session_id: "sess-child-1",
        toolkit: "sandbox",
        sandbox_grant: {
          "max_cpus" => 2,
          "max_memory_mib" => 1024,
          "max_concurrent" => 2
        }
      ),
      headers: headers
    assert_response :created

    provisioner_headers = headers(@env.fetch("BROKER_PROVISIONER_TOKEN"))

    # Unauthenticated child request is rejected
    post "/v1/sandboxes/child",
      params: JSON.generate(session_id: "sess-child-1", name: "unauth"),
      headers: {"Content-Type" => "application/json"}
    assert_error 401, "unauthorized"

    # Unknown session is rejected
    post "/v1/sandboxes/child",
      params: JSON.generate(session_id: "sess-unknown", name: "nope"),
      headers: provisioner_headers
    assert_error 403, "session_not_authorized"

    # Child 1 with supersede_key
    child1_id = SecureRandom.hex(16)
    post "/v1/sandboxes/child",
      params: JSON.generate(
        session_id: "sess-child-1",
        sandbox_id: child1_id,
        name: "lint-1",
        supersede_key: "ci-lint",
        features: ["git"],
        priority: "normal",
        artifacts: ["coverage/**"],
        cpus: 1,
        memory_mib: 512
      ),
      headers: provisioner_headers
    assert_response :created
    assert_equal(
      {
        "sandbox_id" => child1_id,
        "parent_session_id" => "sess-child-1",
        "status" => "running",
        "superseded_sandbox_ids" => []
      },
      response.parsed_body
    )

    # Stand-in issued for child 1 automatically inherits parent_session_id
    post "/v1/stand_ins",
      params: JSON.generate(
        sandbox_id: child1_id,
        env_var: "GH_TOKEN",
        connection_name: "acme-github",
        repository: "git/git"
      ),
      headers: headers
    assert_response :created
    child1_stand_in_token = response.parsed_body.fetch("token")
    assert_equal "sess-child-1", response.parsed_body["session_id"]

    # Child 2 with same supersede_key cancels child 1 and revokes child 1's stand-in
    child2_id = SecureRandom.hex(16)
    post "/v1/sandboxes/child",
      params: JSON.generate(
        session_id: "sess-child-1",
        sandbox_id: child2_id,
        name: "lint-2",
        supersede_key: "ci-lint",
        cpus: 1,
        memory_mib: 512
      ),
      headers: provisioner_headers
    assert_response :created
    assert_equal [child1_id], response.parsed_body["superseded_sandbox_ids"]
    assert_equal "cancelled", SandboxLease.find_by!(sandbox_id: child1_id).status

    post "/v1/stand_ins/egress",
      params: JSON.generate(repository: "git/git"),
      headers: headers(child1_stand_in_token)
    assert_error 401, "stand_in_revoked"

    # Child 3 fills the 2nd concurrent slot (child 2 + child 3 = 2)
    child3_id = SecureRandom.hex(16)
    post "/v1/sandboxes/child",
      params: JSON.generate(
        session_id: "sess-child-1",
        sandbox_id: child3_id,
        name: "test-suite",
        cpus: 1,
        memory_mib: 512
      ),
      headers: provisioner_headers
    assert_response :created

    # Child 4 exceeds max_concurrent=2
    post "/v1/sandboxes/child",
      params: JSON.generate(
        session_id: "sess-child-1",
        name: "overflow",
        cpus: 1,
        memory_mib: 512
      ),
      headers: provisioner_headers
    assert_error 409, "max_concurrent_exceeded"

    # Cancelling child 3 via POST /v1/sandboxes/:id/cancel also revokes its StandIn
    post "/v1/stand_ins",
      params: JSON.generate(
        sandbox_id: child3_id,
        env_var: "GH_TOKEN",
        connection_name: "acme-github",
        repository: "git/git"
      ),
      headers: headers
    assert_response :created
    child3_stand_in_token = response.parsed_body.fetch("token")

    now = Time.now.to_i
    cancel_token = CompactJws.sign(
      {
        "aud" => "lab-broker",
        "sub" => child3_id,
        "project" => "example",
        "compartment" => "lab",
        "repository" => "git/git",
        "policy_revision" => "revision-1",
        "iat" => now,
        "exp" => now + 30
      },
      @operator,
      type: "ap-cancel+jwt"
    )
    @provider.replies << ->(_request) { reply(child3_id, "exited") }
    post "/v1/sandboxes/#{child3_id}/cancel",
      params: JSON.generate(launch: cancel_token),
      headers: headers
    assert_response :ok
    assert_equal "exited", response.parsed_body["status"]

    post "/v1/stand_ins/egress",
      params: JSON.generate(repository: "git/git"),
      headers: headers(child3_stand_in_token)
    assert_error 401, "stand_in_revoked"
  end

  test "POST /v1/sessions/:session_id/revoke cascades to child sandboxes, stand-ins, and MCP tokens" do
    session_id = "sess-revoke-1"

    post "/v1/mcp/tokens",
      params: JSON.generate(
        session_id: session_id,
        toolkit: "sandbox",
        sandbox_grant: {"max_concurrent" => 4}
      ),
      headers: headers
    assert_response :created
    mcp_token = response.parsed_body.fetch("token")

    child_id = SecureRandom.hex(16)
    post "/v1/sandboxes/child",
      params: JSON.generate(session_id: session_id, sandbox_id: child_id, name: "worker"),
      headers: headers(@env.fetch("BROKER_PROVISIONER_TOKEN"))
    assert_response :created

    post "/v1/stand_ins",
      params: JSON.generate(
        sandbox_id: child_id,
        env_var: "GH_TOKEN",
        connection_name: "acme-github",
        repository: "git/git"
      ),
      headers: headers
    assert_response :created
    stand_in_token = response.parsed_body.fetch("token")

    # Revoke the parent session
    @provider.replies << ->(_request) { ["200 OK", JSON.generate(status: "revoked")] }
    post "/v1/sessions/#{session_id}/revoke", headers: headers
    assert_response :ok
    body = response.parsed_body
    assert_equal "revoked", body["status"]
    assert_equal 1, body["revoked_mcp_tokens"]
    assert_equal 1, body["revoked_stand_ins"]
    assert_equal [child_id], body["cancelled_sandbox_ids"]

    assert_equal "cancelled", SandboxLease.find_by!(sandbox_id: child_id).status

    # Stand-in egress is rejected
    post "/v1/stand_ins/egress",
      params: JSON.generate(repository: "git/git"),
      headers: headers(stand_in_token)
    assert_error 401, "stand_in_revoked"

    # MCP authorize is rejected
    post "/v1/mcp/authorize",
      params: JSON.generate(mcp_token: mcp_token, toolkit: "sandbox", method: "tools/list"),
      headers: headers(@gateway_token)
    assert_error 403, "mcp_token_revoked"

    # Subsequent child sandbox creation is rejected
    post "/v1/sandboxes/child",
      params: JSON.generate(session_id: session_id, name: "post-revoke"),
      headers: headers(@env.fetch("BROKER_PROVISIONER_TOKEN"))
    assert_error 403, "session_not_authorized"
  end

  test "HL-BUG-006: POST /v1/sessions/:session_id/revoke suspends active harness leases on Provisioner to reclaim Nomad slots" do
    session_id = SecureRandom.hex(16)
    now = Time.now.to_i

    harness_token = CompactJws.sign(
      {
        "aud" => "lab-broker",
        "jti" => SecureRandom.hex(16),
        "project" => "example",
        "compartment" => "lab",
        "policy_revision" => "revision-1",
        "repository" => "git/git",
        "session_id" => session_id,
        "harness" => "pi",
        "interface" => "rpc",
        "model_id" => "claude-opus-5-5",
        "sandbox_id" => nil,
        "resume_from" => nil,
        "iat" => now,
        "exp" => now + 120,
        "lease_seconds" => 300
      },
      @operator,
      type: "ap-host+jwt"
    )
    @provider.replies << lambda do |request|
      id = payload(request.body.fetch("lease")).fetch("sub")
      ["200 OK", JSON.generate(harness_id: id, status: "running")]
    end
    post "/v1/harnesses", params: JSON.generate(launch: harness_token), headers: headers
    assert_response :ok
    harness_id = response.parsed_body.fetch("harness_id")
    @provider.requests.clear

    # Expect suspend_harness + revoke_session calls to Provisioner
    @provider.replies << ->(_req) { ["200 OK", JSON.generate(harness_id: harness_id, status: "suspended")] }
    @provider.replies << ->(_req) { ["200 OK", JSON.generate(status: "revoked")] }
    post "/v1/sessions/#{session_id}/revoke", headers: headers
    assert_response :ok

    paths = []
    paths << @provider.requests.pop(true).path until @provider.requests.empty?
    assert_includes paths, "/v1/harnesses/#{harness_id}/suspend", "expected Broker revoke to suspend harness on Provisioner, got #{paths.inspect}"
    assert_includes paths, "/v1/sessions/#{session_id}/revoke"
    assert_equal "suspended", HarnessLease.find_by!(harness_id: harness_id).status
  end

  test "SWARM-009: POST /v1/sessions/:session_id/revoke suspends active workspace sandboxes on Provisioner to reclaim runtime capacity" do
    session_id = SecureRandom.hex(16)
    sandbox_id = SecureRandom.hex(16)
    now = Time.now.to_i

    SandboxLease.create!(
      sandbox_id: sandbox_id,
      workspace_id: sandbox_id,
      session_id: session_id,
      operation_id: SecureRandom.hex(16),
      launch_digest: SecureRandom.hex(32),
      project: "example",
      compartment: "lab",
      repository: "git/git",
      policy_revision: "revision-1",
      runtime_id: "lab-runtime",
      provisioner_url: BrokerSettings.new(@env).provisioner_uri.to_s,
      cpus: 2,
      memory_mib: 2048,
      status: "running",
      expires_at: now + 3600,
      confirmed_at: Time.current
    )
    @provider.requests.clear

    @provider.replies << ->(_req) { ["200 OK", JSON.generate(sandbox_id: sandbox_id, status: "running")] }
    @provider.replies << ->(_req) { ["200 OK", JSON.generate(status: "revoked")] }
    post "/v1/sessions/#{session_id}/revoke", headers: headers
    assert_response :ok

    requests = []
    requests << @provider.requests.pop(true) until @provider.requests.empty?
    paths = requests.map(&:path)
    assert_includes paths, "/v1/sandboxes/#{sandbox_id}/suspend",
      "expected Broker revoke to suspend workspace sandbox on Provisioner, got #{paths.inspect}"
    suspend_req = requests.find { |r| r.path == "/v1/sandboxes/#{sandbox_id}/suspend" }
    grant = CompactJws.verify(suspend_req.body.fetch("lease"), BrokerSettings.new(@env).lease_key, type: "ap-suspend+jwt")
    assert_equal sandbox_id, grant.fetch("sub")
    assert_equal "cancelled", SandboxLease.find_by!(sandbox_id: sandbox_id).status
  end

  test "suspending a harness automatically invalidates all child sandbox leases, stand-ins, and MCP tokens" do
    session_id = SecureRandom.hex(16)
    now = Time.now.to_i

    # Launch a harness for this session
    harness_token = CompactJws.sign(
      {
        "aud" => "lab-broker",
        "jti" => SecureRandom.hex(16),
        "project" => "example",
        "compartment" => "lab",
        "policy_revision" => "revision-1",
        "repository" => "git/git",
        "session_id" => session_id,
        "harness" => "pi",
        "interface" => "rpc",
        "model_id" => "claude-opus-5-5",
        "lease_seconds" => 300,
        "resume_from" => nil,
        "sandbox_id" => nil,
        "iat" => now,
        "exp" => now + 120
      },
      @operator,
      type: "ap-host+jwt"
    )
    @provider.replies << lambda do |request|
      id = payload(request.body.fetch("lease")).fetch("sub")
      ["200 OK", JSON.generate(harness_id: id, status: "running")]
    end
    post "/v1/harnesses", params: JSON.generate(launch: harness_token), headers: headers
    assert_response :ok
    harness = HarnessLease.find_by!(session_id: session_id)
    @provider.requests.pop(true)

    # Issue sandbox MCP token, child sandbox, and child stand-in
    post "/v1/mcp/tokens",
      params: JSON.generate(session_id: session_id, toolkit: "sandbox"),
      headers: headers
    assert_response :created
    mcp_token = response.parsed_body.fetch("token")

    child_id = SecureRandom.hex(16)
    post "/v1/sandboxes/child",
      params: JSON.generate(session_id: session_id, sandbox_id: child_id, name: "child-of-harness"),
      headers: headers(@env.fetch("BROKER_PROVISIONER_TOKEN"))
    assert_response :created

    post "/v1/stand_ins",
      params: JSON.generate(
        sandbox_id: child_id,
        env_var: "GH_TOKEN",
        connection_name: "acme-github",
        repository: "git/git"
      ),
      headers: headers
    assert_response :created
    stand_in_token = response.parsed_body.fetch("token")

    # Suspend the harness
    suspend_now = Time.now.to_i
    suspend_token = CompactJws.sign(
      {
        "aud" => "lab-broker",
        "sub" => harness.harness_id,
        "session_id" => session_id,
        "project" => "example",
        "compartment" => "lab",
        "repository" => "git/git",
        "policy_revision" => "revision-1",
        "iat" => suspend_now,
        "exp" => suspend_now + 30
      },
      @operator,
      type: "ap-host-suspend+jwt"
    )
    @provider.replies << lambda do |request|
      id = payload(request.body.fetch("lease")).fetch("sub")
      ["200 OK", JSON.generate(harness_id: id, status: "suspended")]
    end
    @provider.replies << ->(_request) { ["200 OK", JSON.generate(status: "revoked")] }
    post "/v1/harnesses/#{harness.harness_id}/suspend",
      params: JSON.generate(launch: suspend_token),
      headers: headers
    assert_response :ok
    assert_equal "suspended", harness.reload.status

    # Child sandbox, stand-in, and MCP token are all automatically revoked
    assert_equal "cancelled", SandboxLease.find_by!(sandbox_id: child_id).status

    post "/v1/stand_ins/egress",
      params: JSON.generate(repository: "git/git"),
      headers: headers(stand_in_token)
    assert_error 401, "stand_in_revoked"

    post "/v1/mcp/authorize",
      params: JSON.generate(mcp_token: mcp_token, toolkit: "sandbox", method: "tools/call", tool_name: "sandbox_run"),
      headers: headers(@gateway_token)
    assert_error 403, "mcp_token_revoked"

    post "/v1/sandboxes/child",
      params: JSON.generate(session_id: session_id, name: "after-suspend"),
      headers: headers(@env.fetch("BROKER_PROVISIONER_TOKEN"))
    assert_error 403, "session_not_authorized"
  end
end
