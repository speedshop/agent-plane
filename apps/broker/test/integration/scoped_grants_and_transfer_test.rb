require_relative "../support/placements_test_case"

class ScopedGrantsAndTransferTest < PlacementsTest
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

    CapabilityGrant.delete_all
    IdentityToken.delete_all
    ServiceIdentity.delete_all
    StandIn.delete_all
    DynamicSecret.delete_all
    McpToken.delete_all
    Connection.delete_all
    PinnedSessionPolicy.delete_all
  end

  teardown do
    CapabilityGrant.delete_all
    IdentityToken.delete_all
    ServiceIdentity.delete_all
    StandIn.delete_all
    DynamicSecret.delete_all
    McpToken.delete_all
    Connection.delete_all
    PinnedSessionPolicy.delete_all
  end

  test "sandbox identity (attached and standalone) holds only template sandbox grants or narrower subset and refuses escalation or session-only grants" do
    session_id = "sess-sb-#{SecureRandom.hex(6)}"
    attached_sb = "sb-attached-#{SecureRandom.hex(4)}"
    standalone_sb = "sb-standalone-#{SecureRandom.hex(4)}"

    template_sandbox_grants = [
      {
        "capability" => "git",
        "scope" => {
          "repositories" => ["acme/web-app", "acme/shared-lib"],
          "permissions" => {"contents" => "write", "pull_requests" => "write"},
          "branches" => ["main", "feat/work"]
        }
      },
      {
        "capability" => "upstream_api",
        "scope" => {
          "host" => "api.sentry.io",
          "paths" => ["/api/0/projects/acme/web-app/issues/", "/api/0/events/"],
          "methods" => ["GET", "POST"],
          "connection" => "acme-sentry",
          "env_var" => "SENTRY_AUTH_TOKEN"
        }
      },
      {
        "capability" => "dynamic_secret",
        "scope" => {
          "engine" => "postgres",
          "database" => "app_dev",
          "role" => "readonly",
          "ttl_seconds" => 900
        }
      }
    ]

    # 1. Attached sandbox issued a narrower subset of the template's sandbox grants
    post "/v1/grants/sandbox", params: JSON.generate(
      sandbox_id: attached_sb,
      session_id: session_id,
      template_sandbox_grants: template_sandbox_grants,
      requested_grants: [
        {
          "capability" => "git",
          "scope" => {
            "repositories" => ["acme/web-app"],
            "permissions" => {"contents" => "read"},
            "branches" => ["feat/work"]
          }
        },
        {
          "capability" => "upstream_api",
          "scope" => {
            "host" => "api.sentry.io",
            "paths" => ["/api/0/projects/acme/web-app/issues/"],
            "methods" => ["GET"],
            "connection" => "acme-sentry",
            "env_var" => "SENTRY_AUTH_TOKEN"
          }
        },
        {
          "capability" => "dynamic_secret",
          "scope" => {
            "engine" => "postgres",
            "database" => "app_dev",
            "role" => "readonly",
            "ttl_seconds" => 600
          }
        }
      ]
    ), headers: headers
    assert_response :created
    attached_body = response.parsed_body
    assert_equal false, attached_body["standalone"]
    assert_equal session_id, attached_body["session_id"]
    assert_equal 3, attached_body["grants"].size

    # Narrowed grants allow the exact narrowed scope
    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: attached_sb,
      session_id: session_id,
      capability: "git",
      target: {"repository" => "acme/web-app", "permission" => "contents:read", "branch" => "feat/work"}
    ), headers: headers
    assert_response :ok
    assert_equal true, response.parsed_body["authorized"]

    # But refuse the wider template repo/permission/branch that was narrowed away
    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: attached_sb,
      session_id: session_id,
      capability: "git",
      target: {"repository" => "acme/shared-lib", "permission" => "contents:read", "branch" => "feat/work"}
    ), headers: headers
    assert_response :forbidden
    assert_equal "grant_denied", response.parsed_body["error"]

    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: attached_sb,
      session_id: session_id,
      capability: "git",
      target: {"repository" => "acme/web-app", "permission" => "contents:write", "branch" => "feat/work"}
    ), headers: headers
    assert_response :forbidden

    # Upstream API stand-in & dynamic secret work for exact narrowed scope and fail for wider scope
    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: attached_sb,
      capability: "upstream_api",
      target: {"host" => "api.sentry.io", "path" => "/api/0/projects/acme/web-app/issues/", "method" => "GET"}
    ), headers: headers
    assert_response :ok

    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: attached_sb,
      capability: "upstream_api",
      target: {"host" => "api.sentry.io", "path" => "/api/0/projects/acme/web-app/issues/", "method" => "POST"}
    ), headers: headers
    assert_response :forbidden

    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: attached_sb,
      capability: "dynamic_secret",
      target: {"engine" => "postgres", "database" => "app_dev", "role" => "readonly"}
    ), headers: headers
    assert_response :ok

    # 2. Standalone sandbox (no session_id) gets template sandbox grants directly
    post "/v1/grants/sandbox", params: JSON.generate(
      sandbox_id: standalone_sb,
      template_sandbox_grants: template_sandbox_grants
    ), headers: headers
    assert_response :created
    standalone_body = response.parsed_body
    assert_equal true, standalone_body["standalone"]
    assert_nil standalone_body["session_id"]
    assert_equal 3, standalone_body["grants"].size

    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: standalone_sb,
      capability: "git",
      target: {"repository" => "acme/shared-lib", "permission" => "contents:write", "branch" => "main"}
    ), headers: headers
    assert_response :ok

    # 3. Escalation outside template sandbox grants is rejected with 403 grant_escalation_forbidden
    post "/v1/grants/sandbox", params: JSON.generate(
      sandbox_id: "sb-escalate-#{SecureRandom.hex(4)}",
      session_id: session_id,
      template_sandbox_grants: template_sandbox_grants,
      requested_grants: [
        {
          "capability" => "git",
          "scope" => {
            "repositories" => ["acme/secret-billing"],
            "permissions" => {"contents" => "write"},
            "branches" => ["main"]
          }
        }
      ]
    ), headers: headers
    assert_response :forbidden
    assert_equal "grant_escalation_forbidden", response.parsed_body["error"]

    # 4. Sandbox cannot receive or access session-only grants (inference, harness-only MCP, approved_access_request)
    post "/v1/grants", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: attached_sb,
      session_id: session_id,
      capability: "inference",
      scope: {"providers" => ["openai"], "models" => ["gpt-4o"]}
    ), headers: headers
    assert_response :forbidden
    assert_equal "grant_escalation_forbidden", response.parsed_body["error"]

    post "/v1/grants", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: attached_sb,
      session_id: session_id,
      capability: "mcp",
      scope: {"server" => "linear", "tools" => ["list_issues"]},
      template_sandbox_grants: template_sandbox_grants
    ), headers: headers
    assert_response :forbidden
    assert_equal "grant_escalation_forbidden", response.parsed_body["error"]

    post "/v1/grants", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: attached_sb,
      session_id: session_id,
      capability: "git",
      source: "approved_access_request",
      scope: {"repositories" => ["acme/web-app"], "permissions" => {"contents" => "read"}}
    ), headers: headers
    assert_response :forbidden
    assert_equal "grant_escalation_forbidden", response.parsed_body["error"]

    # Session has an inference grant and harness-only MCP grant, but sandbox still cannot access them
    post "/v1/grants", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      capability: "inference",
      scope: {"providers" => ["openai"], "models" => ["gpt-4o"]}
    ), headers: headers
    assert_response :created

    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: attached_sb,
      session_id: session_id,
      capability: "inference",
      target: {"provider" => "openai", "model" => "gpt-4o"}
    ), headers: headers
    assert_response :forbidden
    assert_equal "grant_denied", response.parsed_body["error"]
    assert_equal "sandbox_session_only_forbidden", response.parsed_body["reason"]
  end

  test "enforces narrowest scope per capability across one repository, one channel, one inference provider, one MCP tool, and one database role" do
    session_id = "sess-narrow-#{SecureRandom.hex(6)}"

    # Issue narrow grants: one repo, one channel, one inference provider, one MCP tool, one readonly DB role
    [
      ["git", {"repositories" => ["acme/repo-one"], "permissions" => {"contents" => "write"}, "branches" => ["main"]}],
      ["channel", {"provider" => "slack", "channel" => "#eng-alerts", "actions" => ["post_message"]}],
      ["inference", {"providers" => ["anthropic"], "models" => ["claude-sonnet-4-5"]}],
      ["mcp", {"server" => "sentry", "tools" => ["list_issues"]}],
      ["database", {"engine" => "postgres", "database" => "analytics", "role" => "readonly"}]
    ].each do |cap, scope|
      post "/v1/grants", params: JSON.generate(
        identity_type: "session",
        identity_id: session_id,
        capability: cap,
        scope: scope
      ), headers: headers
      assert_response :created, "failed issuing #{cap}: #{response.body}"
    end

    # Allowed exact matches
    [
      ["git", {"repository" => "acme/repo-one", "permission" => "contents:write", "branch" => "main"}],
      ["channel", {"provider" => "slack", "channel" => "#eng-alerts", "action" => "post_message"}],
      ["inference", {"provider" => "anthropic", "model" => "claude-sonnet-4-5"}],
      ["mcp", {"server" => "sentry", "tool" => "list_issues"}],
      ["database", {"engine" => "postgres", "database" => "analytics", "role" => "readonly"}]
    ].each do |cap, target|
      post "/v1/grants/authorize", params: JSON.generate(
        identity_type: "session",
        identity_id: session_id,
        capability: cap,
        target: target
      ), headers: headers
      assert_response :ok, "expected #{cap} allow for #{target}: #{response.body}"
      assert_equal true, response.parsed_body["authorized"]
    end

    # Non-matching repo, channel, provider, tool, role all refused with 403 and audited
    refusals = [
      ["git", {"repository" => "acme/repo-two", "permission" => "contents:write", "branch" => "main"}],
      ["git", {"repository" => "acme/repo-one", "permission" => "contents:admin", "branch" => "main"}],
      ["channel", {"provider" => "slack", "channel" => "#exec-private", "action" => "post_message"}],
      ["channel", {"provider" => "slack", "channel" => "#eng-alerts", "action" => "delete_channel"}],
      ["inference", {"provider" => "openai", "model" => "claude-sonnet-4-5"}],
      ["inference", {"provider" => "anthropic", "model" => "claude-opus-4"}],
      ["mcp", {"server" => "sentry", "tool" => "delete_project"}],
      ["mcp", {"server" => "linear", "tool" => "list_issues"}],
      ["database", {"engine" => "postgres", "database" => "analytics", "role" => "readwrite"}]
    ]

    refusals.each do |cap, target|
      post "/v1/grants/authorize", params: JSON.generate(
        identity_type: "session",
        identity_id: session_id,
        capability: cap,
        target: target
      ), headers: headers
      assert_response :forbidden, "expected #{cap} refusal for #{target}: #{response.body}"
      assert_equal "grant_denied", response.parsed_body["error"]
    end

    # Verify refusals were recorded in the immutable audit log
    refusal_entries = AuditEntry.where(session_id: session_id, event_type: "refusal", action: "authorize_grant")
    assert_equal refusals.size, refusal_entries.count
  end

  test "enforces grant expiry and 1-minute revocation on sandbox end and session end" do
    session_id = "sess-rev-#{SecureRandom.hex(6)}"
    sb1 = "sb-child1-#{SecureRandom.hex(4)}"
    sb2 = "sb-child2-#{SecureRandom.hex(4)}"
    standalone_sb = "sb-solo-#{SecureRandom.hex(4)}"

    # 1. Grant expiry
    post "/v1/grants", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      capability: "inference",
      scope: {"providers" => ["openai"], "models" => ["gpt-4o"]},
      expires_at: (Time.current + 30).utc.iso8601
    ), headers: headers
    assert_response :created
    expiring_grant_id = response.parsed_body.fetch("grant_id")

    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      capability: "inference",
      target: {"provider" => "openai", "model" => "gpt-4o"}
    ), headers: headers
    assert_response :ok

    # Expire the grant in DB and verify authorization is refused with grant_expired
    CapabilityGrant.find_by!(grant_id: expiring_grant_id).update!(expires_at: 2.seconds.ago)
    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      capability: "inference",
      target: {"provider" => "openai", "model" => "gpt-4o"}
    ), headers: headers
    assert_response :forbidden
    assert_equal "grant_denied", response.parsed_body["error"]
    assert_equal "grant_expired", response.parsed_body["reason"]

    # 2. Sandbox end revokes ALL of that sandbox's grants, dynamic secrets, identity tokens, and stand-ins within 1 minute
    Connection.create!(
      name: "gh-conn",
      compartment: "lab",
      kind: "static_token",
      service: "github",
      secret: "ghp_scoped_secret_value",
      metadata: {"repositories" => ["acme/web-app"]}
    )
    StandIn.issue!(sandbox_id: sb1, session_id: session_id, compartment: "lab", env_var: "GH_TOKEN", connection_name: "gh-conn")
    DynamicSecret.issue!(session_id: session_id, sandbox_id: sb1, compartment: "lab", credential_name: "pg-dev", provider: "postgres", engine: "postgres", database_name: "app", role: "readonly")
    _, sb1_token = IdentityTokenService.issue!(identity_type: "sandbox", identity_id: sb1, session_id: session_id, audience: "broker", compartment: "lab")

    post "/v1/grants", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: sb1,
      session_id: session_id,
      capability: "git",
      scope: {"repositories" => ["acme/web-app"], "permissions" => {"contents" => "read"}}
    ), headers: headers
    assert_response :created

    post "/v1/grants", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: sb2,
      session_id: session_id,
      capability: "git",
      scope: {"repositories" => ["acme/web-app"], "permissions" => {"contents" => "read"}}
    ), headers: headers
    assert_response :created

    post "/v1/grants", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: standalone_sb,
      capability: "git",
      scope: {"repositories" => ["acme/solo"], "permissions" => {"contents" => "read"}}
    ), headers: headers
    assert_response :created

    post "/v1/grants", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      capability: "mcp",
      scope: {"server" => "sentry", "tools" => ["list_issues"]}
    ), headers: headers
    assert_response :created

    # Close sb1 -> revokes sb1 grants, token, stand-in, dynamic secret, with max_propagation_seconds <= 60
    post "/v1/identities/sandbox/#{sb1}/close", headers: headers
    assert_response :ok
    close_sb1 = response.parsed_body
    assert_equal true, close_sb1["closed"]
    assert_operator close_sb1["max_propagation_seconds"], :<=, 60
    assert_equal 1, close_sb1["revoked_grants"]
    assert_equal 1, close_sb1["revoked_stand_ins"]
    assert_equal 1, close_sb1["revoked_dynamic_secrets"]
    assert_equal 1, close_sb1["revoked_identity_tokens"]

    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: sb1,
      capability: "git",
      target: {"repository" => "acme/web-app", "permission" => "contents:read"}
    ), headers: headers
    assert_response :forbidden
    assert_equal "grant_revoked", response.parsed_body["reason"]

    post "/v1/tokens/verify", params: JSON.generate(token: sb1_token, expected_audience: "broker"), headers: headers
    assert_response :unauthorized

    # sb2 (same session) is still active until session ends
    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: sb2,
      capability: "git",
      target: {"repository" => "acme/web-app", "permission" => "contents:read"}
    ), headers: headers
    assert_response :ok

    # 3. Ending the session revokes BOTH the session's grants AND sb2's grants within 1 minute,
    #    while leaving standalone_sb untouched!
    post "/v1/sessions/#{session_id}/revoke", headers: headers
    assert_response :ok
    rev_body = response.parsed_body
    assert_operator rev_body["max_propagation_seconds"], :<=, 60
    assert_operator rev_body["revoked_grants"], :>=, 2

    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "session",
      identity_id: session_id,
      capability: "mcp",
      target: {"server" => "sentry", "tool" => "list_issues"}
    ), headers: headers
    assert_response :forbidden
    assert_equal "grant_revoked", response.parsed_body["reason"]

    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: sb2,
      capability: "git",
      target: {"repository" => "acme/web-app", "permission" => "contents:read"}
    ), headers: headers
    assert_response :forbidden
    assert_equal "grant_revoked", response.parsed_body["reason"]

    # Standalone sandbox is unaffected by unrelated session revocation
    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: standalone_sb,
      capability: "git",
      target: {"repository" => "acme/solo", "permission" => "contents:read"}
    ), headers: headers
    assert_response :ok
  end

  test "identity replacement transfers active template and approved_access_request grants without reviving expired or revoked grants" do
    session_id = "sess-xfer-#{SecureRandom.hex(6)}"
    old_harness_id = "harness-old-#{SecureRandom.hex(4)}"
    new_harness_id = "harness-new-#{SecureRandom.hex(4)}"

    PinnedSessionPolicy.pin!(
      session_id: session_id,
      compartment: "lab",
      project: "example",
      repository: "acme/web-app",
      policy_revision: "rev-1",
      template_name: "web-dev",
      resolved_grants: {}
    )

    _, old_harness_token = IdentityTokenService.issue!(
      identity_type: "session",
      identity_id: old_harness_id,
      session_id: session_id,
      audience: "mcp-gateway",
      compartment: "lab"
    )

    # 1. Active template grant
    post "/v1/grants", params: JSON.generate(
      identity_type: "session",
      identity_id: old_harness_id,
      session_id: session_id,
      capability: "inference",
      source: "template",
      scope: {"providers" => ["anthropic"], "models" => ["claude-sonnet-4-5"]}
    ), headers: headers
    assert_response :created

    # 2. Active approved_access_request grant
    post "/v1/grants", params: JSON.generate(
      identity_type: "session",
      identity_id: old_harness_id,
      session_id: session_id,
      capability: "mcp",
      source: "approved_access_request",
      scope: {"server" => "sentry", "tools" => ["resolve_issue"]},
      ttl_seconds: 600
    ), headers: headers
    assert_response :created

    # 3. Expired grant (must NOT be revived)
    post "/v1/grants", params: JSON.generate(
      identity_type: "session",
      identity_id: old_harness_id,
      session_id: session_id,
      capability: "channel",
      source: "approved_access_request",
      scope: {"provider" => "slack", "channel" => "#incidents", "actions" => ["post_message"]},
      expires_at: (Time.current - 5).utc.iso8601
    ), headers: headers
    assert_response :created

    # 4. Already-revoked grant (must NOT be revived)
    post "/v1/grants", params: JSON.generate(
      identity_type: "session",
      identity_id: old_harness_id,
      session_id: session_id,
      capability: "database",
      source: "template",
      scope: {"engine" => "postgres", "database" => "billing", "role" => "readonly"}
    ), headers: headers
    assert_response :created
    CapabilityGrant.find_by!(grant_id: response.parsed_body.fetch("grant_id")).revoke!

    # Replace session identity via POST /v1/sessions/:id/replace
    post "/v1/sessions/#{session_id}/replace", params: JSON.generate(
      from_identity_id: old_harness_id,
      to_identity_id: new_harness_id
    ), headers: headers
    assert_response :ok
    rep = response.parsed_body
    assert_equal "replaced", rep["status"]
    assert_equal 2, rep["transferred_grants_count"]
    transferred_sources = rep["transferred_grants"].map { |g| [g["capability"], g["source"]] }.sort
    assert_equal [["inference", "template"], ["mcp", "approved_access_request"]], transferred_sources

    # New identity has both template and approved_access_request grants
    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "session",
      identity_id: new_harness_id,
      capability: "inference",
      target: {"provider" => "anthropic", "model" => "claude-sonnet-4-5"}
    ), headers: headers
    assert_response :ok

    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "session",
      identity_id: new_harness_id,
      capability: "mcp",
      target: {"server" => "sentry", "tool" => "resolve_issue"}
    ), headers: headers
    assert_response :ok

    # Expired and already-revoked grants were NOT revived on the new identity
    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "session",
      identity_id: new_harness_id,
      capability: "channel",
      target: {"provider" => "slack", "channel" => "#incidents", "action" => "post_message"}
    ), headers: headers
    assert_response :forbidden

    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "session",
      identity_id: new_harness_id,
      capability: "database",
      target: {"engine" => "postgres", "database" => "billing", "role" => "readonly"}
    ), headers: headers
    assert_response :forbidden

    # Old identity's grants and tokens are revoked
    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "session",
      identity_id: old_harness_id,
      capability: "mcp",
      target: {"server" => "sentry", "tool" => "resolve_issue"}
    ), headers: headers
    assert_response :forbidden
    assert_equal "grant_revoked", response.parsed_body["reason"]

    post "/v1/tokens/verify", params: JSON.generate(token: old_harness_token, expected_audience: "mcp-gateway"), headers: headers
    assert_response :unauthorized

    # Sandbox replacement via POST /v1/sandboxes/:id/replace also transfers active grants and revokes old sandbox
    old_sb = "sb-old-#{SecureRandom.hex(4)}"
    new_sb = "sb-new-#{SecureRandom.hex(4)}"
    post "/v1/grants", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: old_sb,
      session_id: session_id,
      capability: "git",
      scope: {"repositories" => ["acme/web-app"], "permissions" => {"contents" => "write"}}
    ), headers: headers
    assert_response :created

    post "/v1/sandboxes/#{old_sb}/replace", params: JSON.generate(
      to_sandbox_id: new_sb,
      session_id: session_id
    ), headers: headers
    assert_response :ok
    assert_equal 1, response.parsed_body["transferred_count"]

    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: new_sb,
      capability: "git",
      target: {"repository" => "acme/web-app", "permission" => "contents:write"}
    ), headers: headers
    assert_response :ok

    post "/v1/grants/authorize", params: JSON.generate(
      identity_type: "sandbox",
      identity_id: old_sb,
      capability: "git",
      target: {"repository" => "acme/web-app", "permission" => "contents:write"}
    ), headers: headers
    assert_response :forbidden

    # GET /v1/grants filters cleanly
    get "/v1/grants?identity_type=session&identity_id=#{new_harness_id}&active_only=true", headers: headers
    assert_response :ok
    assert_equal 2, response.parsed_body["grants"].size
  end
end
