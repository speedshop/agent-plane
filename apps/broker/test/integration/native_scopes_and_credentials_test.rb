require "json"
require "socket"
require "tmpdir"
require_relative "../support/placements_test_case"

class NativeScopesAndCredentialsTest < PlacementsTest
  setup do
    RegisteredCredential.delete_all
    DynamicSecret.delete_all
    Connection.delete_all
    StandIn.delete_all
    McpToken.delete_all

    @operator_token = SecureRandom.hex(32)
    @gateway_token = SecureRandom.hex(32)
    @catalog_dir = Dir.mktmpdir("broker-cred-catalog")
    FileUtils.mkdir_p(File.join(@catalog_dir, "templates"))
    File.write(
      File.join(@catalog_dir, "projects.yml"),
      <<~YAML
        projects:
          - name: example
            compartment: lab
            repositories:
              - git/git
            default_template: web-dev
      YAML
    )
    File.write(
      File.join(@catalog_dir, "routes.yml"),
      <<~YAML
        openai-api:
          provider: openai
          inference_provider: openai
          billing: api_key
          allowed_harnesses: [pi]
          inference_policies: [unrestricted]
      YAML
    )
    File.write(
      File.join(@catalog_dir, "models.yml"),
      <<~YAML
        models:
          - id: gpt-4o
            route: openai-api
            harnesses: [pi]
      YAML
    )
    File.write(
      File.join(@catalog_dir, "templates", "web-dev.yml"),
      <<~YAML
        name: web-dev
        allowed_compartments: [lab]
        harness: pi
        model: gpt-4o
        model_set: [gpt-4o]
        model_route: openai-api
        grants:
          env:
            GH_TOKEN:
              connection: acme-github
              repositories: [acme/web-app]
              permissions:
                contents: write
                pull_requests: write
            SENTRY_AUTH_TOKEN:
              provider: sentry
              connection: acme-sentry
              scopes: [project:read, event:read]
          mcp:
            sentry:
              connection: acme-sentry
              granted: [list_issues, get_issue]
              requestable: [resolve_issue]
          database:
            granted:
              engine: postgres
              database: app_dev
              role: readonly
              ttl_seconds: 900
      YAML
    )

    @env["BROKER_OPERATOR_TOKEN"] = @operator_token
    @env["BROKER_GATEWAY_TOKEN"] = @gateway_token
    @env["BROKER_SESSION_REQUEST_LIMIT"] = "100"
    @env["BROKER_CATALOG_PATH"] = @catalog_dir
    @prev_encryption_key = ENV["BROKER_ENCRYPTION_KEY"]
    ENV["BROKER_ENCRYPTION_KEY"] = SecureRandom.hex(32)
    @provider&.stop
    @provider = LoopbackProvisioner.new do |request|
      if request.path.start_with?("/v1/sessions/")
        ["200 OK", JSON.generate(revoked: true)]
      else
        claims = payload(request.body.fetch("lease"))
        ["200 OK", JSON.generate(sandbox_id: claims.fetch("sub"), status: "running")]
      end
    end
    @env["BROKER_PROVISIONER_URL"] = @provider.origin
    configure
  end

  teardown do
    ENV["BROKER_ENCRYPTION_KEY"] = @prev_encryption_key
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
  end

  test "validates canonical native scope dimensions and rejects unsupported constraints loudly" do
    # Valid canonical scopes for each capability kind
    [
      ["mcp", {"server" => "sentry", "tools" => ["list_issues"], "resources" => ["sentry/proj-1"]}],
      ["git", {"repositories" => ["acme/web-app"], "permissions" => {"contents" => "write"}, "branches" => ["main"]}],
      ["compute", {"runtime" => "firecracker", "cpus" => 2, "memory_mib" => 1024, "disk_gb" => 20, "network" => "egress-only", "surfaces" => ["owned"]}],
      ["inference", {"providers" => ["openai"], "models" => ["gpt-4o"], "routes" => ["openai-api"], "budgets" => {"tokens" => 50_000, "usd" => 5.0}}],
      ["database", {"engine" => "postgres", "database" => "app_dev", "role" => "readonly", "ttl_seconds" => 600}]
    ].each do |capability, scope|
      post "/v1/policies/validate_scope",
        params: JSON.generate(capability: capability, scope: scope),
        headers: headers
      assert_response :ok, "expected #{capability} scope to validate: #{response.body}"
      assert_equal true, response.parsed_body["valid"]
    end

    # Unknown/unsupported constraint key must be rejected with 422 rather than silently ignored
    post "/v1/policies/validate_scope",
      params: JSON.generate(
        capability: "git",
        scope: {"repositories" => ["acme/web-app"], "http_path_regex" => "/repos/.*"}
      ),
      headers: headers
    assert_error_code 422, "unsupported_scope_constraint"

    # Unknown budget dimension on inference must be rejected with 422
    post "/v1/policies/validate_scope",
      params: JSON.generate(
        capability: "inference",
        scope: {"models" => ["gpt-4o"], "budgets" => {"gpu_hours" => 4}}
      ),
      headers: headers
    assert_error_code 422, "unsupported_scope_constraint"
  end

  test "rejects cross-scope mixing between tools/actions and resources from different scopes" do
    # Mixing git dimension into mcp scope
    post "/v1/policies/validate_scope",
      params: JSON.generate(
        capability: "mcp",
        scope: {"server" => "sentry", "tools" => ["list_issues"], "repositories" => ["acme/web-app"]}
      ),
      headers: headers
    assert_error_code 422, "cross_scope_mixing"

    # Mixing resource from a different MCP server into sentry scope
    post "/v1/policies/validate_scope",
      params: JSON.generate(
        capability: "mcp",
        scope: {"server" => "sentry", "tools" => ["list_issues"], "resources" => ["linear/issue-42"]}
      ),
      headers: headers
    assert_error_code 422, "cross_scope_mixing"

    # Combining action from one scope with resource from another scope
    post "/v1/policies/validate_scope",
      params: JSON.generate(
        capability: "mcp",
        scope: {"server" => "sentry", "tools" => ["list_issues"]},
        action_scope: "mcp:sentry",
        resource_scope: "git:acme/web-app"
      ),
      headers: headers
    assert_error_code 422, "cross_scope_mixing"
  end

  test "rejects stand-in or disclosed secret promising finer control than underlying static credential allows" do
    post "/v1/credentials",
      params: JSON.generate(
        name: "github-broad-pat",
        provider: "github",
        kind: "static",
        secret: "github_pat_secret_broad_value",
        declared_scopes: {
          "repositories" => ["acme/web-app", "acme/billing"],
          "permissions" => {"contents" => "write", "pull_requests" => "write"}
        }
      ),
      headers: operator_headers
    assert_response :created

    # Promising narrower repository list than static PAT allows -> 422 coarse_credential
    post "/v1/policies/validate_scope",
      params: JSON.generate(
        capability: "git",
        scope: {"repositories" => ["acme/web-app"], "permissions" => {"contents" => "write", "pull_requests" => "write"}},
        credential_name: "github-broad-pat",
        delivery: "stand_in"
      ),
      headers: headers
    assert_error_code 422, "coarse_credential"

    # Promising narrower permission level (read vs write) -> 422 coarse_credential
    post "/v1/policies/validate_scope",
      params: JSON.generate(
        capability: "git",
        scope: {"repositories" => ["acme/web-app", "acme/billing"], "permissions" => {"contents" => "read", "pull_requests" => "write"}},
        credential_name: "github-broad-pat",
        delivery: "stand_in"
      ),
      headers: headers
    assert_error_code 422, "coarse_credential"

    # Promising branch restriction not enforced by underlying static PAT -> 422 coarse_credential
    post "/v1/policies/validate_scope",
      params: JSON.generate(
        capability: "git",
        scope: {"repositories" => ["acme/web-app", "acme/billing"], "permissions" => {"contents" => "write", "pull_requests" => "write"}, "branches" => ["main"]},
        credential_name: "github-broad-pat",
        delivery: "disclosed"
      ),
      headers: headers
    assert_error_code 422, "coarse_credential"

    # Exact match with underlying static PAT -> 200 OK
    post "/v1/policies/validate_scope",
      params: JSON.generate(
        capability: "git",
        scope: {"repositories" => ["acme/web-app", "acme/billing"], "permissions" => {"contents" => "write", "pull_requests" => "write"}},
        credential_name: "github-broad-pat",
        delivery: "stand_in"
      ),
      headers: headers
    assert_response :ok

    # Dynamic credential CAN enforce narrower scope -> 200 OK
    post "/v1/credentials",
      params: JSON.generate(
        name: "github-app-dynamic",
        provider: "github",
        kind: "dynamic",
        declared_scopes: {
          "repositories" => ["acme/web-app", "acme/billing"],
          "permissions" => {"contents" => "write", "pull_requests" => "write"}
        }
      ),
      headers: operator_headers
    assert_response :created

    post "/v1/policies/validate_scope",
      params: JSON.generate(
        capability: "git",
        scope: {"repositories" => ["acme/web-app"], "permissions" => {"contents" => "read"}},
        credential_name: "github-app-dynamic",
        delivery: "stand_in"
      ),
      headers: headers
    assert_response :ok
  end

  test "registers scoped static credentials without leaking secrets and introspects expired, missing, and over-privileged scopes" do
    introspection_server = start_mock_introspection_server(
      "active" => true,
      "scopes" => ["project:read", "org:admin", "delete_repo"]
    )

    # 1. Healthy scoped GitHub credential
    post "/v1/credentials",
      params: JSON.generate(
        name: "acme-github-pat",
        provider: "github",
        kind: "static",
        secret: "ghp_super_secret_never_listed",
        declared_scopes: {"repositories" => ["acme/web-app"], "permissions" => {"contents" => "write"}},
        expires_at: (Time.now.utc + 86_400).iso8601
      ),
      headers: operator_headers
    assert_response :created
    assert_nil response.parsed_body["secret"]
    assert_nil response.parsed_body["encrypted_secret"]
    assert_equal true, response.parsed_body["secret_configured"]
    assert_equal true, response.parsed_body["operator_disclosed_only"]

    # 2. Expired JMAP token
    post "/v1/credentials",
      params: JSON.generate(
        name: "acme-jmap-token",
        provider: "jmap",
        kind: "static",
        secret: "jmap_expired_secret",
        declared_scopes: ["mail:read"],
        expires_at: (Time.now.utc - 3600).iso8601
      ),
      headers: operator_headers
    assert_response :created

    # 3. Sentry token backed by live introspection endpoint showing missing & over-privileged scopes
    post "/v1/credentials",
      params: JSON.generate(
        name: "acme-sentry-token",
        provider: "sentry",
        kind: "static",
        secret: "sntrys_live_introspected_secret",
        declared_scopes: ["project:read", "event:read"],
        introspection_url: introspection_server[:url],
        expires_at: (Time.now.utc + 86_400).iso8601
      ),
      headers: operator_headers
    assert_response :created

    # Listing credentials NEVER leaks raw secret material
    get "/v1/credentials", headers: operator_headers
    assert_response :ok
    assert_equal 3, response.parsed_body["credentials"].size
    refute_includes response.body, "ghp_super_secret_never_listed"
    refute_includes response.body, "jmap_expired_secret"
    refute_includes response.body, "sntrys_live_introspected_secret"

    # Introspect all credentials with expected scopes
    post "/v1/credentials/introspect",
      params: JSON.generate(
        expected_scopes: {
          "acme-github-pat" => {"repositories" => ["acme/web-app"], "permissions" => {"contents" => "write"}},
          "acme-sentry-token" => ["project:read", "event:read"]
        }
      ),
      headers: operator_headers
    assert_response :ok
    body = response.parsed_body
    assert_equal 3, body["checked"]
    assert_equal false, body["healthy"]

    by_name = body["credentials"].index_by { |c| c["name"] }
    assert_equal "ok", by_name["acme-github-pat"]["status"]
    assert_equal false, by_name["acme-github-pat"]["expired"]

    assert_equal "issue", by_name["acme-jmap-token"]["status"]
    assert_equal true, by_name["acme-jmap-token"]["expired"]

    sentry = by_name["acme-sentry-token"]
    assert_equal "issue", sentry["status"]
    assert_equal true, sentry["introspection_checked"]
    assert_equal ["event:read"], sentry["missing_scopes"]
    assert_equal ["delete_repo", "org:admin"], sentry["over_privileged_scopes"]
  ensure
    introspection_server&.[](:stop)&.call
  end

  test "credential plan returns minimal provider-native permission block for a template" do
    get "/v1/credentials/plan?template=web-dev", headers: operator_headers
    assert_response :ok
    body = response.parsed_body
    assert_equal "web-dev", body["template"]
    assert_equal ["acme/web-app"], body.dig("providers", "github", "repositories")
    assert_equal({"contents" => "write", "pull_requests" => "write"}, body.dig("providers", "github", "permissions"))
    assert_equal ["event:read", "project:read"], body.dig("providers", "sentry", "scopes")
    assert_equal "readonly", body.dig("providers", "postgres", "role")
    assert_equal ["list_issues", "get_issue"], body.dig("mcp", "sentry", "granted")
    assert_equal ["resolve_issue"], body.dig("mcp", "sentry", "requestable")

    # Missing template -> 404
    get "/v1/credentials/plan?template=nonexistent", headers: operator_headers
    assert_error_code 404, "template_not_found"
  end

  test "static credential disclosure is strictly operator-only and rejects non-operator principals" do
    post "/v1/credentials",
      params: JSON.generate(
        name: "datadog-static-key",
        provider: "datadog",
        kind: "static",
        secret: "dd_api_secret_value_123",
        declared_scopes: {"scopes" => ["metrics:read"]}
      ),
      headers: operator_headers
    assert_response :created

    # Create a session MCP token, stand-in token, and sandbox capability token to test refusal
    Connection.create!(
      name: "lab-sentry-conn",
      compartment: "lab",
      kind: "static_token",
      service: "sentry",
      metadata: {"scopes" => ["project:read"]},
      secret: "sentry_conn_secret"
    )
    _mcp_rec, mcp_token = McpToken.issue!(
      session_id: "sess-1",
      compartment: "lab",
      toolkit: "sentry",
      connection_name: "lab-sentry-conn",
      upstream_url: "https://mcp.sentry.example/mcp"
    )
    _stand_in, stand_in_token = StandIn.issue!(
      sandbox_id: "sbx-1",
      session_id: "sess-1",
      compartment: "lab",
      env_var: "SENTRY_AUTH_TOKEN",
      connection_name: "lab-sentry-conn"
    )
    cap_token = SandboxCapabilityToken.mint({
      "session_id" => "sess-1",
      "compartment" => "lab",
      "project" => "example",
      "policy_revision" => "revision-1",
      "exp" => Time.now.to_i + 300
    })

    # 1. Dispatcher token -> 403 operator_only_disclosure
    post "/v1/credentials/datadog-static-key/disclose",
      params: JSON.generate({}),
      headers: headers(@env["BROKER_DISPATCHER_TOKEN"])
    assert_error_code 403, "operator_only_disclosure"

    # 2. Gateway token -> 403 operator_only_disclosure
    post "/v1/credentials/datadog-static-key/disclose",
      params: JSON.generate({}),
      headers: headers(@gateway_token)
    assert_error_code 403, "operator_only_disclosure"

    # 3. Session MCP token -> 403 operator_only_disclosure
    post "/v1/credentials/datadog-static-key/disclose",
      params: JSON.generate({}),
      headers: headers(mcp_token)
    assert_error_code 403, "operator_only_disclosure"

    # 4. Stand-in token -> 403 operator_only_disclosure
    post "/v1/credentials/datadog-static-key/disclose",
      params: JSON.generate({}),
      headers: headers(stand_in_token)
    assert_error_code 403, "operator_only_disclosure"

    # 5. Sandbox capability token -> 403 operator_only_disclosure
    post "/v1/credentials/datadog-static-key/disclose",
      params: JSON.generate({}),
      headers: headers(cap_token)
    assert_error_code 403, "operator_only_disclosure"

    # 5. Operator token -> 200 OK with disclosed secret
    post "/v1/credentials/datadog-static-key/disclose",
      params: JSON.generate({}),
      headers: operator_headers
    assert_response :ok
    assert_equal "dd_api_secret_value_123", response.parsed_body["secret"]

    # 6. Operator Ed25519 JWS assertion -> 200 OK with disclosed secret
    now = Time.now.to_i
    operator_jws = CompactJws.sign(
      {"typ" => "operator_disclosure", "sub" => "operator", "iat" => now, "exp" => now + 60},
      @operator
    )
    post "/v1/credentials/datadog-static-key/disclose",
      params: JSON.generate({}),
      headers: headers(operator_jws)
    assert_response :ok
    assert_equal "dd_api_secret_value_123", response.parsed_body["secret"]
  end

  test "dynamic secret lifecycle creates session-scoped DB login and cleans up on revoke and session end" do
    post "/v1/dynamic_secrets",
      params: JSON.generate(
        session_id: "sess-db-1",
        sandbox_id: "sbx-db-1",
        credential_name: "app-postgres",
        provider: "postgres",
        engine: "postgres",
        database: "app_dev",
        role: "readonly",
        ttl_seconds: 600
      ),
      headers: headers
    assert_response :created
    created = response.parsed_body
    assert created["secret_id"].start_with?("dyn_")
    assert created["username"].start_with?("ap_")
    assert created["password"].start_with?("ap_dyn_")
    assert_equal "active", created["status"]
    assert_equal "pending", created["cleanup_status"]

    # Explicit revoke deletes/cleans up the dynamic secret
    post "/v1/dynamic_secrets/#{created["secret_id"]}/revoke", headers: headers
    assert_response :ok
    assert_equal "revoked", response.parsed_body["status"]
    assert_equal "deleted", response.parsed_body["cleanup_status"]
    assert_not_nil response.parsed_body["revoked_at"]

    # Create another dynamic secret and verify session revocation cleans it up automatically
    post "/v1/dynamic_secrets",
      params: JSON.generate(
        session_id: "sess-db-2",
        credential_name: "app-postgres",
        provider: "postgres",
        engine: "postgres",
        database: "app_dev",
        role: "readonly",
        ttl_seconds: 600
      ),
      headers: headers
    assert_response :created
    second_id = response.parsed_body["secret_id"]

    post "/v1/sessions/sess-db-2/revoke", headers: headers
    assert_response :ok
    reloaded = DynamicSecret.find_by!(secret_id: second_id)
    assert_equal "revoked", reloaded.status
    assert_equal "deleted", reloaded.cleanup_status
  end

  private

  def operator_headers
    headers(@operator_token)
  end

  def assert_error_code(status, code)
    assert_response status
    assert_equal code, response.parsed_body["error"]
  end

  def start_mock_introspection_server(response_hash)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    body = JSON.generate(response_hash)
    thread = Thread.new do
      loop do
        client = server.accept
        begin
          # Read HTTP headers
          content_length = 0
          while (line = client.gets)
            break if line == "\r\n" || line == "\n"
            if line.downcase.start_with?("content-length:")
              content_length = line.split(":", 2).last.to_i
            end
          end
          client.read(content_length) if content_length > 0
          client.write(
            "HTTP/1.1 200 OK\r\n" \
            "Content-Type: application/json\r\n" \
            "Content-Length: #{body.bytesize}\r\n" \
            "Connection: close\r\n\r\n" \
            "#{body}"
          )
        ensure
          client.close
        end
      end
    rescue IOError, Errno::EBADF
      # server closed
    end

    {
      url: "http://127.0.0.1:#{port}/introspect",
      stop: -> do
        server.close unless server.closed?
        thread.join(1)
      end
    }
  end
end
