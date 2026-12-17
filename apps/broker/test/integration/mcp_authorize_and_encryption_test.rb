require_relative "../support/placements_test_case"
require "socket"
require "uri"

class McpAuthorizeAndEncryptionTest < PlacementsTest
  setup do
    McpToken.delete_all
    Connection.delete_all

    @previous_encryption_key = ENV["BROKER_ENCRYPTION_KEY"]
    @encryption_key = SecureRandom.hex(32)
    ENV["BROKER_ENCRYPTION_KEY"] = @encryption_key

    @host_key_file = Tempfile.create("broker-mcp-host-key")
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
    @oauth_server = nil
  end

  teardown do
    @oauth_server&.call
    if @previous_encryption_key.nil?
      ENV.delete("BROKER_ENCRYPTION_KEY")
    else
      ENV["BROKER_ENCRYPTION_KEY"] = @previous_encryption_key
    end
    if @host_key_file
      @host_key_file.close
      File.unlink(@host_key_file.path) if File.exist?(@host_key_file.path)
    end
    McpToken.delete_all
    Connection.delete_all
  end

  test "encrypts connection secrets at rest with AES-256-GCM and fails closed on missing or wrong key" do
    plaintext_secret = "super_secret_mcp_api_key_#{SecureRandom.hex(12)}"

    post "/v1/connections",
      params: JSON.generate(
        name: "encrypted-sentry",
        kind: "static_token",
        service: "sentry",
        metadata: {"org" => "acme", "scopes" => ["event:read"]},
        secret: plaintext_secret
      ),
      headers: headers
    assert_response :created
    refute_includes response.body, plaintext_secret
    refute response.parsed_body.key?("secret")
    refute response.parsed_body.key?("secret_value")

    conn = Connection.find_by!(name: "encrypted-sentry")
    assert conn.secret_value.start_with?(Connection::ENCRYPTION_PREFIX)
    refute_includes conn.secret_value, plaintext_secret
    assert_equal plaintext_secret, conn.secret
    assert_equal Digest::SHA256.hexdigest(plaintext_secret), conn.secret_digest

    # Flush SQLite WAL and verify raw DB file on disk does not contain plaintext secret
    ActiveRecord::Base.connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db_path = ActiveRecord::Base.connection_db_config.database
    raw_db_bytes = File.binread(db_path)
    refute_includes raw_db_bytes, plaintext_secret.b
    if File.exist?("#{db_path}-wal")
      refute_includes File.binread("#{db_path}-wal"), plaintext_secret.b
    end

    # Fail closed if BROKER_ENCRYPTION_KEY is missing
    ENV.delete("BROKER_ENCRYPTION_KEY")
    assert_raises(Connection::DecryptionError) { conn.reload.secret }

    # Fail closed if BROKER_ENCRYPTION_KEY is wrong
    ENV["BROKER_ENCRYPTION_KEY"] = SecureRandom.hex(32)
    assert_raises(Connection::DecryptionError) { conn.reload.secret }

    # Restoring the right key decrypts cleanly again
    ENV["BROKER_ENCRYPTION_KEY"] = @encryption_key
    assert_equal plaintext_secret, conn.reload.secret

    # Legacy fallback when BROKER_ENCRYPTION_KEY is unset
    ENV.delete("BROKER_ENCRYPTION_KEY")
    legacy = Connection.create!(
      name: "legacy-conn",
      compartment: "lab",
      kind: "static_token",
      service: "sentry",
      secret: "legacy-plain-secret"
    )
    assert_equal "legacy-plain-secret", legacy.reload.secret_value
    assert_equal "legacy-plain-secret", legacy.secret
  end

  test "executes OAuth2 PKCE start, callback, and automatic token refresh against mock token server" do
    captured_requests = []
    issued_tokens = [
      {
        "access_token" => "oauth_access_token_v1",
        "refresh_token" => "oauth_refresh_token_v1",
        "token_type" => "Bearer",
        "expires_in" => 30
      },
      {
        "access_token" => "oauth_access_token_v2_rotated",
        "refresh_token" => "oauth_refresh_token_v2_rotated",
        "token_type" => "Bearer",
        "expires_in" => 3600
      }
    ]
    token_url = start_mock_oauth_server(captured_requests, issued_tokens)

    post "/v1/connections",
      params: JSON.generate(
        name: "acme-linear-oauth",
        kind: "oauth",
        service: "linear",
        metadata: {
          "client_id" => "linear-client-123",
          "authorization_url" => "https://linear.app/oauth/authorize",
          "token_url" => token_url,
          "redirect_uri" => "https://broker.local/oauth/callback",
          "scopes" => ["read", "write"]
        }
      ),
      headers: headers
    assert_response :created

    # 1. Start OAuth2 PKCE flow
    post "/v1/connections/acme-linear-oauth/oauth/start", params: "{}", headers: headers
    assert_response :ok
    start_body = response.parsed_body
    auth_uri = URI.parse(start_body.fetch("authorization_url"))
    state = start_body.fetch("state")
    params = URI.decode_www_form(auth_uri.query).to_h

    assert_equal "https", auth_uri.scheme
    assert_equal "linear.app", auth_uri.host
    assert_equal "code", params["response_type"]
    assert_equal "linear-client-123", params["client_id"]
    assert_equal "https://broker.local/oauth/callback", params["redirect_uri"]
    assert_equal "read write", params["scope"]
    assert_equal state, params["state"]
    assert_equal "S256", params["code_challenge_method"]
    assert params["code_challenge"].present?

    # Pending PKCE verifier is encrypted at rest and never exposed in API responses
    conn = Connection.find_by!(name: "acme-linear-oauth")
    assert conn.secret_value.start_with?(Connection::ENCRYPTION_PREFIX)
    get "/v1/connections", headers: headers
    assert_response :ok
    refute_includes response.body, state

    # 2. Callback with wrong state is refused
    post "/v1/connections/acme-linear-oauth/oauth/callback",
      params: JSON.generate(code: "auth-code-123", state: "wrong-state"),
      headers: headers
    assert_error 400, "invalid_oauth_state"

    # 3. Callback with valid state exchanges code + PKCE verifier
    post "/v1/connections/acme-linear-oauth/oauth/callback",
      params: JSON.generate(code: "auth-code-123", state: state),
      headers: headers
    assert_response :ok
    callback_body = response.parsed_body
    assert_equal "connected", callback_body["oauth_status"]
    assert_equal true, callback_body["secret_configured"]
    refute_includes response.body, "oauth_access_token_v1"
    refute_includes response.body, "oauth_refresh_token_v1"

    assert_equal 1, captured_requests.size
    exchange_form = captured_requests.first
    assert_equal "authorization_code", exchange_form["grant_type"]
    assert_equal "auth-code-123", exchange_form["code"]
    assert_equal "linear-client-123", exchange_form["client_id"]
    expected_challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(exchange_form["code_verifier"]), padding: false)
    assert_equal params["code_challenge"], expected_challenge

    # Raw SQLite file does not contain the OAuth access or refresh token
    ActiveRecord::Base.connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    raw_db_bytes = File.binread(ActiveRecord::Base.connection_db_config.database)
    refute_includes raw_db_bytes, "oauth_access_token_v1".b
    refute_includes raw_db_bytes, "oauth_refresh_token_v1".b

    # 4. Automatic refresh because expires_in=30s is within the 60s refresh window
    refreshed_token = OauthConnectionManager.access_token!(conn.reload)
    assert_equal "oauth_access_token_v2_rotated", refreshed_token
    assert_equal 2, captured_requests.size
    refresh_form = captured_requests.last
    assert_equal "refresh_token", refresh_form["grant_type"]
    assert_equal "oauth_refresh_token_v1", refresh_form["refresh_token"]
    assert_equal "linear-client-123", refresh_form["client_id"]

    # Subsequent call uses cached rotated token without hitting token server again
    cached_token = OauthConnectionManager.access_token!(conn.reload)
    assert_equal "oauth_access_token_v2_rotated", cached_token
    assert_equal 2, captured_requests.size

    # Rotated tokens are persisted encrypted in Connection
    assert conn.reload.secret_value.start_with?(Connection::ENCRYPTION_PREFIX)
    persisted = JSON.parse(conn.secret)
    assert_equal "oauth_access_token_v2_rotated", persisted["access_token"]
    assert_equal "oauth_refresh_token_v2_rotated", persisted["refresh_token"]
  end

  test "issues toolkit-scoped MCP tokens and enforces authorization, tool policy, toolkit binding, and revocation" do
    captured_requests = []
    issued_tokens = [
      {
        "access_token" => "mcp_oauth_live_token",
        "refresh_token" => "mcp_oauth_refresh_token",
        "token_type" => "Bearer",
        "expires_in" => 3600
      }
    ]
    token_url = start_mock_oauth_server(captured_requests, issued_tokens)

    # Create OAuth connection and complete PKCE flow
    post "/v1/connections",
      params: JSON.generate(
        name: "acme-linear",
        kind: "oauth",
        service: "linear",
        metadata: {
          "client_id" => "linear-mcp-client",
          "authorization_url" => "https://linear.app/oauth/authorize",
          "token_url" => token_url
        }
      ),
      headers: headers
    assert_response :created

    post "/v1/connections/acme-linear/oauth/start", params: "{}", headers: headers
    assert_response :ok
    state = response.parsed_body.fetch("state")
    post "/v1/connections/acme-linear/oauth/callback",
      params: JSON.generate(code: "mcp-auth-code", state: state),
      headers: headers
    assert_response :ok

    # Also create a static_token connection with custom auth_scheme
    post "/v1/connections",
      params: JSON.generate(
        name: "acme-sentry-static",
        kind: "static_token",
        service: "sentry",
        metadata: {"auth_scheme" => "Token", "scopes" => ["event:read"]},
        secret: "sentry_static_secret_xyz"
      ),
      headers: headers
    assert_response :created

    # Issue MCP token for linear toolkit
    post "/v1/mcp/tokens",
      params: JSON.generate(
        session_id: "sess-100",
        toolkit: "linear",
        connection_name: "acme-linear",
        upstream_url: "https://mcp.linear.app/sse",
        allowed_tools: ["linear_*", "list_teams"],
        forbidden_tools: ["linear_delete_*"],
        ttl_seconds: 600
      ),
      headers: headers
    assert_response :created
    issued = response.parsed_body
    mcp_token = issued.fetch("token")
    assert mcp_token.start_with?("ap_mcp_")
    assert_equal 71, mcp_token.length # "ap_mcp_" (7) + 64 hex chars
    assert_equal "sess-100", issued["session_id"]
    assert_equal "linear", issued["toolkit"]
    assert_equal "acme-linear", issued["connection_name"]
    assert_equal "https://mcp.linear.app/sse", issued["upstream_url"]
    assert_equal ["linear_*", "list_teams"], issued["allowed_tools"]
    assert_equal ["linear_delete_*"], issued["forbidden_tools"]

    # Unauthenticated authorize request is rejected with 401
    post "/v1/mcp/authorize",
      params: JSON.generate(mcp_token: mcp_token, toolkit: "linear", method: "tools/call", tool_name: "linear_list_issues"),
      headers: {"Content-Type" => "application/json"}
    assert_error 401, "unauthorized"

    # Gateway-authenticated authorize for allowed tool passes with injected OAuth header
    post "/v1/mcp/authorize",
      params: JSON.generate(mcp_token: mcp_token, toolkit: "linear", method: "tools/call", tool_name: "linear_list_issues"),
      headers: headers(@gateway_token)
    assert_response :ok
    auth_body = response.parsed_body
    assert_equal true, auth_body["authorized"]
    assert_equal "linear", auth_body["toolkit"]
    assert_equal "https://mcp.linear.app/sse", auth_body["upstream_url"]
    assert_equal true, auth_body["credential_configured"]
    refute auth_body.key?("authorization")
    refute_includes response.body, "mcp_oauth_live_token"
    assert_equal ["linear_*", "list_teams"], auth_body["allowed_tools"]
    assert_equal ["linear_delete_*"], auth_body["forbidden_tools"]

    # tools/list passes without tool_name
    post "/v1/mcp/authorize",
      params: JSON.generate(mcp_token: mcp_token, toolkit: "linear", method: "tools/list"),
      headers: headers(@gateway_token)
    assert_response :ok
    assert_equal true, response.parsed_body["authorized"]

    # Forbidden tool returns 403 tool_forbidden (even though it matches linear_*)
    post "/v1/mcp/authorize",
      params: JSON.generate(mcp_token: mcp_token, toolkit: "linear", method: "tools/call", tool_name: "linear_delete_issue"),
      headers: headers(@gateway_token)
    assert_error 403, "tool_forbidden"

    # Unlisted tool returns 403 tool_not_granted
    post "/v1/mcp/authorize",
      params: JSON.generate(mcp_token: mcp_token, toolkit: "linear", method: "tools/call", tool_name: "create_workspace"),
      headers: headers(@gateway_token)
    assert_error 403, "tool_not_granted"

    # Wrong toolkit returns 403 toolkit_mismatch
    post "/v1/mcp/authorize",
      params: JSON.generate(mcp_token: mcp_token, toolkit: "sentry", method: "tools/call", tool_name: "linear_list_issues"),
      headers: headers(@gateway_token)
    assert_error 403, "toolkit_mismatch"

    # Unknown token returns 403 invalid_mcp_token
    post "/v1/mcp/authorize",
      params: JSON.generate(mcp_token: "ap_mcp_#{"0" * 64}", toolkit: "linear", method: "tools/list"),
      headers: headers(@gateway_token)
    assert_error 403, "invalid_mcp_token"

    # Cross-compartment token fails closed with 403 invalid_mcp_token
    other_conn = Connection.create!(name: "prod-linear", compartment: "prod", kind: "static_token", service: "linear", secret: "prod-secret")
    _other_record, other_token = McpToken.issue!(
      session_id: "sess-prod",
      compartment: "prod",
      toolkit: "linear",
      connection_name: other_conn.name,
      upstream_url: "https://mcp.linear.app/sse",
      allowed_tools: ["*"]
    )
    post "/v1/mcp/authorize",
      params: JSON.generate(mcp_token: other_token, toolkit: "linear", method: "tools/call", tool_name: "anything"),
      headers: headers(@gateway_token)
    assert_error 403, "invalid_mcp_token"

    # Static token connection resolves custom auth_scheme header
    post "/v1/mcp/tokens",
      params: JSON.generate(
        session_id: "sess-100",
        toolkit: "sentry",
        connection_name: "acme-sentry-static",
        upstream_url: "https://mcp.sentry.io/mcp",
        allowed_tools: ["*"]
      ),
      headers: headers
    assert_response :created
    sentry_mcp_token = response.parsed_body.fetch("token")

    post "/v1/mcp/authorize",
      params: JSON.generate(mcp_token: sentry_mcp_token, toolkit: "sentry", method: "tools/call", tool_name: "sentry_get_issue"),
      headers: headers(@gateway_token)
    assert_response :ok
    assert_equal true, response.parsed_body["credential_configured"]
    refute response.parsed_body.key?("authorization")
    refute_includes response.body, "sentry_static_secret_xyz"

    # Revoking the underlying connection causes authorize to fail closed with 403
    post "/v1/connections/acme-sentry-static/revoke", headers: headers
    assert_response :ok
    post "/v1/mcp/authorize",
      params: JSON.generate(mcp_token: sentry_mcp_token, toolkit: "sentry", method: "tools/call", tool_name: "sentry_get_issue"),
      headers: headers(@gateway_token)
    assert_error 403, "connection_unavailable"

    # Revoking the session revokes all active MCP tokens for that session
    post "/v1/mcp/tokens/sess-100/revoke", headers: headers
    assert_response :ok
    assert_equal "revoked", response.parsed_body["status"]
    assert_equal 2, response.parsed_body["revoked_count"]

    post "/v1/mcp/authorize",
      params: JSON.generate(mcp_token: mcp_token, toolkit: "linear", method: "tools/call", tool_name: "linear_list_issues"),
      headers: headers(@gateway_token)
    assert_error 403, "mcp_token_revoked"
  end

  test "accepts Tailscale CGNAT HTTP upstream URLs for internal MCP services while rejecting public plain HTTP" do
    post "/v1/connections",
      params: JSON.generate(
        name: "acme-ynab",
        service: "ynab",
        kind: "static_token",
        secret: "ynab_test_value"
      ),
      headers: headers
    assert_response :created

    post "/v1/mcp/tokens",
      params: JSON.generate(
        session_id: "sess-tailnet-1",
        toolkit: "ynab",
        connection_name: "acme-ynab",
        upstream_url: "http://100.69.122.122:20984/mcp",
        allowed_tools: ["*"]
      ),
      headers: headers
    assert_response :created
    tailnet_token = response.parsed_body.fetch("token")

    post "/v1/mcp/authorize",
      params: JSON.generate(mcp_token: tailnet_token, toolkit: "ynab", method: "tools/list"),
      headers: headers(@gateway_token)
    assert_response :ok
    assert_equal "http://100.69.122.122:20984/mcp", response.parsed_body["upstream_url"]

    post "/v1/mcp/tokens",
      params: JSON.generate(
        session_id: "sess-tailnet-1",
        toolkit: "ynab",
        connection_name: "acme-ynab",
        upstream_url: "http://example.com/mcp",
        allowed_tools: ["*"]
      ),
      headers: headers
    assert_response :unprocessable_entity
  end

  test "SWARM2-008: BROKER_MCP_UPSTREAM_<TOOLKIT> env var overrides stale ephemeral upstream_url during authorize" do
    post "/v1/connections",
      params: JSON.generate(
        name: "acme-ynab-override",
        kind: "static_token",
        service: "ynab",
        metadata: {"upstream_url" => "http://100.69.122.122:20984/mcp"},
        secret: "ynab_pat_secret"
      ),
      headers: headers
    assert_response :created
    post "/v1/mcp/tokens",
      params: JSON.generate(
        session_id: "sess-ynab-override",
        toolkit: "ynab",
        connection_name: "acme-ynab-override",
        upstream_url: "http://100.69.122.122:20984/mcp",
        allowed_tools: ["*"]
      ),
      headers: headers
    assert_response :created
    tok = response.parsed_body.fetch("token")

    prev = ENV["BROKER_MCP_UPSTREAM_YNAB"]
    ENV["BROKER_MCP_UPSTREAM_YNAB"] = "http://100.117.23.108:23023/mcp"
    begin
      post "/v1/mcp/authorize",
        params: JSON.generate(mcp_token: tok, toolkit: "ynab", method: "tools/list"),
        headers: headers(@gateway_token)
      assert_response :ok
      assert_equal "http://100.117.23.108:23023/mcp", response.parsed_body["upstream_url"]
    ensure
      prev.nil? ? ENV.delete("BROKER_MCP_UPSTREAM_YNAB") : ENV["BROKER_MCP_UPSTREAM_YNAB"] = prev
    end
  end

  private

  def start_mock_oauth_server(captured_requests, replies)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.local_address.ip_port
    reply_index = 0
    thread = Thread.new do
      loop do
        socket = begin
          server.accept
        rescue IOError
          break
        end
        begin
          line = socket.gets
          next unless line
          req_headers = {}
          while (line = socket.gets) && line != "\r\n"
            k, v = line.split(":", 2)
            req_headers[k.downcase] = v.strip
          end
          body = socket.read(Integer(req_headers.fetch("content-length", 0)))
          form = URI.decode_www_form(body).to_h
          captured_requests << form

          payload = replies[reply_index] || {"error" => "exhausted"}
          reply_index += 1
          json = JSON.generate(payload)
          status = payload.key?("error") ? "400 Bad Request" : "200 OK"
          socket.write(
            "HTTP/1.1 #{status}\r\n" \
            "Content-Type: application/json\r\n" \
            "Content-Length: #{json.bytesize}\r\n" \
            "Connection: close\r\n\r\n" \
            "#{json}"
          )
        ensure
          socket.close
        end
      end
    end

    @oauth_server = -> do
      server.close unless server.closed?
      thread.join(2)
    end
    "http://127.0.0.1:#{port}/oauth/token"
  end
end
