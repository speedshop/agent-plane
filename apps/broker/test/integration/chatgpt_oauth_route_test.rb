require "base64"
require "open3"
require "socket"
require "uri"
require_relative "../support/placements_test_case"

class ChatgptOauthRouteTest < PlacementsTest
  CODEX_RESPONSES_PATH = "/backend-api/codex/responses"

  setup do
    RegisteredCredential.delete_all
    Connection.delete_all
    ModelRoute.delete_all
    InferenceCall.delete_all
    HarnessLease.delete_all
    OauthRouteToken.delete_all if defined?(OauthRouteToken) && ActiveRecord::Base.connection.data_source_exists?("oauth_route_tokens")
    ChatgptOauthAuth.clear_cache! if defined?(ChatgptOauthAuth)
    CodexTurnStateStore.clear! if defined?(CodexTurnStateStore)

    @catalog_dir = Dir.mktmpdir("ap-broker-chatgpt-oauth-catalog-")
    @host_key_file = Tempfile.create("broker-chatgpt-host-key")
    @host_key_file.write(SecureRandom.hex(32))
    @host_key_file.flush

    @gateway_token = SecureRandom.hex(32)
    @operator_token = SecureRandom.hex(32)
    @prev_encryption_key = ENV["BROKER_ENCRYPTION_KEY"]
    ENV["BROKER_ENCRYPTION_KEY"] = SecureRandom.hex(32)

    @provider.stop
    @provider = LoopbackProvisioner.new do |request|
      claims = payload(request.body.fetch("lease"))
      ["200 OK", JSON.generate(harness_id: claims.fetch("sub"), status: "running")]
    end
  end

  teardown do
    ChatgptOauthAuth.clear_cache! if defined?(ChatgptOauthAuth)
    CodexTurnStateStore.clear! if defined?(CodexTurnStateStore)
    OauthRouteToken.delete_all if defined?(OauthRouteToken) && ActiveRecord::Base.connection.data_source_exists?("oauth_route_tokens")
    RegisteredCredential.delete_all
    Connection.delete_all
    ModelRoute.delete_all
    InferenceCall.delete_all
    HarnessLease.delete_all
    ENV["BROKER_ENCRYPTION_KEY"] = @prev_encryption_key
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
    if @host_key_file
      @host_key_file.close
      File.unlink(@host_key_file.path) if File.exist?(@host_key_file.path)
    end
  end

  test "proactively refreshes Codex auth.json before JWT exp and persists rotated refresh token across restarts" do
    expiring_access = build_jwt(exp: Time.now.to_i + 60, sub: "seed-1")
    refreshed_access_1 = build_jwt(exp: Time.now.to_i + 600, sub: "refreshed-1")
    refreshed_access_2 = build_jwt(exp: Time.now.to_i + 1800, sub: "refreshed-2")
    seed_refresh = "rt_seed_#{SecureRandom.hex(10)}"
    rotated_refresh_1 = "rt_rot1_#{SecureRandom.hex(10)}"
    rotated_refresh_2 = "rt_rot2_#{SecureRandom.hex(10)}"

    auth_json = JSON.generate(
      OPENAI_API_KEY: nil,
      tokens: {
        access_token: expiring_access,
        refresh_token: seed_refresh,
        account_id: "acct_test"
      }
    )

    oauth_requests = []
    sse_ok = codex_sse_ok("hello from refreshed chatgpt")

    with_stub_oauth_server(
      tokens: [
        {access_token: refreshed_access_1, refresh_token: rotated_refresh_1, expires_in: 3600},
        {access_token: refreshed_access_2, refresh_token: rotated_refresh_2, expires_in: 7200}
      ],
      requests: oauth_requests
    ) do |token_url|
      with_stub_codex_upstream(
        responses: [
          {expected_auth: "Bearer #{refreshed_access_1}", status: 200, content_type: "text/event-stream", body: sse_ok},
          {expected_auth: "Bearer #{refreshed_access_1}", status: 200, content_type: "text/event-stream", body: sse_ok},
          {expected_auth: "Bearer #{refreshed_access_2}", status: 200, content_type: "text/event-stream", body: sse_ok}
        ]
      ) do |origin|
        configure_chatgpt_catalog(
          extra_env: {
            "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => auth_json,
            "BROKER_ROUTE_CHATGPT_BASE_URL" => origin,
            "CHATGPT_OAUTH_TOKEN_URL" => token_url
          }
        )

        lease = launch_harness(model_id: "gpt-5.4")

        ticket_1 = exchange_ticket(lease, route: "responses", model: "gpt-5.4")
        invoke_responses(ticket_1, model: "gpt-5.4")
        assert_response :ok
        assert_equal 1, oauth_requests.size
        assert_equal "refresh_token", oauth_requests[0]["grant_type"]
        assert_equal "app_EMoamEEZ73f0CkXaXp7hrann", oauth_requests[0]["client_id"]
        assert_equal seed_refresh, oauth_requests[0]["refresh_token"]

        stored = OauthRouteToken.find_by!(route_name: "chatgpt")
        assert stored.encrypted_access_token.start_with?(Connection::ENCRYPTION_PREFIX)
        assert stored.encrypted_refresh_token.start_with?(Connection::ENCRYPTION_PREFIX)
        refute_includes stored.encrypted_access_token, refreshed_access_1
        refute_includes stored.encrypted_refresh_token, rotated_refresh_1

        ChatgptOauthAuth.clear_cache!

        ticket_2 = exchange_ticket(lease, route: "responses", model: "gpt-5.4")
        invoke_responses(ticket_2, model: "gpt-5.4")
        assert_response :ok
        assert_equal 1, oauth_requests.size, "should reuse persisted non-expired access token after restart"

        travel 350.seconds
        ChatgptOauthAuth.clear_cache!

        ticket_3 = exchange_ticket(lease, route: "responses", model: "gpt-5.4")
        invoke_responses(ticket_3, model: "gpt-5.4")
        assert_response :ok
        assert_equal 2, oauth_requests.size
        assert_equal rotated_refresh_1, oauth_requests[1]["refresh_token"]

        InferenceCall.find_each do |call|
          refute_includes call.attributes.to_s, refreshed_access_1
          refute_includes call.attributes.to_s, refreshed_access_2
          refute_includes call.attributes.to_s, rotated_refresh_1
          refute_includes call.attributes.to_s, rotated_refresh_2
        end
      end
    end
  end

  test "retries once on upstream 401 token_expired by forcing refresh for flat JSON credentials" do
    valid_looking_access = build_jwt(exp: Time.now.to_i + 3600, sub: "revoked-early")
    fresh_access = build_jwt(exp: Time.now.to_i + 7200, sub: "fresh-after-401")
    seed_refresh = "rt_flat_#{SecureRandom.hex(10)}"
    rotated_refresh = "rt_flat_rot_#{SecureRandom.hex(10)}"

    flat_json = JSON.generate(
      access_token: valid_looking_access,
      refresh_token: seed_refresh
    )

    oauth_requests = []
    sse_ok = codex_sse_ok("recovered after 401")

    with_stub_oauth_server(
      tokens: [{access_token: fresh_access, refresh_token: rotated_refresh, expires_in: 7200}],
      requests: oauth_requests
    ) do |token_url|
      with_stub_codex_upstream(
        responses: [
          {
            expected_auth: "Bearer #{valid_looking_access}",
            status: 401,
            content_type: "application/json",
            body: JSON.generate(error: {code: "token_expired", message: "Provided authentication token is expired."})
          },
          {
            expected_auth: "Bearer #{fresh_access}",
            status: 200,
            content_type: "text/event-stream",
            body: sse_ok
          }
        ]
      ) do |origin|
        configure_chatgpt_catalog(
          extra_env: {
            "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => flat_json,
            "BROKER_ROUTE_CHATGPT_BASE_URL" => origin,
            "CHATGPT_OAUTH_TOKEN_URL" => token_url
          }
        )

        lease = launch_harness(model_id: "gpt-5.4")
        ticket = exchange_ticket(lease, route: "responses", model: "gpt-5.4")
        invoke_responses(ticket, model: "gpt-5.4")

        assert_response :ok
        assert_equal 1, oauth_requests.size
        assert_equal seed_refresh, oauth_requests[0]["refresh_token"]
        assert_equal "completed", InferenceCall.sole.outcome
      end
    end
  end

  test "returns safe structured 401 route_auth_expired without leaking raw upstream body when unrefreshable token is rejected" do
    expired_raw_jwt = build_jwt(exp: Time.now.to_i - 3600, sub: "expired-raw")
    upstream_secret_detail = "secret-upstream-detail-#{SecureRandom.hex(8)}"

    with_stub_codex_upstream(
      responses: [
        {
          expected_auth: "Bearer #{expired_raw_jwt}",
          status: 401,
          content_type: "application/json",
          body: JSON.generate(error: {code: "token_expired", message: "raw #{upstream_secret_detail}"})
        }
      ]
    ) do |origin|
      configure_chatgpt_catalog(
        extra_env: {
          "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => expired_raw_jwt,
          "BROKER_ROUTE_CHATGPT_BASE_URL" => origin
        }
      )

      lease = launch_harness(model_id: "gpt-5.4")
      ticket = exchange_ticket(lease, route: "responses", model: "gpt-5.4")
      invoke_responses(ticket, model: "gpt-5.4")

      assert_response :unauthorized
      assert_equal "route_auth_expired", response.parsed_body["error"]
      assert_includes response.parsed_body["message"].to_s, "ap doctor"
      refute_includes response.body, upstream_secret_detail
      refute_includes response.body, expired_raw_jwt
      assert_equal "auth_rejected", InferenceCall.sole.outcome
    end
  end

  test "POST /v1/credentials/introspect flags expired OAuth route token without refresh token and passes when refreshable" do
    expired_raw_jwt = build_jwt(exp: Time.now.to_i - 600, sub: "expired-doctor")

    configure_chatgpt_catalog(
      extra_env: {
        "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => expired_raw_jwt
      }
    )

    post "/v1/credentials/introspect",
      params: JSON.generate({}),
      headers: headers(@operator_token)
    assert_response :ok
    body = response.parsed_body
    assert_equal false, body["healthy"]
    entry = body["credentials"].find { |c| c["name"] == "route:chatgpt" }
    assert_not_nil entry, "expected route:chatgpt in introspect credentials: #{body.inspect}"
    assert_equal "route_oauth", entry["kind"]
    assert_equal "issue", entry["status"]
    assert_equal true, entry["expired"]
    assert entry["findings"].any? { |f| f.include?("chatgpt") && f.include?("expired") }
    refute_includes response.body, expired_raw_jwt

    refreshable_json = JSON.generate(
      tokens: {
        access_token: expired_raw_jwt,
        refresh_token: "rt_healthy_#{SecureRandom.hex(8)}"
      }
    )
    configure_chatgpt_catalog(
      extra_env: {
        "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => refreshable_json
      }
    )

    post "/v1/credentials/introspect",
      params: JSON.generate({}),
      headers: headers(@operator_token)
    assert_response :ok
    body = response.parsed_body
    assert_equal true, body["healthy"]
    entry = body["credentials"].find { |c| c["name"] == "route:chatgpt" }
    assert_not_nil entry
    assert_equal "ok", entry["status"]
    assert_equal false, entry["expired"]
    refute_includes response.body, "rt_healthy_"
  end

  test "preserves or defaults prompt_cache_key and replays sticky session_id and x-codex-turn-state headers without cross-session leakage" do
    access_token = build_jwt(exp: Time.now.to_i + 3600, sub: "sticky-cache-user")
    sse_ok = codex_sse_ok("cached reply")
    captured = []

    with_stub_codex_upstream(
      responses: [
        {
          expected_auth: "Bearer #{access_token}",
          status: 200,
          content_type: "text/event-stream",
          headers: {"x-codex-turn-state" => "gAAAAAB_turn_state_1"},
          body: sse_ok
        },
        {
          expected_auth: "Bearer #{access_token}",
          status: 200,
          content_type: "text/event-stream",
          headers: {"x-codex-turn-state" => "gAAAAAB_turn_state_2"},
          body: sse_ok
        },
        {
          expected_auth: "Bearer #{access_token}",
          status: 200,
          content_type: "text/event-stream",
          headers: {"x-codex-turn-state" => "invalid with spaces"},
          body: sse_ok
        },
        {
          expected_auth: "Bearer #{access_token}",
          status: 200,
          content_type: "text/event-stream",
          headers: {"x-codex-turn-state" => "x" * 2048},
          body: sse_ok
        },
        {
          expected_auth: "Bearer #{access_token}",
          status: 200,
          content_type: "text/event-stream",
          body: sse_ok
        },
        {
          expected_auth: "Bearer #{access_token}",
          status: 200,
          content_type: "text/event-stream",
          headers: {"x-codex-turn-state" => "gAAAAAB_other_session"},
          body: sse_ok
        }
      ],
      captured: captured
    ) do |origin|
      configure_chatgpt_catalog(
        extra_env: {
          "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => access_token,
          "BROKER_ROUTE_CHATGPT_BASE_URL" => origin
        }
      )

      codex_lease = launch_harness(model_id: "gpt-5.4", harness: "codex")
      pi_lease = launch_harness(model_id: "gpt-5.4", harness: "pi")

      t1 = exchange_ticket(codex_lease, route: "responses", model: "gpt-5.4")
      invoke_responses(t1, model: "gpt-5.4")
      assert_response :ok

      t2 = exchange_ticket(codex_lease, route: "responses", model: "gpt-5.4")
      invoke_responses(t2, model: "gpt-5.4", extra_body: {prompt_cache_key: "explicit-codex-key"})
      assert_response :ok

      t3 = exchange_ticket(codex_lease, route: "responses", model: "gpt-5.4")
      invoke_responses(t3, model: "gpt-5.4", extra_body: {prompt_cache_key: "   "})
      assert_response :ok

      t4 = exchange_ticket(codex_lease, route: "responses", model: "gpt-5.4")
      invoke_responses(t4, model: "gpt-5.4")
      assert_response :ok

      t5 = exchange_ticket(codex_lease, route: "responses", model: "gpt-5.4")
      invoke_responses(t5, model: "gpt-5.4")
      assert_response :ok

      t6 = exchange_ticket(pi_lease, route: "chat/completions", model: "gpt-5.4")
      invoke_chat_completions(t6, model: "gpt-5.4", extra_body: {prompt_cache_key: "explicit-pi-key"})
      assert_response :ok

      assert_equal 6, captured.size

      assert_equal codex_lease.session_id, captured[0][:body]["prompt_cache_key"]
      assert_equal codex_lease.session_id, captured[0][:headers]["session_id"]
      assert_nil captured[0][:headers]["x-codex-turn-state"]

      assert_equal "explicit-codex-key", captured[1][:body]["prompt_cache_key"]
      assert_equal codex_lease.session_id, captured[1][:headers]["session_id"]
      assert_equal "gAAAAAB_turn_state_1", captured[1][:headers]["x-codex-turn-state"]

      assert_equal codex_lease.session_id, captured[2][:body]["prompt_cache_key"]
      assert_equal "gAAAAAB_turn_state_2", captured[2][:headers]["x-codex-turn-state"]

      assert_equal "gAAAAAB_turn_state_2", captured[3][:headers]["x-codex-turn-state"]
      assert_equal "gAAAAAB_turn_state_2", captured[4][:headers]["x-codex-turn-state"]

      assert_equal "explicit-pi-key", captured[5][:body]["prompt_cache_key"]
      assert_equal pi_lease.session_id, captured[5][:headers]["session_id"]
      assert_nil captured[5][:headers]["x-codex-turn-state"], "must not leak x-codex-turn-state across sessions"
    end
  end

  test "chat/completions translated to codex responses defaults prompt_cache_key to session_id and replays x-codex-turn-state" do
    access_token = build_jwt(exp: Time.now.to_i + 3600, sub: "pi-sticky-user")
    sse_ok = codex_sse_ok("pi cached reply")
    captured = []

    with_stub_codex_upstream(
      responses: [
        {
          expected_auth: "Bearer #{access_token}",
          status: 200,
          content_type: "text/event-stream",
          headers: {"x-codex-turn-state" => "gAAAAAB_pi_turn_1"},
          body: sse_ok
        },
        {
          expected_auth: "Bearer #{access_token}",
          status: 200,
          content_type: "text/event-stream",
          body: sse_ok
        }
      ],
      captured: captured
    ) do |origin|
      configure_chatgpt_catalog(
        extra_env: {
          "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => access_token,
          "BROKER_ROUTE_CHATGPT_BASE_URL" => origin
        }
      )

      pi_lease = launch_harness(model_id: "gpt-5.4", harness: "pi")

      t1 = exchange_ticket(pi_lease, route: "chat/completions", model: "gpt-5.4")
      invoke_chat_completions(t1, model: "gpt-5.4")
      assert_response :ok

      t2 = exchange_ticket(pi_lease, route: "chat/completions", model: "gpt-5.4")
      invoke_chat_completions(t2, model: "gpt-5.4", extra_body: {prompt_cache_key: pi_lease.session_id})
      assert_response :ok

      assert_equal 2, captured.size
      assert_equal pi_lease.session_id, captured[0][:body]["prompt_cache_key"]
      assert_equal pi_lease.session_id, captured[0][:headers]["session_id"]
      assert_nil captured[0][:headers]["x-codex-turn-state"]

      assert_equal pi_lease.session_id, captured[1][:body]["prompt_cache_key"]
      assert_equal pi_lease.session_id, captured[1][:headers]["session_id"]
      assert_equal "gAAAAAB_pi_turn_1", captured[1][:headers]["x-codex-turn-state"]
    end
  end

  test "sends codex attribution headers (originator, user-agent, chatgpt-account-id) on codex responses and translated chat/completions" do
    account_id = "acct_codex_12345"
    access_token = build_jwt(
      exp: Time.now.to_i + 3600,
      sub: "codex-attr-user",
      extra_claims: {"https://api.openai.com/auth" => {"chatgpt_account_id" => account_id}}
    )
    sse_ok = codex_sse_ok("attributed reply")
    captured = []

    with_stub_codex_upstream(
      responses: [
        {expected_auth: "Bearer #{access_token}", status: 200, content_type: "text/event-stream", body: sse_ok},
        {expected_auth: "Bearer #{access_token}", status: 200, content_type: "text/event-stream", body: sse_ok}
      ],
      captured: captured
    ) do |origin|
      configure_chatgpt_catalog(
        extra_env: {
          "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => access_token,
          "BROKER_ROUTE_CHATGPT_BASE_URL" => origin
        }
      )

      codex_lease = launch_harness(model_id: "gpt-5.4", harness: "codex")
      t1 = exchange_ticket(codex_lease, route: "responses", model: "gpt-5.4")
      invoke_responses(t1, model: "gpt-5.4")
      assert_response :ok

      pi_lease = launch_harness(model_id: "gpt-5.4", harness: "pi")
      t2 = exchange_ticket(pi_lease, route: "chat/completions", model: "gpt-5.4")
      invoke_chat_completions(t2, model: "gpt-5.4")
      assert_response :ok

      assert_equal 2, captured.size
      captured.each do |req|
        assert_equal "codex_cli_rs", req[:headers]["originator"]
        assert_equal ModelDiscovery::CODEX_USER_AGENT, req[:headers]["user-agent"]
        assert_equal account_id, req[:headers]["chatgpt-account-id"]
      end
    end
  end

  test "omits chatgpt-account-id cleanly for opaque tokens, JWTs without account_id, or invalid account_id values" do
    opaque_token = "opaque-codex-token-#{SecureRandom.hex(8)}"
    jwt_no_account = build_jwt(exp: Time.now.to_i + 3600, sub: "no-acct-user")
    jwt_invalid_account = build_jwt(
      exp: Time.now.to_i + 3600,
      sub: "bad-acct-user",
      extra_claims: {"https://api.openai.com/auth" => {"chatgpt_account_id" => "bad id\r\nInjected: 1"}}
    )
    sse_ok = codex_sse_ok("ok")

    [opaque_token, jwt_no_account, jwt_invalid_account].each do |token|
      captured = []
      with_stub_codex_upstream(
        responses: [
          {expected_auth: "Bearer #{token}", status: 200, content_type: "text/event-stream", body: sse_ok}
        ],
        captured: captured
      ) do |origin|
        configure_chatgpt_catalog(
          extra_env: {
            "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => token,
            "BROKER_ROUTE_CHATGPT_BASE_URL" => origin
          }
        )

        lease = launch_harness(model_id: "gpt-5.4", harness: "codex")
        ticket = exchange_ticket(lease, route: "responses", model: "gpt-5.4")
        invoke_responses(ticket, model: "gpt-5.4")
        assert_response :ok

        assert_equal 1, captured.size
        assert_equal "codex_cli_rs", captured[0][:headers]["originator"]
        assert_equal ModelDiscovery::CODEX_USER_AGENT, captured[0][:headers]["user-agent"]
        assert_nil captured[0][:headers]["chatgpt-account-id"]
      end
    end
  end

  private

  def build_jwt(exp:, sub: "user", extra_claims: {})
    header = Base64.urlsafe_encode64(JSON.generate(alg: "RS256", typ: "JWT"), padding: false)
    claims = Base64.urlsafe_encode64(JSON.generate({sub: sub, exp: exp, iat: exp - 3600}.merge(extra_claims)), padding: false)
    sig = Base64.urlsafe_encode64("signature-#{SecureRandom.hex(8)}", padding: false)
    "#{header}.#{claims}.#{sig}"
  end

  def codex_sse_ok(text)
    ev1 = JSON.generate(type: "response.output_text.delta", delta: text)
    ev2 = JSON.generate(
      type: "response.completed",
      response: {
        id: "resp_1",
        status: "completed",
        usage: {input_tokens: 10, output_tokens: 5}
      }
    )
    "event: response.output_text.delta\ndata: #{ev1}\n\nevent: response.completed\ndata: #{ev2}\n\n"
  end

  def configure_chatgpt_catalog(extra_env: {})
    FileUtils.rm_rf(@catalog_dir)
    @catalog_dir = Dir.mktmpdir("ap-broker-chatgpt-oauth-catalog-")
    FileUtils.mkdir_p(File.join(@catalog_dir, "templates"))
    File.write(File.join(@catalog_dir, "routes.yml"), <<~YAML)
      chatgpt:
        provider: openai
        billing: subscription
        priority: 10
        inference_policies: [zero_data_retention, unrestricted]
        allowed_harnesses: [pi, codex]
    YAML
    File.write(File.join(@catalog_dir, "models.yml"), <<~YAML)
      models:
        - id: gpt-5.4
          route: chatgpt
          harnesses: [pi, codex]
    YAML
    File.write(File.join(@catalog_dir, "templates/default.yml"), <<~YAML)
      name: default
      scope: reusable
      inference_policy: unrestricted
      harness: codex
      model: gpt-5.4
      model_set: ["*"]
    YAML
    File.write(File.join(@catalog_dir, "projects.yml"), <<~YAML)
      default_template: default
      project_rules:
        - owner: acme
          compartment: acme
          inference_policy: unrestricted
          default_template: default
      projects: []
    YAML

    git(@catalog_dir, "init", "-b", "main")
    git(@catalog_dir, "config", "user.name", "Test")
    git(@catalog_dir, "config", "user.email", "test@example.com")
    git(@catalog_dir, "add", ".")
    git(@catalog_dir, "commit", "-m", "chatgpt oauth catalog")
    @rev = git(@catalog_dir, "rev-parse", "HEAD").strip

    @env.reject! { |k, _| k.start_with?("BROKER_ROUTE_", "CHATGPT_OAUTH_") }
    @env.merge!(
      "BROKER_PROVISIONER_URL" => @provider.origin,
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_POLICY_REVISION" => @rev,
      "BROKER_MAX_CPUS" => "4",
      "BROKER_MAX_MEMORY_MIB" => "2048",
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_OPERATOR_TOKEN" => @operator_token,
      "BROKER_SESSION_REQUEST_LIMIT" => "10"
    ).merge!(extra_env)
    configure
  end

  def launch_harness(model_id:, harness: "codex")
    now = Time.now.to_i
    claims = {
      "aud" => "lab-broker",
      "jti" => SecureRandom.hex(16),
      "session_id" => SecureRandom.hex(16),
      "project" => "acme/app",
      "compartment" => "acme",
      "repository" => "acme/app",
      "policy_revision" => @rev,
      "harness" => harness,
      "interface" => "rpc",
      "model_id" => model_id,
      "lease_seconds" => 900,
      "sandbox_id" => nil,
      "resume_from" => nil,
      "iat" => now,
      "exp" => now + 120
    }
    token = CompactJws.sign(claims, @operator, type: "ap-host+jwt")
    post "/v1/harnesses", params: JSON.generate(launch: token), headers: headers
    assert_response :ok
    HarnessLease.order(:id).last
  end

  def exchange_ticket(lease, route:, model:)
    now = Time.now.to_i
    nonce = SecureRandom.hex(16)
    message = ["ap-model-request-v1", lease.harness_id, route, model, now.to_s, nonce].join("\n")
    sig = OpenSSL::HMAC.hexdigest("SHA256", lease.token(BrokerSettings.current, "model"), message)
    proof = "v1.#{now}.#{nonce}.#{sig}"

    post "/v1/inference/exchange",
      params: JSON.generate(harness_id: lease.harness_id, route: route, model: model, proof: proof),
      headers: headers(@gateway_token)
    assert_response :ok
    response.parsed_body.fetch("ticket")
  end

  def invoke_responses(ticket, model:, extra_body: {})
    post "/v1/inference/responses",
      params: JSON.generate({model: model, stream: true, input: "hello"}.merge(extra_body)),
      headers: headers(@gateway_token).merge("X-Agent-Plane-Ticket" => ticket)
  end

  def invoke_chat_completions(ticket, model:, extra_body: {})
    post "/v1/inference/chat/completions",
      params: JSON.generate({model: model, stream: true, messages: [{role: "user", content: "hello"}]}.merge(extra_body)),
      headers: headers(@gateway_token).merge("X-Agent-Plane-Ticket" => ticket)
  end

  def with_stub_oauth_server(tokens:, requests:)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.local_address.ip_port
    idx = 0
    thread = Thread.new do
      loop do
        socket = server.accept
        begin
          head = +""
          while (line = socket.gets)
            head << line
            break if head.end_with?("\r\n\r\n")
          end
          next unless head.end_with?("\r\n\r\n")
          length = Integer(head[/content-length: (\d+)/i, 1] || "0")
          body = length > 0 ? socket.read(length) : ""
          form = URI.decode_www_form(body).to_h
          requests << form

          entry = tokens[idx] || tokens.last
          idx += 1
          payload = JSON.generate(
            access_token: entry[:access_token],
            refresh_token: entry[:refresh_token],
            expires_in: entry[:expires_in],
            token_type: "Bearer"
          )
          socket.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{payload.bytesize}\r\nConnection: close\r\n\r\n#{payload}")
        ensure
          socket.close
        end
      end
    rescue IOError, Errno::EBADF
      nil
    end

    Timeout.timeout(10) { yield "http://127.0.0.1:#{port}/oauth/token" }
  ensure
    thread&.kill
    server&.close
    begin
      thread&.join
    rescue IOError
      nil
    end
  end

  def with_stub_codex_upstream(responses:, captured: nil)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.local_address.ip_port
    error = nil
    thread = Thread.new do
      responses.each do |spec|
        socket = server.accept
        begin
          head = +""
          while (line = socket.gets)
            head << line
            break if head.end_with?("\r\n\r\n")
          end
          next unless head.end_with?("\r\n\r\n")
          request_line = head.lines.first.to_s.strip
          actual_path = request_line.split(" ")[1]
          raise "wrong path: #{actual_path.inspect}" unless actual_path == CODEX_RESPONSES_PATH

          actual_auth = head[/^authorization: ([^\r\n]+)/i, 1]
          raise "wrong auth: #{actual_auth.inspect} != #{spec[:expected_auth].inspect}" unless actual_auth == spec[:expected_auth]

          parsed_headers = head.scan(/^([A-Za-z0-9_-]+): ([^\r\n]+)/).to_h { |k, v| [k.downcase, v] }
          length = Integer(head[/content-length: (\d+)/i, 1] || "0")
          raw_body = length > 0 ? socket.read(length) : ""
          if captured
            captured << {
              headers: parsed_headers,
              body: raw_body.empty? ? nil : JSON.parse(raw_body)
            }
          end

          status = spec[:status] || 200
          reason = status == 200 ? "OK" : (status == 401 ? "Unauthorized" : "Error")
          ct = spec[:content_type] || "text/event-stream"
          body = spec[:body].to_s
          extra_headers = (spec[:headers] || {}).map { |k, v| "#{k}: #{v}\r\n" }.join
          socket.write("HTTP/1.1 #{status} #{reason}\r\nContent-Type: #{ct}\r\n#{extra_headers}Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
        ensure
          socket.close
        end
      end
    rescue => e
      error = e
    end

    Timeout.timeout(10) { yield "http://127.0.0.1:#{port}" }
    thread.join(5)
    raise error if error
  ensure
    thread&.kill
    server&.close
    begin
      thread&.join
    rescue IOError
      nil
    end
  end

  def git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
