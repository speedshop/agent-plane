require "test_helper"
require "timeout"

class SessionsApiTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false
  setup { [HostedPlacement, SandboxOperation].each(&:delete_all) }
  teardown { [HostedPlacement, SandboxOperation].each(&:delete_all) }

  PATH = "/v1/sessions"
  BROKER_PATH = "/v1/harnesses"
  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  SESSION_ID = "a" * 32
  HARNESS_ID = "b" * 32
  NEXT_HARNESS_ID = "c" * 32
  NEXT_OPERATION_ID = "d" * 32
  PANE_TOKEN = Base64.urlsafe_encode64(SecureRandom.random_bytes(64), padding: false)

  test "the pane tunnel requires a current scoped placement and forwards only its broker token" do
    with_broker(unix: true) do
      path = "#{PATH}/#{SESSION_ID}/pane"
      body = {harness_id: HARNESS_ID, input: "AA", offset: 4, eof: false}
      post path, params: body, as: :json
      assert_response :unauthorized
      reply 200, receipt("running")
      submit(sign_hosted)
      assert_response :ok
      @broker_requests.pop(true)
      post path, params: body, headers: AUTH, as: :json
      assert_response :service_unavailable

      socket = Rails.application.config.x.dispatcher.broker_socket
      pane = File.join(File.dirname(socket), "pane.sock")
      configure("unix://#{socket}", "DISPATCHER_PANE_SOCKET" => pane)
      post path, params: body.merge(harness_id: NEXT_HARNESS_ID), headers: AUTH, as: :json
      assert_response :conflict
      post path, params: body.merge(input: "invalid=="), headers: AUTH, as: :json
      assert_response :bad_request
      assert @broker_requests.empty?
      reply 200, receipt("running", id: NEXT_HARNESS_ID).merge("pane_token" => PANE_TOKEN)
      post path, params: body, headers: AUTH, as: :json
      assert_response :bad_gateway
      assert_forwarded("GET", "#{BROKER_PATH}/#{HARNESS_ID}")
      reply 200, receipt("suspended")
      post path, params: body, headers: AUTH, as: :json
      assert_response :conflict
      assert_forwarded("GET", "#{BROKER_PATH}/#{HARNESS_ID}")

      frame = {"data" => "AQI", "offset" => 6, "closed" => false}
      UNIXServer.open(pane) do |server|
        [frame, frame.merge("offset" => 7), frame.merge("token" => PANE_TOKEN)].each do |response_frame|
          reply 200, receipt("running").merge("pane_token" => PANE_TOKEN)
          exchange = Thread.new do
            Timeout.timeout(5) do
              client = server.accept
              head = client.gets("\r\n\r\n")
              input = client.read(Integer(head[/content-length: (\d+)/i, 1]))
              payload = JSON.generate(response_frame)
              client.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{payload.bytesize}\r\nConnection: close\r\n\r\n#{payload}")
              [head, input]
            ensure
              client&.close
            end
          end
          post path, params: body, headers: AUTH, as: :json
          head, input = exchange.value
          assert_match(%r{POST /v1/harnesses/#{HARNESS_ID}/pane HTTP/1.1}, head)
          assert_includes head, "Bearer #{PANE_TOKEN}"
          refute_includes head, OPERATOR_TOKEN
          assert_equal body.except(:harness_id).stringify_keys, JSON.parse(input)
          assert_forwarded("GET", "#{BROKER_PATH}/#{HARNESS_ID}")
          if response_frame == frame
            assert_response :ok
            assert_equal frame, response.parsed_body
          else
            assert_response :bad_gateway
          end
          refute_includes response.body, PANE_TOKEN
        end
      end
    end
  end

  test "launches and inspects a harness-only session, persisting signed metadata but no credentials" do
    with_broker(unix: true) do
      token = sign_hosted
      reply 200, receipt("starting").merge("session_id" => "ignore", "model_id" => "ignore", "authorization" => "ignore")
      submit(token)
      assert_response :ok
      assert_equal metadata("starting"), response.parsed_body
      assert_forwarded("POST", BROKER_PATH, token)
      assert_empty SandboxOperation.all

      reply 200, receipt("running").merge("pane_token" => PANE_TOKEN)
      get "#{PATH}/#{SESSION_ID}", headers: AUTH
      assert_response :ok
      assert_equal metadata("running"), response.parsed_body
      assert_equal "no-store", response.headers["Cache-Control"]
      assert_forwarded("GET", "#{BROKER_PATH}/#{HARNESS_ID}")

      reply 200, receipt("starting")
      submit(token)
      assert_response :ok
      assert_equal metadata("running"), response.parsed_body
      assert_forwarded("POST", BROKER_PATH, token)

      reply 200, receipt("running", id: NEXT_HARNESS_ID)
      submit(token)
      assert_response :bad_gateway
      assert_forwarded("POST", BROKER_PATH, token)

      record = HostedPlacement.sole
      assert_equal ["operator", "test-broker", OPERATION_ID, Digest::SHA256.hexdigest(token)],
        record.values_at(:owner, :broker_id, :operation_id, :launch_digest)
      [token, PANE_TOKEN, OPERATOR_TOKEN, BROKER_TOKEN].each do |secret|
        refute_includes record.attributes.values, secret
        refute_includes response.body, secret
      end
    end
  end

  test "persists signed on-demand duration without assigning a sandbox and preserves it across replacements" do
    with_broker do
      claims = hosted_claims
      [nil, 0, 3601, 1.0, "60", true].each do |duration|
        submit(sign_hosted(claims.merge("workspace_seconds" => duration)))
        assert_response :forbidden
      end
      submit(sign_hosted(claims.merge("workspace_seconds" => 1, "sandbox_id" => SANDBOX_ID)))
      assert_response :forbidden
      assert_empty HostedPlacement.all
      assert @broker_requests.empty?

      token = sign_hosted(claims.merge("workspace_seconds" => 3600))
      reply 200, receipt("running")
      submit(token)
      assert_response :ok
      assert_equal metadata("running").merge("workspace_seconds" => 3600), response.parsed_body
      assert_forwarded("POST", BROKER_PATH, token)
      reply 200, receipt("suspended")
      get "#{PATH}/#{SESSION_ID}", headers: AUTH
      assert_response :ok
      assert_equal metadata("suspended").merge("workspace_seconds" => 3600), response.parsed_body
      assert_forwarded("GET", "#{BROKER_PATH}/#{HARNESS_ID}")

      wake = claims.merge("jti" => NEXT_OPERATION_ID, "resume_from" => HARNESS_ID)
      [wake, wake.merge("workspace_seconds" => 1), wake.merge("sandbox_id" => SANDBOX_ID)].each do |change|
        submit(sign_hosted(change))
        assert_response :forbidden
      end
      assert_equal 1, HostedPlacement.count
      assert @broker_requests.empty?

      replacement = sign_hosted(wake.merge("workspace_seconds" => 3600))
      reply 200, receipt("running", id: NEXT_HARNESS_ID)
      submit(replacement)
      assert_response :ok
      assert_forwarded("POST", BROKER_PATH, replacement)
      get PATH, headers: AUTH
      expected = metadata("running", id: NEXT_HARNESS_ID).merge("workspace_seconds" => 3600, "resume_from" => HARNESS_ID)
      assert_equal({"sessions" => [expected], "next_after" => nil}, response.parsed_body)
      assert_equal [3600, 3600], HostedPlacement.order(:id).pluck(:workspace_seconds)
      assert_empty SandboxOperation.all
      assert @broker_requests.empty?
    end
  end

  test "requires an existing confirmed scoped operator workspace for the signed session and uses broker harness metadata" do
    with_broker do
      claims = hosted_claims.merge("sandbox_id" => SANDBOX_ID, "harness" => "claude", "interface" => "stream-json", "model_id" => "claude-test")
      token = sign_hosted(claims)
      submit(token)
      assert_response :forbidden
      assert @broker_requests.empty?

      workspace = launch_claims.except("command").merge("workspace" => {"session_id" => SESSION_ID, "resume_from" => nil})
      workspace_token = sign(workspace)
      reply 200, {"sandbox_id" => SANDBOX_ID, "status" => "running"}
      post "/v1/sandboxes", params: {launch: workspace_token}, as: :json, headers: AUTH
      assert_response :ok
      assert_forwarded("POST", "/v1/sandboxes", workspace_token)

      stored = SandboxOperation.sole
      {owner: "other", broker_id: "other", project: "other", repository: "other/repo", compartment: "other",
       policy_revision: "other", session_id: nil, sandbox_id: nil}.each do |field, value|
        original = stored[field]
        stored.update!(field => value)
        submit(token)
        assert_response :forbidden
        stored.update!(field => original)
      end
      assert_empty HostedPlacement.all
      assert @broker_requests.empty?

      reply 200, receipt("running").merge("pane_token" => PANE_TOKEN)
      submit(token)
      assert_response :ok
      assert_equal metadata("running").merge(claims.slice("sandbox_id", "harness", "interface", "model_id")), response.parsed_body
      assert_forwarded("POST", BROKER_PATH, token)
      assert_equal 1, SandboxOperation.count
    end
  end

  test "rejects unsigned or mismatched placement authority and expired new launches" do
    with_broker do
      post PATH, params: {launch: sign_hosted}, headers: {"Authorization" => "Bearer #{BROKER_TOKEN}"}, as: :json
      assert_response :unauthorized
      assert_equal "Bearer", response.headers["WWW-Authenticate"]
      get "#{PATH}/#{SESSION_ID}"
      assert_response :unauthorized
      get PATH
      assert_response :unauthorized
      post "#{PATH}?extra=1", params: {launch: sign_hosted}, headers: AUTH, as: :json
      assert_response :bad_request
      post PATH, params: '{"launch":"a","launch":"b"}', headers: AUTH.merge("Content-Type" => "application/json")
      assert_response :bad_request

      travel_to Time.current do
        now = Time.now.to_i
        claims = hosted_claims(now)
        %w[aud project repository compartment policy_revision].each do |claim|
          submit(sign_hosted(claims.merge(claim => "other")))
          assert_response :forbidden
        end
        invalid = [claims.except("sandbox_id"), claims.merge("command" => "unused"), claims.merge("iat" => now + 1),
          claims.merge("iat" => now - 60, "exp" => now), claims.merge("iat" => now, "exp" => now + 301),
          claims.merge("lease_seconds" => 3601), claims.merge("lease_seconds" => 1.0), claims.merge("interface" => "stream-json"),
          claims.merge("model_id" => 1)]
        %w[jti session_id sandbox_id resume_from].each { |field| invalid << claims.merge(field => "A" * 32) }
        (invalid.map { |claim| sign_hosted(claim) } + [sign(claims), sign_hosted(claims, key: OpenSSL::PKey.generate_key("ED25519"))]).each do |token|
          submit(token)
          assert_response :forbidden
        end

        submit(sign_hosted(claims.merge("harness" => "other")))
        assert_response :unprocessable_entity
        assert_equal "unsupported_harness", response.parsed_body["error"]
      end
      assert_empty HostedPlacement.all
      assert @broker_requests.empty?
    end
  end

  test "recovers an unconfirmed operation after the authorization deadline only for the original scope and owner" do
    with_broker do
      token = sign_hosted
      reply nil
      reply 200, {"revoked" => true}
      submit(token)
      assert_response :bad_gateway
      assert_forwarded("POST", BROKER_PATH, token)
      assert_equal ["POST", "/v1/sessions/#{SESSION_ID}/revoke"], @broker_requests.pop(true).first(2)
      assert_nil HostedPlacement.sole.harness_id
      get PATH, headers: AUTH
      assert_equal({"sessions" => [], "next_after" => nil}, response.parsed_body)
      get "#{PATH}/#{SESSION_ID}", headers: AUTH
      assert_response :not_found
      assert @broker_requests.empty?

      ActiveRecord::Base.connection_pool.disconnect!
      reset!
      travel 61.seconds do
        record = HostedPlacement.sole
        {owner: "other", project: "other"}.each do |field, value|
          original = record[field]
          record.update!(field => value)
          submit(token)
          assert_response :forbidden
          record.update!(field => original)
        end
        submit(sign_hosted(hosted_claims.merge("interface" => "tui")))
        assert_response :conflict
        assert @broker_requests.empty?

        reply 200, receipt("expired")
        submit(token)
        assert_response :ok
        assert_equal metadata("expired"), response.parsed_body
        assert_forwarded("POST", BROKER_PATH, token)
      end
      assert_equal 1, HostedPlacement.count
    end
  end

  test "binds suspend to the latest confirmed target and preserves status and session lineage across wake" do
    with_broker do
      initial = sign_hosted
      reply 200, receipt("running").merge("pane_token" => PANE_TOKEN)
      submit(initial)
      assert_response :ok
      assert_forwarded("POST", BROKER_PATH, initial)

      stop = sign_suspend
      post "#{PATH}/#{SESSION_ID}/suspend", params: {launch: stop}, as: :json
      assert_response :unauthorized
      claims = suspend_claims
      %w[aud project repository compartment policy_revision session_id sub].each do |field|
        suspend(sign_suspend(claims.merge(field => NEXT_HARNESS_ID)))
        assert_response :forbidden
      end
      [initial, sign_suspend(claims.merge("jti" => OPERATION_ID)), sign_suspend(claims.merge("exp" => claims["iat"] + 61)),
       sign_suspend(claims, key: OpenSSL::PKey.generate_key("ED25519"))].each do |token|
        suspend(token)
        assert_response :forbidden
      end
      travel 59.seconds do
        suspend(stop)
        assert_response :forbidden
      end
      assert @broker_requests.empty?

      client = open_session
      pending = Thread.new { client.post("#{PATH}/#{SESSION_ID}/suspend", params: {launch: stop}, headers: AUTH, as: :json) }
      request = Timeout.timeout(5) { @broker_requests.pop }
      pending_status = HostedPlacement.uncached { HostedPlacement.sole.status }
      reply 200, receipt("suspended", id: NEXT_HARNESS_ID)
      pending.value
      assert_equal 502, client.response.status
      assert_forwarded("POST", "#{BROKER_PATH}/#{HARNESS_ID}/suspend", stop, request: request)
      assert_equal "stopping", pending_status
      assert_equal "running", HostedPlacement.sole.status

      reply 200, receipt("stopping")
      suspend(stop)
      assert_response :ok
      assert_equal metadata("stopping"), response.parsed_body
      assert_forwarded("POST", "#{BROKER_PATH}/#{HARNESS_ID}/suspend", stop)
      reply 200, receipt("running")
      get "#{PATH}/#{SESSION_ID}", headers: AUTH
      assert_equal metadata("stopping"), response.parsed_body
      assert_forwarded("GET", "#{BROKER_PATH}/#{HARNESS_ID}")

      wake_claims = hosted_claims.merge("jti" => NEXT_OPERATION_ID, "resume_from" => HARNESS_ID, "interface" => "tui")
      wake = sign_hosted(wake_claims)
      submit(wake)
      assert_response :conflict
      assert @broker_requests.empty?

      reply 200, receipt("suspended")
      get "#{PATH}/#{SESSION_ID}", headers: AUTH
      assert_equal metadata("suspended"), response.parsed_body
      assert_forwarded("GET", "#{BROKER_PATH}/#{HARNESS_ID}")
      [wake_claims.merge("model_id" => "local/other"), wake_claims.merge("harness" => "claude"),
       wake_claims.merge("sandbox_id" => SANDBOX_ID), wake_claims.merge("workspace_seconds" => 1)].each do |updated|
        submit(sign_hosted(updated))
        assert_response :forbidden
      end

      reply 200, receipt("running")
      submit(wake)
      assert_response :bad_gateway
      assert_forwarded("POST", BROKER_PATH, wake)
      reply 200, receipt("running", id: NEXT_HARNESS_ID).merge("pane_token" => PANE_TOKEN)
      submit(wake)
      assert_response :ok
      latest = metadata("running", id: NEXT_HARNESS_ID).merge("resume_from" => HARNESS_ID, "interface" => "tui")
      assert_equal latest, response.parsed_body
      assert_forwarded("POST", BROKER_PATH, wake)

      suspend(stop)
      assert_response :forbidden
      submit(initial)
      assert_response :conflict
      assert @broker_requests.empty?
      get PATH, headers: AUTH
      assert_equal({"sessions" => [latest], "next_after" => nil}, response.parsed_body)
      assert_equal "suspended", HostedPlacement.find_by!(harness_id: HARNESS_ID).status
    ensure
      pending&.kill
      pending&.join
    end
  end

  test "does not apply a delayed inspect reply to a superseded placement" do
    with_broker do
      reply 200, receipt("suspended")
      submit(sign_hosted)
      assert_response :ok
      @broker_requests.pop(true)
      previous = HostedPlacement.sole
      client = open_session
      inspect = Thread.new { client.get("#{PATH}/#{SESSION_ID}", headers: AUTH) }
      request = Timeout.timeout(5) { @broker_requests.pop }
      assert_equal ["GET", "#{BROKER_PATH}/#{HARNESS_ID}"], request.first(2)

      wake = HostedLaunch.new(sign_hosted(hosted_claims.merge("jti" => NEXT_OPERATION_ID, "resume_from" => HARNESS_ID)),
        Rails.application.config.x.dispatcher)
      replacement = HostedPlacement.reserve!(wake, previous.slice(*HostedPlacement::SCOPE_FIELDS))
      replacement.record_result!(receipt("running", id: NEXT_HARNESS_ID))
      reply 200, receipt("running")
      inspect.value
      assert_equal 409, client.response.status
      assert_equal({"error" => "operation_conflict"}, client.response.parsed_body)
      assert_equal "suspended", previous.reload.status
      assert_equal "running", replacement.reload.status
    ensure
      inspect&.kill
      inspect&.join
    end
  end

  test "paginates confirmed current session metadata by a stable cursor within the owner scope" do
    with_broker do
      defaults = Rails.application.config.x.dispatcher.launch_bindings.except("aud").merge(
        owner: "operator", broker_id: "test-broker", launch_digest: "digest", status: "expired", harness: "pi", interface: "rpc", model_id: "local/model"
      )
      rows = 105.times.map do |number|
        id = "%032x" % (number + 1)
        defaults.merge(operation_id: id, session_id: id, harness_id: id)
      end
      rows[0][:owner] = "other"
      rows[1][:broker_id] = "other"
      rows[2]["project"] = "other"
      rows[3][:harness_id] = nil
      ids = HostedPlacement.insert_all!(rows, returning: [:id]).rows.flatten
      next_cursor = ids[-2]
      get "#{PATH}?after=0", headers: AUTH
      assert_response :ok
      page = response.parsed_body
      assert_equal rows[4, 100].map { |row| row[:session_id] }, page.fetch("sessions").pluck("session_id")
      assert_equal next_cursor, page.fetch("next_after")

      root = HostedPlacement.find(ids[4])
      HostedPlacement.create!(defaults.merge(operation_id: NEXT_OPERATION_ID, session_id: root.session_id,
        harness_id: NEXT_HARNESS_ID, resume_from: root.harness_id, status: "running"))
      get "#{PATH}?after=#{next_cursor}", headers: AUTH
      assert_equal [rows.last[:session_id]], response.parsed_body.fetch("sessions").pluck("session_id")
      assert_nil response.parsed_body.fetch("next_after")
      get PATH, headers: AUTH
      assert_equal NEXT_HARNESS_ID, response.parsed_body.fetch("sessions").first.fetch("harness_id")
      get "#{PATH}/#{rows.first[:session_id]}", headers: AUTH
      assert_response :not_found
      suspend(sign_suspend, session_id: rows.first[:session_id])
      assert_response :not_found
      get "#{PATH}?after=#{2**64}", headers: AUTH
      assert_equal({"sessions" => [], "next_after" => nil}, response.parsed_body)
      %w[-1 1.5 invalid].each do |cursor|
        get "#{PATH}?after=#{cursor}", headers: AUTH
        assert_response :bad_request
      end
      assert @broker_requests.empty?
    end
  end

  test "refuses malformed and wrong-target broker receipts and does not expose broker error details" do
    with_broker do
      token = sign_hosted
      [receipt("reserved"), receipt("running", id: "B" * 32), {"status" => "running"},
       '{"harness_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","status":"running","status":"exited"}'].each do |invalid|
        reply 200, invalid
        reply 200, {"revoked" => true}
        submit(token)
        assert_response :bad_gateway
        assert_nil HostedPlacement.sole.harness_id
        assert_forwarded("POST", BROKER_PATH, token)
        assert_equal ["POST", "/v1/sessions/#{SESSION_ID}/revoke"], @broker_requests.pop(true).first(2)
      end
      reply 409, {"error" => "capacity_exhausted", "pane_token" => PANE_TOKEN}
      reply 200, {"revoked" => true}
      submit(token)
      assert_response :conflict
      assert_equal({"error" => "capacity_exhausted"}, response.parsed_body)
      assert_forwarded("POST", BROKER_PATH, token)
      assert_equal ["POST", "/v1/sessions/#{SESSION_ID}/revoke"], @broker_requests.pop(true).first(2)

      fresh = sign_hosted(hosted_claims.merge("jti" => NEXT_OPERATION_ID))
      reply 200, receipt("running")
      submit(fresh)
      assert_response :ok
      assert_forwarded("POST", BROKER_PATH, fresh)
      submit(token)
      assert_response :conflict
      assert @broker_requests.empty?

      reply 200, receipt("expired", id: NEXT_HARNESS_ID)
      get "#{PATH}/#{SESSION_ID}", headers: AUTH
      assert_response :bad_gateway
      assert_forwarded("GET", "#{BROKER_PATH}/#{HARNESS_ID}")
      assert_equal "running", HostedPlacement.confirmed.sole.status
    end
  end

  test "SWARM2-001: GET /v1/sessions reconciles transitional starting/stopping placements with broker to match inspect" do
    with_broker do
      reply 200, receipt("starting")
      submit(sign_hosted)
      assert_response :ok
      assert_equal "starting", response.parsed_body.fetch("status")
      @broker_requests.clear

      reply 200, receipt("running")
      get PATH, headers: AUTH
      assert_response :ok
      listed = response.parsed_body.fetch("sessions").sole
      assert_equal "running", listed.fetch("status")
      assert_equal "running", HostedPlacement.confirmed.sole.status
      assert_forwarded("GET", "#{BROKER_PATH}/#{HARNESS_ID}")

      get PATH, headers: AUTH
      assert_response :ok
      assert_equal "running", response.parsed_body.fetch("sessions").sole.fetch("status")
      assert @broker_requests.empty?

      reply 200, receipt("stopping")
      suspend(sign_suspend)
      assert_response :ok
      assert_equal "stopping", response.parsed_body.fetch("status")
      @broker_requests.clear

      reply 200, receipt("suspended")
      get PATH, headers: AUTH
      assert_response :ok
      assert_equal "suspended", response.parsed_body.fetch("sessions").sole.fetch("status")
      assert_equal "suspended", HostedPlacement.confirmed.sole.status
      assert_forwarded("GET", "#{BROKER_PATH}/#{HARNESS_ID}")
    end
  end

  test "POST /v1/sessions/:id/suspend is idempotent for already stopped or suspended sessions" do
    with_broker do
      reply 200, receipt("running")
      submit(sign_hosted)
      assert_response :ok
      @broker_requests.pop(true)

      reply 200, receipt("suspended")
      suspend(sign_suspend)
      assert_response :ok
      assert_equal "suspended", response.parsed_body.fetch("status")
      @broker_requests.pop(true)

      suspend(sign_suspend)
      assert_response :ok
      assert_equal "suspended", response.parsed_body.fetch("status")
      assert @broker_requests.empty?

      HostedPlacement.confirmed.sole.update!(status: "exited")
      suspend(sign_suspend)
      assert_response :ok
      assert_equal "exited", response.parsed_body.fetch("status")
      assert @broker_requests.empty?

      HostedPlacement.confirmed.sole.archive!(reason: "operator_archive")
      suspend(sign_suspend)
      assert_response :ok
      assert_equal "archived", response.parsed_body.fetch("status")
      assert @broker_requests.empty?

      suspend(sign_suspend(suspend_claims.merge("sub" => NEXT_HARNESS_ID)))
      assert_response :forbidden
    end
  end

  test "GET /v1/sessions populates sandbox_id from on-demand workspace SandboxOperation (SWARM4-009)" do
    with_broker do
      token = sign_hosted(hosted_claims.merge("workspace_seconds" => 3600))
      reply 200, receipt("running")
      submit(token)
      assert_response :ok
      assert_nil response.parsed_body.fetch("sandbox_id")

      placement = HostedPlacement.confirmed.sole
      placement.record_workspace_demand!(
        {"operation_id" => NEXT_OPERATION_ID, "sandbox_id" => SANDBOX_ID, "status" => "running", "resume_from" => nil},
        placement.slice(*HostedPlacement::SCOPE_FIELDS)
      )

      get PATH, headers: AUTH
      assert_response :ok
      listed = response.parsed_body.fetch("sessions").sole
      assert_equal SANDBOX_ID, listed.fetch("sandbox_id")
    end
  end

  test "reconciles stale running sessions against Broker on GET /v1/sessions" do
    with_broker do
      reply 200, receipt("running")
      submit(sign_hosted)
      assert_response :ok
      @broker_requests.pop(true)
      HostedPlacement.sole.update_columns(updated_at: 2.minutes.ago)

      reply 200, receipt("expired")
      get PATH, headers: AUTH
      assert_response :ok
      assert_equal "expired", response.parsed_body.fetch("sessions").sole.fetch("status")
      assert_equal "expired", HostedPlacement.sole.status
      assert_forwarded("GET", "#{BROKER_PATH}/#{HARNESS_ID}")
    end
  end

  test "marks stale running sessions expired when Broker returns 404 unknown_harness on GET /v1/sessions" do
    with_broker do
      reply 200, receipt("running")
      submit(sign_hosted)
      assert_response :ok
      @broker_requests.pop(true)
      HostedPlacement.sole.update_columns(updated_at: 2.minutes.ago)

      reply 404, {"error" => "unknown_harness"}
      get PATH, headers: AUTH
      assert_response :ok
      assert_equal "expired", response.parsed_body.fetch("sessions").sole.fetch("status")
      assert_equal "expired", HostedPlacement.sole.status
    end
  end

  private

  def hosted_claims(now = Time.now.to_i)
    launch_claims(now).except("command", "cpus", "memory_mib").merge("session_id" => SESSION_ID, "harness" => "pi", "interface" => "rpc",
      "model_id" => "local/model", "resume_from" => nil, "sandbox_id" => nil)
  end

  def sign_hosted(claims = hosted_claims, key: SIGNING_KEY)
    sign(claims, header: {alg: "EdDSA", typ: "ap-host+jwt"}, key: key)
  end

  def suspend_claims(now = Time.now.to_i)
    hosted_claims(now).slice("aud", "compartment", "policy_revision", "project", "repository", "session_id").merge(
      "sub" => HARNESS_ID, "iat" => now - 1, "exp" => now + 59)
  end

  def sign_suspend(claims = suspend_claims, key: SIGNING_KEY)
    sign(claims, header: {alg: "EdDSA", typ: "ap-host-suspend+jwt"}, key: key)
  end

  def submit(token)
    post PATH, params: {launch: token}, headers: AUTH, as: :json
  end

  def suspend(token, session_id: SESSION_ID)
    post "#{PATH}/#{session_id}/suspend", params: {launch: token}, headers: AUTH, as: :json
  end

  def receipt(status, id: HARNESS_ID)
    {"harness_id" => id, "status" => status}
  end

  def metadata(status, id: HARNESS_ID)
    receipt(status, id: id).merge(
      hosted_claims.slice("session_id", "harness", "interface", "model_id", "sandbox_id", "resume_from"),
      "project" => "test-project",
      "compartment" => "test-compartment",
      "repositories" => ["owner/repo"],
      "harness_host" => "hosted",
      "harness_surface" => "hosted",
      "sandbox_runtime" => "firecracker",
      "compute_surface" => "nomad",
      "started_by_type" => "operator",
      "started_by_id" => "operator",
      "started_by_client" => nil,
      "usage" => {
        "input_tokens" => 0,
        "output_tokens" => 0,
        "cache_read_tokens" => 0,
        "total_tokens" => 0,
        "request_count" => 0,
        "cost_usd_micros" => 0,
        "cost_usd" => 0.0
      },
      "cost_usd" => 0.0
    )
  end

  def assert_forwarded(method, path, token = nil, request: @broker_requests.pop(true))
    actual_method, actual_path, headers, body = request
    assert_equal [method, path], [actual_method, actual_path]
    assert_equal "Bearer #{BROKER_TOKEN}", headers.fetch("authorization")
    assert_equal({"launch" => token}, JSON.parse(body)) if token
  end
end
