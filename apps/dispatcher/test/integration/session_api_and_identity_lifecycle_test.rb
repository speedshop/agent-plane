require "test_helper"
require "socket"

class SessionApiAndIdentityLifecycleTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  HOOK_TOKEN = "state-hook-secret-token-for-integration-tests".freeze
  HOOK_AUTH = {"Authorization" => "Bearer #{HOOK_TOKEN}"}.freeze
  NOTIFY_TOKEN = "notify-webhook-token-for-integration-tests".freeze
  BROKER_ID = "test-broker".freeze
  PROJECT = "test-project".freeze
  COMPARTMENT = "test-compartment".freeze
  REPOSITORY = "owner/repo".freeze
  POLICY_REVISION = "test-revision".freeze
  SESSION_ID = "a9" * 16
  HARNESS_ID = "b9" * 16
  SANDBOX_ID = "c9" * 16

  ENV_KEYS = %w[
    DISPATCHER_PROVISIONER_URL
    DISPATCHER_PROVISIONER_TOKEN
    DISPATCHER_STATE_HOOK_TOKEN
    DISPATCHER_NOTIFY_URL
    DISPATCHER_NOTIFY_TOKEN
    DISPATCHER_NOTIFY_STATES
  ].freeze

  setup do
    @prev_env = ENV_KEYS.each_with_object({}) { |k, acc| acc[k] = ENV[k] }
    ENV_KEYS.each { |k| ENV.delete(k) }
    cleanup_records!
  end

  teardown do
    cleanup_records!
    @prev_env.each do |k, v|
      v.nil? ? ENV.delete(k) : ENV[k] = v
    end
  end

  # 1. DISP-SESSION-API: Project snapshot trigger & attach handle
  test "triggers project snapshots via /v1/projects/:id/snapshots and /v1/snapshots and returns attach handle" do
    with_http_sink do |prov_url, prov_requests|
      ENV["DISPATCHER_PROVISIONER_URL"] = prov_url
      ENV["DISPATCHER_PROVISIONER_TOKEN"] = "prov-token-snapshot-test"

      with_broker do
        # Unauthenticated snapshot trigger is rejected
        post "/v1/projects/#{PROJECT}/snapshots", params: {reason: "nightly"}, as: :json
        assert_response :unauthorized

        # Unknown project is rejected with 404
        post "/v1/projects/nonexistent-project/snapshots", params: {reason: "nightly"}, headers: AUTH, as: :json
        assert_response :not_found
        assert_equal({"error" => "unknown_project"}, response.parsed_body)

        # Operator triggers project snapshot via /v1/projects/:project/snapshots
        post "/v1/projects/#{PROJECT}/snapshots",
          params: {reason: "nightly_refresh", branch: "main"},
          headers: AUTH,
          as: :json
        assert_response :accepted
        snap1 = response.parsed_body
        assert_equal PROJECT, snap1["project"]
        assert_equal COMPARTMENT, snap1["compartment"]
        assert_equal "nightly_refresh", snap1["reason"]
        assert_equal "main", snap1["branch"]
        assert_equal true, snap1["provisioner_notified"]
        assert_match(/\A[0-9a-f]{32}\z/, snap1["snapshot_request_id"])
        assert SandboxOperation.find_by!(sandbox_id: snap1["sandbox_id"]).snapshot_build?

        assert prov_requests.any? { |r| r[:request_line].include?("POST /v1/projects/#{PROJECT}/snapshots") }

        # Operator triggers snapshot via /v1/snapshots with project in body
        post "/v1/snapshots",
          params: {project: PROJECT, reason: "manual_trigger"},
          headers: AUTH,
          as: :json
        assert_response :accepted
        assert_equal PROJECT, response.parsed_body["project"]

        # Attach handle returned from POST /v1/sessions/:id/clients/attach
        create_running_session
        post "/v1/sessions/#{SESSION_ID}/clients/attach", headers: AUTH
        assert_response :ok
        attach_body = response.parsed_body
        assert_equal SESSION_ID, attach_body.dig("attach_handle", "session_id")
        assert_equal HARNESS_ID, attach_body.dig("attach_handle", "harness_id")
        assert_equal "/v1/sessions/#{SESSION_ID}/pane", attach_body.dig("attach_handle", "pane_path")
      end
    end
  end

  # 2. DISP-IDENTITY-LIFECYCLE: Additional sandboxes, narrower grants, grant escalation refusal, and full session teardown
  test "opens additional sandbox identities with narrower grants, rejects escalation, and closes all sandbox identities on session end" do
    with_broker do
      create_running_session

      # Reject grant escalation beyond template sandbox grants
      post "/v1/sessions/#{SESSION_ID}/sandboxes",
        params: {grants: %w[workspace:read admin:root]},
        headers: AUTH,
        as: :json
      assert_response :forbidden
      assert_equal "grant_escalation_forbidden", response.parsed_body["error"]

      # Open additional sandbox #1 with narrower subset of sandbox grants
      post "/v1/sessions/#{SESSION_ID}/sandboxes",
        params: {grants: %w[workspace:read], reason: "readonly_test_runner"},
        headers: AUTH,
        as: :json
      assert_response :created
      sbx1 = response.parsed_body
      assert_equal "additional", sbx1["role"]
      assert_equal "open", sbx1["identity_state"]
      assert_equal %w[workspace:read], sbx1["sandbox_grants"]
      assert_not_equal SANDBOX_ID, sbx1["sandbox_id"]

      # Open additional sandbox #2 with default template grants
      post "/v1/sessions/#{SESSION_ID}/sandboxes",
        params: {reason: "build_worker"},
        headers: AUTH,
        as: :json
      assert_response :created
      sbx2 = response.parsed_body
      assert_not_equal sbx1["sandbox_id"], sbx2["sandbox_id"]

      # List session sandboxes shows both additional sandboxes
      get "/v1/sessions/#{SESSION_ID}/sandboxes", headers: AUTH
      assert_response :ok
      listed_ids = response.parsed_body.fetch("sandboxes").map { |s| s["sandbox_id"] }
      assert_includes listed_ids, sbx1["sandbox_id"]
      assert_includes listed_ids, sbx2["sandbox_id"]

      # Suspend additional sandbox #1 closes only its identity via Broker
      reply 200, {"sandbox_id" => sbx1["sandbox_id"], "revoked" => 1}
      post "/v1/sessions/#{SESSION_ID}/sandboxes/#{sbx1["sandbox_id"]}/suspend",
        params: {reason: "idle"},
        headers: AUTH,
        as: :json
      assert_response :ok
      assert_equal "suspended", response.parsed_body["status"]
      assert_equal "closed", response.parsed_body["identity_state"]
      assert response.parsed_body["identity_closed_at"].present?
      assert_equal ["POST", "/v1/stand_ins/#{sbx1["sandbox_id"]}/revoke"], @broker_requests.pop(true).first(2)

      # Sandbox #2 is still open
      assert_equal "open", SandboxOperation.find_by!(sandbox_id: sbx2["sandbox_id"]).identity_state

      # Ending the session closes session identity AND remaining open additional sandbox #2
      reply 200, {"session_id" => SESSION_ID, "status" => "revoked", "cancelled_sandbox_ids" => [SANDBOX_ID]}
      reply 200, {"sandbox_id" => sbx2["sandbox_id"], "revoked" => 1}
      delete "/v1/sessions/#{SESSION_ID}", headers: AUTH
      assert_response :ok
      ended = response.parsed_body
      assert_equal true, ended["ended"]
      assert_equal true, ended["closure_confirmed"]
      assert_includes ended["closed_sandbox_ids"], SANDBOX_ID
      assert_includes ended["closed_sandbox_ids"], sbx2["sandbox_id"]

      assert_equal ["POST", "/v1/sessions/#{SESSION_ID}/revoke"], @broker_requests.pop(true).first(2)
      assert_equal ["POST", "/v1/stand_ins/#{sbx2["sandbox_id"]}/revoke"], @broker_requests.pop(true).first(2)

      # All sandbox operations for the session are marked closed
      SandboxOperation.where(session_id: SESSION_ID).each do |op|
        assert_equal "closed", op.identity_state
        assert op.identity_closed_at.present?
      end
    end
  end

  # 3. DISP-IDENTITY-LIFECYCLE: Strict closure confirmation before wake/replacement
  test "refuses to open a new sandbox or harness identity on wake until broker confirms old identity is closed" do
    with_broker do
      placement = create_running_session
      # Mark sandbox suspended WITHOUT closure confirmation recorded yet
      placement.update!(sandbox_state: "suspended", sandbox_suspended_at: Time.current, sandbox_identity_closed_at: nil)

      # Broker fails to confirm old sandbox closure -> dispatcher MUST refuse wake (502) and keep sandbox suspended
      reply 502, {"error" => "broker_unavailable"}
      post "/v1/sessions/#{SESSION_ID}/sandbox/wake", headers: AUTH, as: :json
      assert_response :bad_gateway
      assert_equal "broker_unconfirmed", response.parsed_body["error"]
      assert_equal ["POST", "/v1/stand_ins/#{SANDBOX_ID}/revoke"], @broker_requests.pop(true).first(2)
      assert_equal "suspended", placement.reload.sandbox_state

      # Once broker confirms closure -> wake succeeds and opens fresh endpoint
      reply 200, {"sandbox_id" => SANDBOX_ID, "revoked" => 1}
      post "/v1/sessions/#{SESSION_ID}/sandbox/wake", headers: AUTH, as: :json
      assert_response :ok
      assert_equal "running", response.parsed_body["sandbox_state"]
      assert_equal ["POST", "/v1/stand_ins/#{SANDBOX_ID}/revoke"], @broker_requests.pop(true).first(2)

      # Same strict closure check for harness wake: mark harness suspended without identity_closed_at
      placement.update!(status: "suspended", harness_state: "suspended", harness_suspended_at: Time.current, identity_closed_at: nil)

      reply 502, {"error" => "broker_unavailable"}
      post "/v1/sessions/#{SESSION_ID}/clients/attach", headers: AUTH, as: :json
      assert_response :bad_gateway
      assert_equal "broker_unconfirmed", response.parsed_body["error"]
      assert_equal ["POST", "/v1/sessions/#{SESSION_ID}/revoke"], @broker_requests.pop(true).first(2)
      assert_equal 1, HostedPlacement.where(session_id: SESSION_ID).count

      # Once broker confirms old session identity is closed -> harness wakes with new broker-issued identity
      SandboxOperation.create!(
        owner: "operator",
        broker_id: BROKER_ID,
        project: PROJECT,
        compartment: COMPARTMENT,
        policy_revision: POLICY_REVISION,
        repository: REPOSITORY,
        session_id: SESSION_ID,
        sandbox_id: SANDBOX_ID,
        operation_id: SecureRandom.hex(16),
        launch_digest: "sbx-#{SecureRandom.hex(8)}",
        status: "running"
      )
      next_harness_id = "d9" * 16
      wake_token = sign(
        launch_claims.except("command", "cpus", "memory_mib").merge(
          "jti" => SecureRandom.hex(16),
          "session_id" => SESSION_ID,
          "harness" => placement.harness,
          "interface" => placement.interface,
          "model_id" => placement.model_id,
          "resume_from" => HARNESS_ID,
          "sandbox_id" => SANDBOX_ID
        ),
        header: {alg: "EdDSA", typ: "ap-host+jwt"}
      )
      reply 200, {"session_id" => SESSION_ID, "status" => "revoked"}
      reply 200, {"harness_id" => next_harness_id, "status" => "running"}
      post "/v1/sessions/#{SESSION_ID}/clients/attach", params: {resume_launch: wake_token}, headers: AUTH, as: :json
      assert_response :ok
      assert_equal true, response.parsed_body["harness_woken"]
      assert_equal next_harness_id, response.parsed_body["harness_id"]
      assert_equal ["POST", "/v1/sessions/#{SESSION_ID}/revoke"], @broker_requests.pop(true).first(2)
      assert_equal ["POST", "/v1/harnesses"], @broker_requests.pop(true).first(2)
    end
  end

  # 4. LIFECYCLE-STATE-HOOK-UPDATES: State hook ingestion, SSE client updates, and notification dispatch
  test "ingests state hooks, streams state_change updates to SSE clients, and dispatches notifications without crashing when unreachable" do
    with_http_sink do |notify_url, notify_requests|
      ENV["DISPATCHER_STATE_HOOK_TOKEN"] = HOOK_TOKEN
      ENV["DISPATCHER_NOTIFY_URL"] = notify_url
      ENV["DISPATCHER_NOTIFY_TOKEN"] = NOTIFY_TOKEN
      ENV["DISPATCHER_NOTIFY_STATES"] = "needs_approval,failed,finished"

      with_broker do
        create_running_session

        # Submit an invocation so state hooks can transition it
        post "/v1/sessions/#{SESSION_ID}/invocations",
          params: {prompt: "deploy release"},
          headers: AUTH,
          as: :json
        assert_response :created
        invocation_id = response.parsed_body.fetch("invocation_id")

        # Unauthenticated hook request is rejected
        post "/v1/sessions/#{SESSION_ID}/state_hooks",
          params: {invocation_id: invocation_id, state: "needs_approval"},
          as: :json
        assert_response :unauthorized

        # State hook authenticated with dedicated hook token reports needs_approval
        post "/v1/sessions/#{SESSION_ID}/state_hooks",
          params: {
            invocation_id: invocation_id,
            state: "needs_approval",
            reason: "requires git push grant",
            harness: "claude",
            summary: "Waiting for operator approval to push tag"
          },
          headers: HOOK_AUTH,
          as: :json
        assert_response :created
        hook_body = response.parsed_body
        assert_equal "needs_approval", hook_body.dig("state", "state")
        assert_equal "state_change", hook_body.dig("event", "type")
        assert_equal true, hook_body.dig("notification", "dispatched")

        # Invocation status was synced to needs_approval
        assert_equal "needs_approval", SessionInvocation.find_by!(invocation_id: invocation_id).status

        # Subscribed SSE client receives the state_change event immediately
        get "/v1/sessions/#{SESSION_ID}/events",
          headers: AUTH.merge("Accept" => "text/event-stream")
        assert_response :ok
        assert_includes response.content_type, "text/event-stream"
        assert_includes response.body, "event: state_change"
        assert_includes response.body, "needs_approval"
        assert_includes response.body, "Waiting for operator approval to push tag"

        # Notification target received HTTP POST with ntfy-compatible headers and JSON payload
        assert_equal 1, notify_requests.size
        req = notify_requests.first
        assert_equal "Bearer #{NOTIFY_TOKEN}", req[:headers]["authorization"]
        assert_equal "Agent Plane: needs_approval (#{PROJECT})", req[:headers]["title"]
        assert_equal "high", req[:headers]["priority"]
        assert_equal "warning,agent-plane", req[:headers]["tags"]
        payload = JSON.parse(req[:body])
        assert_equal SESSION_ID, payload["session_id"]
        assert_equal invocation_id, payload["invocation_id"]
        assert_equal "needs_approval", payload["state"]
        assert_equal "claude", payload["harness"]

        # State not in DISPATCHER_NOTIFY_STATES ("running") does not trigger notification
        post "/v1/sessions/#{SESSION_ID}/state_hooks",
          params: {invocation_id: invocation_id, state: "running", reason: "approved"},
          headers: AUTH,
          as: :json
        assert_response :created
        assert_equal true, response.parsed_body.dig("notification", "skipped")
        assert_equal 1, notify_requests.size

        # Unreachable notification target does NOT block or crash state hook ingestion
        ENV["DISPATCHER_NOTIFY_URL"] = "http://127.0.0.1:1/unreachable"
        post "/v1/sessions/#{SESSION_ID}/state_hooks",
          params: {invocation_id: invocation_id, state: "finished", summary: "Release deployed"},
          headers: HOOK_AUTH,
          as: :json
        assert_response :created
        assert_equal false, response.parsed_body.dig("notification", "dispatched")
        assert_equal "finished", SessionInvocation.find_by!(invocation_id: invocation_id).status
      end
    end
  end

  private

  def cleanup_records!
    [
      SessionEvent,
      SessionInvocation,
      SessionTranscript,
      TranscriptEntry,
      SessionState,
      SessionUsage,
      HostedPlacement,
      SandboxOperation
    ].each(&:delete_all)
  end

  def create_running_session
    HostedPlacement.create!(
      owner: "operator",
      broker_id: BROKER_ID,
      project: PROJECT,
      compartment: COMPARTMENT,
      policy_revision: POLICY_REVISION,
      repository: REPOSITORY,
      session_id: SESSION_ID,
      harness: "claude",
      interface: "stream-json",
      model_id: "claude-sonnet-4-6",
      sandbox_id: SANDBOX_ID,
      sandbox_endpoint_id: "sbx-ep-orig-99",
      sandbox_state: "running",
      harness_state: "running",
      last_sandbox_activity_at: Time.current,
      last_harness_activity_at: Time.current,
      operation_id: SecureRandom.hex(16),
      launch_digest: "launch-#{SecureRandom.hex(8)}",
      harness_id: HARNESS_ID,
      status: "running"
    )
  end

  def with_http_sink
    requests = []
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    thread = Thread.new do
      loop do
        client = server.accept
        begin
          request_line = client.gets
          next unless request_line

          headers = {}
          while (line = client.gets) && line != "\r\n"
            key, value = line.split(":", 2)
            headers[key.downcase] = value.strip if key && value
          end
          length = headers["content-length"].to_i
          raw_body = (length > 0) ? client.read(length) : ""
          requests << {request_line: request_line.strip, headers: headers, body: raw_body}

          reply_body = JSON.generate({"status" => "queued"})
          client.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{reply_body.bytesize}\r\nConnection: close\r\n\r\n#{reply_body}")
        ensure
          client.close
        end
      end
    rescue IOError, Errno::EBADF
      nil
    end

    yield "http://127.0.0.1:#{port}", requests
  ensure
    server&.close unless server&.closed?
    thread&.join(2)
  end
end
