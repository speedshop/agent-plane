require "test_helper"

class AccessRequestStateSyncTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  HOOK_TOKEN = "state-hook-secret-token-access-req-test".freeze
  HOOK_AUTH = {"Authorization" => "Bearer #{HOOK_TOKEN}"}.freeze
  SESSION_ID = "d1" * 16
  HARNESS_ID = "e1" * 16
  SANDBOX_ID = "f1" * 16

  setup do
    @prev_hook = ENV["DISPATCHER_STATE_HOOK_TOKEN"]
    ENV["DISPATCHER_STATE_HOOK_TOKEN"] = HOOK_TOKEN
    cleanup!
  end

  teardown do
    cleanup!
    @prev_hook.nil? ? ENV.delete("DISPATCHER_STATE_HOOK_TOKEN") : ENV["DISPATCHER_STATE_HOOK_TOKEN"] = @prev_hook
  end

  test "syncs broker access-request state, transitions invocation to needs_approval with approval_url, and resolves cleanly" do
    with_broker do
      placement = HostedPlacement.create!(
        owner: DispatcherConfiguration::OPERATOR_OWNER,
        broker_id: "test-broker",
        session_id: SESSION_ID,
        harness_id: HARNESS_ID,
        sandbox_id: SANDBOX_ID,
        project: "test-project",
        compartment: "test-compartment",
        repository: "owner/repo",
        policy_revision: "test-revision",
        harness: "claude",
        interface: "gui",
        model_id: "claude-sonnet-4-5",
        operation_id: "a1" * 16,
        launch_digest: "digest-#{SecureRandom.hex(6)}",
        status: "running"
      )

      post "/v1/sessions/#{SESSION_ID}/invocations",
        params: {prompt: "Merge PR #42 after operator approval"},
        headers: AUTH,
        as: :json
      assert_response :created
      invocation_id = response.parsed_body.fetch("invocation_id")
      assert_equal "running", response.parsed_body["status"]

      post "/v1/sessions/#{SESSION_ID}/access_requests",
        params: {request_id: "req_bad", status: "approved", decision: "approve"},
        headers: AUTH,
        as: :json
      assert_response :forbidden
      assert_equal "dispatcher_cannot_decide_approvals", response.parsed_body["error"]

      approval_url = "https://broker.local/approvals/req_1234567890abcdef"
      post "/v1/sessions/#{SESSION_ID}/access_requests",
        params: {
          request_id: "req_1234567890abcdef",
          invocation_id: invocation_id,
          status: "pending",
          approval_url: approval_url,
          capability: "mcp",
          tool_name: "merge_pull_request",
          expires_at: 5.minutes.from_now.utc.iso8601
        },
        headers: HOOK_AUTH,
        as: :json
      assert_response :created
      sync_body = response.parsed_body
      assert_equal "needs_approval", sync_body.dig("state", "state")
      assert_equal "needs_approval", sync_body.dig("event", "payload", "state")
      assert_equal approval_url, sync_body.dig("event", "payload", "approval_url")
      assert_equal "req_1234567890abcdef", sync_body.dig("event", "payload", "request_id")

      inv = SessionInvocation.find_by!(invocation_id: invocation_id)
      assert_equal "needs_approval", inv.status

      reply(200, {
        session_id: SESSION_ID,
        harness_id: HARNESS_ID,
        sandbox_id: SANDBOX_ID,
        status: "running"
      })
      get "/v1/sessions/#{SESSION_ID}", headers: AUTH
      assert_response :ok
      show_body = response.parsed_body
      assert_equal "needs_approval", show_body["state"]
      assert_equal approval_url, show_body["approval_url"]
      assert_equal 1, show_body["pending_access_requests"].size
      assert_equal "req_1234567890abcdef", show_body["pending_access_requests"].first["request_id"]

      get "/v1/sessions/#{SESSION_ID}/access_requests", headers: AUTH
      assert_response :ok
      assert_equal 1, response.parsed_body["access_requests"].size

      post "/v1/sessions/#{SESSION_ID}/access_requests",
        params: {
          request_id: "req_1234567890abcdef",
          invocation_id: invocation_id,
          status: "approved",
          approval_url: approval_url
        },
        headers: HOOK_AUTH,
        as: :json
      assert_response :created
      assert_equal "running", response.parsed_body.dig("state", "state")
      assert_equal "running", inv.reload.status

      post "/v1/sessions/#{SESSION_ID}/access_requests",
        params: {
          request_id: "req_expired_001",
          invocation_id: invocation_id,
          status: "pending",
          approval_url: "https://broker.local/approvals/req_expired_001",
          capability: "mcp",
          tool_name: "delete_branch"
        },
        headers: HOOK_AUTH,
        as: :json
      assert_response :created
      assert_equal "needs_approval", inv.reload.status

      post "/v1/sessions/#{SESSION_ID}/access_requests",
        params: {
          request_id: "req_expired_001",
          invocation_id: invocation_id,
          status: "expired"
        },
        headers: HOOK_AUTH,
        as: :json
      assert_response :created
      assert_equal "failed", response.parsed_body.dig("state", "state")
      assert_equal "failed", inv.reload.status
      assert placement.reload.present?
    end
  end

  test "SessionInvocationsController rejects live tui placement with 409 interface_mismatch and emits waking_sandbox phase on wake" do
    with_broker do
      tui_session = "22222222222222222222222222222222"
      HostedPlacement.create!(
        owner: DispatcherConfiguration::OPERATOR_OWNER,
        broker_id: "test-broker",
        project: "test-project",
        compartment: "test-compartment",
        policy_revision: "test-revision",
        repository: "owner/repo",
        session_id: tui_session,
        operation_id: "33333333333333333333333333333333",
        launch_digest: "4" * 64,
        harness_id: "55555555555555555555555555555555",
        harness: "pi",
        interface: "tui",
        model_id: "test/pi",
        status: "running"
      )

      post "/v1/sessions/#{tui_session}/invocations",
        params: {prompt: "hello from T3"},
        headers: AUTH,
        as: :json
      assert_response :conflict
      assert_equal "interface_mismatch", response.parsed_body["error"]
      assert_equal "tui", response.parsed_body["current_interface"]

      rpc_session = "66666666666666666666666666666666"
      HostedPlacement.create!(
        owner: DispatcherConfiguration::OPERATOR_OWNER,
        broker_id: "test-broker",
        project: "test-project",
        compartment: "test-compartment",
        policy_revision: "test-revision",
        repository: "owner/repo",
        session_id: rpc_session,
        operation_id: "77777777777777777777777777777777",
        launch_digest: "8" * 64,
        harness_id: "99999999999999999999999999999999",
        harness: "pi",
        interface: "rpc",
        model_id: "test/pi",
        status: "running",
        sandbox_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1",
        sandbox_state: "suspended",
        sandbox_identity_closed_at: Time.current
      )

      post "/v1/sessions/#{rpc_session}/invocations",
        params: {prompt: "wake my sandbox"},
        headers: AUTH,
        as: :json
      assert_response :created
      assert_equal true, response.parsed_body["sandbox_woken"]

      events = SessionEvent.where(session_id: rpc_session, event_type: "state_change").order(:id).to_a
      phases = events.map { |e| JSON.parse(e.payload_json)["phase"] }
      assert_includes phases, "waking_sandbox"
      assert_includes phases, "running"
    end
  end

  private

  def cleanup!
    SessionAccessRequest.delete_all if ActiveRecord::Base.connection.data_source_exists?("session_access_requests")
    SessionEvent.delete_all
    SessionInvocation.delete_all
    SessionState.delete_all
    SessionTranscript.delete_all
    HostedPlacement.delete_all
  end
end
