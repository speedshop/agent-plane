require "test_helper"
require "timeout"

class PlacementResumeAndErrorBoundaryTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false

  PATH = "/v1/sessions"
  BROKER_PATH = "/v1/harnesses"
  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  SESSION_ID = "1" * 32
  HARNESS_ID = "2" * 32
  NEXT_HARNESS_ID = "3" * 32
  OPERATION_ID = "4" * 32
  NEXT_OPERATION_ID = "5" * 32
  BROKER_ID = "test-broker"
  COMPARTMENT = "test-compartment"
  POLICY_REVISION = "test-revision"
  PROJECT = "test-project"
  REPOSITORY = "owner/repo"
  RUBY_CLASS_PATTERN = /[A-Z][a-z]+::[A-Z]/

  setup do
    [TranscriptEntry, SessionState, SessionTranscript, SessionEvent, SessionInvocation, HostedPlacement, SandboxOperation].each(&:delete_all)
    InvocationBridge.pane_ready_timeout_seconds = 0.2
    InvocationBridge.pane_ready_poll_interval_seconds = 0.02
  end

  teardown do
    InvocationBridge.wait_all(timeout: 3.0)
    InvocationBridge.pane_ready_timeout_seconds = nil
    InvocationBridge.pane_ready_poll_interval_seconds = nil
    [TranscriptEntry, SessionState, SessionTranscript, SessionEvent, SessionInvocation, HostedPlacement, SandboxOperation].each(&:delete_all)
  end

  test "BUG-002: invoking a suspended session without resume_launch returns 409 resume_launch_required and never fabricates a harness_id" do
    with_broker do
      launch_session!(session_id: SESSION_ID, harness_id: HARNESS_ID)

      suspend_token = sign_suspend(session_id: SESSION_ID, harness_id: HARNESS_ID)
      reply 200, {"harness_id" => HARNESS_ID, "status" => "suspended"}
      post "#{PATH}/#{SESSION_ID}/suspend", params: {launch: suspend_token}, headers: AUTH, as: :json
      assert_response :ok
      @broker_requests.pop(true)

      post "#{PATH}/#{SESSION_ID}/invocations",
        params: {prompt: "Wake me without a signed launch"},
        headers: AUTH,
        as: :json
      assert_response :conflict
      assert_equal "resume_launch_required", response.parsed_body["error"]
      assert response.parsed_body["message"].present?
      refute_match RUBY_CLASS_PATTERN, response.parsed_body["message"]

      # Must not have created a fabricated placement row
      assert_equal 1, HostedPlacement.where(session_id: SESSION_ID).count
      assert_equal HARNESS_ID, HostedPlacement.where(session_id: SESSION_ID).sole.harness_id
      assert_equal "suspended", HostedPlacement.where(session_id: SESSION_ID).sole.status
      assert_empty @broker_requests
    end
  end

  test "BUG-021: waking a stopping session whose broker harness has transitioned to suspended succeeds with signed resume_launch" do
    with_broker do
      launch_session!(session_id: SESSION_ID, harness_id: HARNESS_ID)

      suspend_token = sign_suspend(session_id: SESSION_ID, harness_id: HARNESS_ID)
      reply 200, {"harness_id" => HARNESS_ID, "status" => "stopping"}
      post "#{PATH}/#{SESSION_ID}/suspend", params: {launch: suspend_token}, headers: AUTH, as: :json
      assert_response :ok
      assert_equal "stopping", response.parsed_body["status"]
      @broker_requests.pop(true)

      wake_claims = hosted_claims(
        session_id: SESSION_ID,
        operation_id: NEXT_OPERATION_ID,
        harness: "pi",
        interface: "rpc"
      ).merge("resume_from" => HARNESS_ID)
      wake_token = sign_hosted(wake_claims)

      # First broker call inspects the stopping harness and confirms it finished suspending;
      # second broker call launches the replacement harness.
      reply 200, {"harness_id" => HARNESS_ID, "status" => "suspended"}
      reply 200, {"harness_id" => NEXT_HARNESS_ID, "status" => "running"}

      post "#{PATH}/#{SESSION_ID}/invocations",
        params: {prompt: "Wake after idle suspend", resume_launch: wake_token},
        headers: AUTH,
        as: :json
      assert_response :created
      assert_equal NEXT_HARNESS_ID, response.parsed_body["harness_id"]
      assert_equal HARNESS_ID, response.parsed_body["resumed_from"]
      assert_equal "running", response.parsed_body["status"]
    end
  end

  test "BUG-003: InvocationBridge never emits raw Ruby exception class names onto the SSE event stream" do
    with_broker do
      configure(
        @broker_url,
        "DISPATCHER_HARNESS_BRIDGE_CMD" => "/bin/true",
        "DISPATCHER_PANE_URL" => "http://127.0.0.1:9999"
      )

      launch_session!(session_id: SESSION_ID, harness_id: HARNESS_ID)

      # Broker returns 404 when InvocationBridge polls pane_token -> BrokerClient::Unconfirmed
      reply 404, {"error" => "unknown_harness"}
      # Best-effort auto-suspend on first-invocation failure may call revoke_session
      reply 200, {"session_id" => SESSION_ID, "status" => "revoked"}

      post "#{PATH}/#{SESSION_ID}/invocations",
        params: {prompt: "Trigger broker unconfirmed"},
        headers: AUTH,
        as: :json
      assert_response :created
      assert InvocationBridge.wait_all(timeout: 10.0), "InvocationBridge thread did not finish"

      error_events = SessionEvent.where(session_id: SESSION_ID, event_type: "error").order(:sequence).to_a
      assert_not_empty error_events
      error_events.each do |ev|
        msg = ev.payload["message"].to_s
        assert msg.present?, "Error event message should not be blank"
        refute_match RUBY_CLASS_PATTERN, msg, "Raw Ruby class name leaked to SSE: #{msg}"
        refute_includes msg, "BrokerClient"
      end

      failed_states = SessionEvent.where(session_id: SESSION_ID, event_type: "state_change").order(:sequence).to_a
        .select { |ev| ev.payload["state"] == "failed" }
      assert_not_empty failed_states
      failed_states.each do |ev|
        reason = ev.payload["reason"].to_s
        refute_match RUBY_CLASS_PATTERN, reason, "Raw Ruby class name leaked in state_change reason: #{reason}"
      end
    end
  end

  test "BUG-013: first invocation failure auto-suspends the leaked harness and sweep_idle reaps stuck starting harnesses" do
    with_broker do
      configure(
        @broker_url,
        "DISPATCHER_HARNESS_BRIDGE_CMD" => "/bin/false",
        "HARNESS_IDLE_SUSPEND_SECONDS" => "60"
      )

      launch_session!(session_id: SESSION_ID, harness_id: HARNESS_ID)
      reply 200, {"session_id" => SESSION_ID, "status" => "revoked"}

      post "#{PATH}/#{SESSION_ID}/invocations",
        params: {prompt: "First turn crashes harness"},
        headers: AUTH,
        as: :json
      assert_response :created
      assert InvocationBridge.wait_all(timeout: 10.0), "InvocationBridge thread did not finish"

      placement = HostedPlacement.where(session_id: SESSION_ID).order(:id).last
      assert_equal "suspended", placement.status, "Leaked harness should be auto-suspended after first invocation fails"
      assert_equal "suspended", placement.harness_state

      # Also verify sweep_idle! reaps a second session stuck in 'starting' past idle TTL
      stuck_session = "9" * 32
      stuck_harness = "8" * 32
      stuck_op = "7" * 32
      reply 200, {"harness_id" => stuck_harness, "status" => "starting"}
      post PATH,
        params: {launch: sign_hosted(hosted_claims(session_id: stuck_session, operation_id: stuck_op, harness: "codex", interface: "rpc"))},
        headers: AUTH,
        as: :json
      assert_response :ok
      @broker_requests.pop(true)

      stuck_placement = HostedPlacement.find_by!(session_id: stuck_session)
      stuck_placement.update_columns(last_harness_activity_at: Time.current - 2.hours, updated_at: Time.current - 2.hours)

      reply 200, {"session_id" => stuck_session, "status" => "revoked"}
      post "#{PATH}/lifecycle/sweep", params: {confirm_broker_closure: true}, headers: AUTH, as: :json
      assert_response :ok
      assert_includes response.parsed_body["suspended_harnesses"], stuck_session
      assert_equal "suspended", stuck_placement.reload.status
    end
  end

  private

  def launch_session!(session_id:, harness_id:, operation_id: OPERATION_ID, harness: "pi", interface: "rpc")
    reply 200, {"harness_id" => harness_id, "status" => "running"}
    post PATH,
      params: {launch: sign_hosted(hosted_claims(session_id: session_id, operation_id: operation_id, harness: harness, interface: interface))},
      headers: AUTH,
      as: :json
    assert_response :ok
    @broker_requests.pop(true)
  end

  def hosted_claims(session_id:, operation_id:, harness:, interface:, model_id: "local/model")
    now = Time.now.to_i
    {
      "aud" => BROKER_ID,
      "compartment" => COMPARTMENT,
      "exp" => now + 60,
      "harness" => harness,
      "iat" => now,
      "interface" => interface,
      "jti" => operation_id,
      "lease_seconds" => 600,
      "model_id" => model_id,
      "policy_revision" => POLICY_REVISION,
      "project" => PROJECT,
      "repository" => REPOSITORY,
      "resume_from" => nil,
      "sandbox_id" => nil,
      "session_id" => session_id
    }
  end

  def sign_hosted(claims)
    sign(claims, header: {alg: "EdDSA", typ: "ap-host+jwt"})
  end

  def sign_suspend(session_id:, harness_id:)
    now = Time.now.to_i
    sign(
      {
        "aud" => BROKER_ID,
        "compartment" => COMPARTMENT,
        "exp" => now + 60,
        "iat" => now,
        "policy_revision" => POLICY_REVISION,
        "project" => PROJECT,
        "repository" => REPOSITORY,
        "session_id" => session_id,
        "sub" => harness_id
      },
      header: {alg: "EdDSA", typ: "ap-host-suspend+jwt"}
    )
  end
end
