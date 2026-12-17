require "test_helper"

class SessionStatesApiTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false
  setup do
    [SessionState, HostedPlacement].each(&:delete_all)
  end
  teardown do
    [SessionState, HostedPlacement].each(&:delete_all)
  end

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  SESSION_ID = "a" * 32
  HARNESS_ID = "b" * 32

  test "persists per-harness state transitions and history, rejecting invalid states" do
    with_broker(unix: true) do
      path = "/v1/sessions/#{SESSION_ID}/state"

      post path, params: {state: "running"}, as: :json
      assert_response :unauthorized

      get path, headers: AUTH
      assert_response :not_found

      post path, params: {state: "running"}, headers: AUTH, as: :json
      assert_response :not_found

      create_running_session

      get path, headers: AUTH
      assert_response :ok
      assert_equal({"session_id" => SESSION_ID, "current" => nil, "history" => []}, response.parsed_body)

      transitions = [
        {state: "running", invocation_id: "inv-1", reason: "started turn"},
        {state: "needs_approval", invocation_id: "inv-1", reason: "waiting on git push grant"},
        {state: "running", invocation_id: "inv-1", reason: "grant approved"},
        {state: "needs_input", invocation_id: "inv-1", reason: "clarification requested"},
        {state: "finished", invocation_id: "inv-1"},
        {state: "failed", invocation_id: "inv-2", reason: "model timeout"}
      ]

      transitions.each do |transition|
        post path, params: transition, headers: AUTH, as: :json
        assert_response :created
        body = response.parsed_body
        assert_equal SESSION_ID, body["session_id"]
        assert_equal transition[:state], body.dig("current", "state")
        assert_equal transition[:invocation_id], body.dig("current", "invocation_id")
        if transition[:reason].nil?
          assert_nil body.dig("current", "reason")
        else
          assert_equal transition[:reason], body.dig("current", "reason")
        end
      end

      get path, headers: AUTH
      assert_response :ok
      body = response.parsed_body
      assert_equal SESSION_ID, body["session_id"]
      assert_equal "failed", body.dig("current", "state")
      assert_equal "inv-2", body.dig("current", "invocation_id")
      assert_equal "model timeout", body.dig("current", "reason")
      assert_equal transitions.map { |t| t[:state] }, body["history"].map { |h| h["state"] }

      ["paused", "idle", "needs input", "needs approval", "exited", ""].each do |bad_state|
        post path, params: {state: bad_state}, headers: AUTH, as: :json
        assert_response :unprocessable_entity
        assert_equal({"error" => "invalid_state"}, response.parsed_body)
      end

      post path, params: {state: 123}, headers: AUTH, as: :json
      assert_response :bad_request

      post path, params: {state: "running", unknown: "field"}, headers: AUTH, as: :json
      assert_response :bad_request

      post path, params: {state: "running", invocation_id: ""}, headers: AUTH, as: :json
      assert_response :bad_request
    end
  end

  private

  def create_running_session
    HostedPlacement.create!(
      owner: "operator",
      broker_id: "test-broker",
      operation_id: OPERATION_ID,
      launch_digest: "0" * 64,
      project: "test-project",
      compartment: "test-compartment",
      policy_revision: "test-revision",
      repository: "owner/repo",
      session_id: SESSION_ID,
      harness: "claude",
      interface: "gui",
      model_id: "anthropic/claude-sonnet-4-5",
      harness_id: HARNESS_ID,
      status: "running"
    )
  end
end
