require "test_helper"

class SandboxInspectApiTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false

  setup { [HostedPlacement, SandboxOperation].each(&:delete_all) }
  teardown { [HostedPlacement, SandboxOperation].each(&:delete_all) }

  SESSION_ID = "a" * 32
  HARNESS_ID = "b" * 32
  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze

  test "forwards read-only sandbox inspect actions to broker and rejects unknown actions or missing sandbox" do
    with_broker(unix: true) do
      configuration = Rails.application.config.x.dispatcher
      bindings = configuration.launch_bindings.except("aud")
      placement = HostedPlacement.create!(bindings.merge(
        owner: "operator",
        broker_id: configuration.broker_id,
        session_id: SESSION_ID,
        operation_id: OPERATION_ID,
        harness_id: HARNESS_ID,
        harness: "agy",
        interface: "rpc",
        model_id: "gemini-4-neon",
        launch_digest: "digest",
        workspace_seconds: 60,
        status: "running",
        sandbox_id: nil
      ))

      post "/v1/sessions/#{SESSION_ID}/sandbox/inspect", params: {action: "tree"}, headers: AUTH, as: :json
      assert_response :conflict
      assert_equal "no_sandbox", response.parsed_body["error"]

      placement.update!(sandbox_id: SANDBOX_ID)

      post "/v1/sessions/#{SESSION_ID}/sandbox/inspect", params: {action: "exec"}, headers: AUTH, as: :json
      assert_response :bad_request

      reply 200, {"files" => ["README.md", "lib/puma.rb"], "truncated" => false}
      post "/v1/sessions/#{SESSION_ID}/sandbox/inspect", params: {action: "tree"}, headers: AUTH, as: :json
      assert_response :ok
      assert_equal ["README.md", "lib/puma.rb"], response.parsed_body["files"]
      assert_equal SANDBOX_ID, response.parsed_body["sandbox_id"]

      method, path, _headers, body = @broker_requests.pop(true)
      assert_equal "POST", method
      assert_equal "/v1/sandboxes/#{SANDBOX_ID}/inspect", path
      assert_equal({"action" => "tree"}, JSON.parse(body))

      placement.update!(sandbox_id: nil)
      on_demand_sandbox_id = "f" * 32
      SandboxOperation.create!(bindings.merge(
        owner: "operator",
        broker_id: configuration.broker_id,
        session_id: SESSION_ID,
        operation_id: "e" * 32,
        sandbox_id: on_demand_sandbox_id,
        launch_digest: "demand-digest",
        status: "running"
      ))

      reply 200, {"git" => true, "branch" => "main", "entries" => []}
      post "/v1/sessions/#{SESSION_ID}/sandbox/inspect", params: {action: "git_status"}, headers: AUTH, as: :json
      assert_response :ok
      assert_equal on_demand_sandbox_id, response.parsed_body["sandbox_id"]
      assert_equal "main", response.parsed_body["branch"]
    end
  end
end
