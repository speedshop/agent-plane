require "test_helper"

class SessionSandboxRegistryTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false

  setup do
    [SessionUsage, SessionState, SessionTranscript, SessionEvent, HostedPlacement, SandboxOperation].each(&:delete_all)
  end

  teardown do
    [SessionUsage, SessionState, SessionTranscript, SessionEvent, HostedPlacement, SandboxOperation].each(&:delete_all)
  end

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  BROKER_AUTH = {"Authorization" => "Bearer #{BROKER_TOKEN}"}.freeze
  SESSION_ID = "a" * 32
  HARNESS_ID = "b" * 32

  test "session registry exposes state, harness host, project, repositories, runtime, compute surface, usage/cost, and operator starter metadata" do
    with_broker(unix: true) do
      socket = Rails.application.config.x.dispatcher.broker_socket
      configure("unix://#{socket}",
        "DISPATCHER_HARNESS_HOST" => "harness-host-01",
        "DISPATCHER_SANDBOX_RUNTIME" => "kata",
        "DISPATCHER_COMPUTE_SURFACE" => "nomad-us-east")

      now = Time.now.to_i
      claims = launch_claims(now).except("command", "cpus", "memory_mib").merge(
        "session_id" => SESSION_ID,
        "harness" => "pi",
        "interface" => "rpc",
        "model_id" => "local/model",
        "resume_from" => nil,
        "sandbox_id" => nil
      )
      token = sign(claims, header: {alg: "EdDSA", typ: "ap-host+jwt"})
      reply 200, {"harness_id" => HARNESS_ID, "status" => "running"}
      post "/v1/sessions",
        params: {launch: token},
        headers: AUTH.merge("X-Agent-Plane-Client" => "t3-code"),
        as: :json
      assert_response :ok
      @broker_requests.pop(true)

      # Broker reports cumulative usage & cost directly using BROKER_TOKEN
      post "/v1/sessions/#{SESSION_ID}/usage",
        params: {input_tokens: 1500, output_tokens: 500, cache_read_tokens: 200, cost_usd_micros: 12_500, request_count: 2},
        headers: BROKER_AUTH,
        as: :json
      assert_response :ok
      assert_equal 2000, response.parsed_body["total_tokens"]
      assert_equal 2, response.parsed_body["request_count"]
      assert_equal 0.0125, response.parsed_body["cost_usd"]

      # Broker token cannot read operator usage endpoint
      get "/v1/sessions/#{SESSION_ID}/usage", headers: BROKER_AUTH
      assert_response :unauthorized

      # Record session state hook
      post "/v1/sessions/#{SESSION_ID}/state", params: {state: "running"}, headers: AUTH, as: :json
      assert_response :created

      # Inspect session via GET /v1/sessions/:id
      reply 200, {"harness_id" => HARNESS_ID, "status" => "running"}
      get "/v1/sessions/#{SESSION_ID}", headers: AUTH
      assert_response :ok
      @broker_requests.pop(true)

      session_json = response.parsed_body
      assert_equal SESSION_ID, session_json["session_id"]
      assert_equal "running", session_json["status"]
      assert_equal "running", session_json["state"]
      assert_equal "pi", session_json["harness"]
      assert_equal "harness-host-01", session_json["harness_host"]
      assert_equal "harness-host-01", session_json["harness_surface"]
      assert_equal "test-project", session_json["project"]
      assert_equal ["owner/repo"], session_json["repositories"]
      assert_equal "kata", session_json["sandbox_runtime"]
      assert_equal "nomad-us-east", session_json["compute_surface"]
      assert_equal "operator", session_json["started_by_type"]
      assert_equal "operator", session_json["started_by_id"]
      assert_equal "t3-code", session_json["started_by_client"]
      assert_equal 0.0125, session_json["cost_usd"]
      assert_equal(
        {
          "input_tokens" => 1500,
          "output_tokens" => 500,
          "cache_read_tokens" => 200,
          "total_tokens" => 2000,
          "request_count" => 2,
          "cost_usd_micros" => 12_500,
          "cost_usd" => 0.0125
        },
        session_json["usage"]
      )

      # List sessions via GET /v1/sessions
      get "/v1/sessions", headers: AUTH
      assert_response :ok
      listed = response.parsed_body.fetch("sessions").sole
      assert_equal session_json, listed

      # Forked session records starter as the parent session
      post "/v1/sessions/#{SESSION_ID}/fork", params: {}, headers: AUTH, as: :json
      assert_response :created
      forked_id = response.parsed_body.fetch("session_id")

      get "/v1/sessions", headers: AUTH
      assert_response :ok
      forked = response.parsed_body.fetch("sessions").find { |s| s["session_id"] == forked_id }
      assert_equal "session", forked["started_by_type"]
      assert_equal SESSION_ID, forked["started_by_id"]
      assert_equal "harness-host-01", forked["harness_host"]
      assert_equal "kata", forked["sandbox_runtime"]
      assert_equal "nomad-us-east", forked["compute_surface"]
      assert_equal ["owner/repo"], forked["repositories"]
    end
  end

  test "sandbox registry exposes project, repositories, runtime, compute surface, and operator vs session starter" do
    with_broker(unix: true) do
      socket = Rails.application.config.x.dispatcher.broker_socket
      configure("unix://#{socket}",
        "DISPATCHER_SANDBOX_RUNTIME" => "firecracker",
        "DISPATCHER_COMPUTE_SURFACE" => "nomad-eu")

      # Standalone sandbox started by operator via ap-cli
      standalone_token = sign(launch_claims)
      reply 200, {"sandbox_id" => SANDBOX_ID, "status" => "running"}
      post "/v1/sandboxes",
        params: {launch: standalone_token},
        headers: AUTH.merge("X-Agent-Plane-Client" => "ap-cli"),
        as: :json
      assert_response :ok
      @broker_requests.pop(true)

      # Session workspace sandbox started by session
      ws_id = "9" * 32
      ws_claims = launch_claims.except("command").merge(
        "jti" => "8" * 32,
        "workspace" => {"session_id" => SESSION_ID, "resume_from" => nil}
      )
      reply 200, {"sandbox_id" => ws_id, "status" => "running"}
      post "/v1/sandboxes", params: {launch: sign(ws_claims)}, headers: AUTH, as: :json
      assert_response :ok
      @broker_requests.pop(true)

      get "/v1/sandboxes", headers: AUTH
      assert_response :ok
      sandboxes = response.parsed_body.fetch("sandboxes")
      assert_equal 2, sandboxes.size

      standalone = sandboxes.find { |s| s["sandbox_id"] == SANDBOX_ID }
      assert_equal "test-project", standalone["project"]
      assert_equal ["owner/repo"], standalone["repositories"]
      assert_equal "firecracker", standalone["sandbox_runtime"]
      assert_equal "nomad-eu", standalone["compute_surface"]
      assert_equal "operator", standalone["started_by_type"]
      assert_equal "operator", standalone["started_by_id"]
      assert_equal "ap-cli", standalone["started_by_client"]

      workspace = sandboxes.find { |s| s["sandbox_id"] == ws_id }
      assert_equal "test-project", workspace["project"]
      assert_equal ["owner/repo"], workspace["repositories"]
      assert_equal "firecracker", workspace["sandbox_runtime"]
      assert_equal "nomad-eu", workspace["compute_surface"]
      assert_equal "session", workspace["started_by_type"]
      assert_equal SESSION_ID, workspace["started_by_id"]
    end
  end
end
