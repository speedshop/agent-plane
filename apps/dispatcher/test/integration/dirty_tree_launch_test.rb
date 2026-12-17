require "test_helper"

class DirtyTreeLaunchTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false
  setup { [HostedPlacement, SandboxOperation].each(&:delete_all) }
  teardown { [HostedPlacement, SandboxOperation].each(&:delete_all) }

  PATH = "/v1/sessions"
  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  SESSION_ID = "a" * 32
  HARNESS_ID = "b" * 32

  test "POST /v1/sessions/:id/scratch_snapshot relays bundle to Broker and POST /v1/sessions accepts valid git_ref" do
    scratch_ref = "refs/scratch/snap0123456789abcdef"

    with_broker(unix: true) do
      reply 201, {"session_id" => SESSION_ID, "ref" => scratch_ref}

      post "#{PATH}/#{SESSION_ID}/scratch_snapshot",
        params: "# v2 git bundle\npayload",
        headers: AUTH.merge(
          "CONTENT_TYPE" => "application/octet-stream",
          "X-Agent-Plane-Scratch-Branch" => "feat/dirty"
        )

      assert_response :created
      assert_equal({"session_id" => SESSION_ID, "ref" => scratch_ref}, response.parsed_body)
      forwarded = @broker_requests.pop(true)
      assert_equal "POST", forwarded[0]
      assert_equal "/v1/sessions/#{SESSION_ID}/scratch_snapshot", forwarded[1]

      # Rejects invalid git_ref format in signed launch JWT
      bad_token = sign_hosted("git_ref" => "refs/heads/../../evil")
      post PATH, params: {launch: bad_token}, headers: AUTH, as: :json
      assert_response :forbidden

      # Accepts valid refs/scratch/... git_ref in signed launch JWT
      reply 200, {"harness_id" => HARNESS_ID, "status" => "running"}
      good_token = sign_hosted("git_ref" => scratch_ref)
      post PATH, params: {launch: good_token}, headers: AUTH, as: :json
      assert_response :ok
      assert_equal HARNESS_ID, response.parsed_body["harness_id"]
    end
  end

  private

  def sign_hosted(overrides = {})
    claims = launch_claims.except("command", "cpus", "memory_mib").merge(
      "session_id" => SESSION_ID,
      "harness" => "claude",
      "interface" => "tui",
      "model_id" => "claude-test",
      "resume_from" => nil,
      "sandbox_id" => nil,
      "workspace_seconds" => 600
    ).merge(overrides)
    sign(claims, header: {alg: "EdDSA", typ: "ap-host+jwt"}, key: SIGNING_KEY)
  end
end
