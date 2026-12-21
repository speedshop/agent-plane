# frozen_string_literal: true

require "test_helper"

class HarnessAdapterRegistryTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false
  setup { [HostedPlacement, SandboxOperation].each(&:delete_all) }
  teardown { [HostedPlacement, SandboxOperation].each(&:delete_all) }

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  SESSION_ID = "11111111111111111111111111111111"
  HARNESS_ID = "22222222222222222222222222222222"

  test "authoritative registry exposes pi, claude, codex, and agy adapters running outside sandboxes" do
    assert_equal %w[pi claude codex agy], HarnessAdapterRegistry::SUPPORTED_HARNESSES
    assert_equal HarnessAdapterRegistry::SUPPORTED_HARNESSES, TemplateCatalog::SUPPORTED_HARNESSES
    assert_equal 4, HarnessAdapterRegistry.all.length

    harnesses_root = File.expand_path("../../../../harnesses", __dir__)
    HarnessAdapterRegistry.all.each do |adapter|
      manifest = JSON.parse(File.read(File.join(harnesses_root, adapter.harness, "adapter.json")))
      assert_equal manifest.fetch("display_name"), adapter.display_name
      assert_equal manifest.fetch("adapter_protocol"), adapter.adapter_protocol
      assert_equal manifest.fetch("guest_entrypoint"), adapter.guest_entrypoint
      assert_equal manifest.fetch("supported_interfaces"), adapter.interfaces
      assert_equal manifest.fetch("runs_outside_sandbox"), adapter.runs_outside_sandbox
      assert_equal manifest.fetch("sandbox_optional"), adapter.sandbox_optional
      assert_equal manifest.fetch("default_model_path"), adapter.default_model_path
    end

    assert HarnessAdapterRegistry.supported?("pi")
    assert HarnessAdapterRegistry.supported?("claude")
    assert HarnessAdapterRegistry.supported?("codex")
    assert HarnessAdapterRegistry.supported?("agy")
    refute HarnessAdapterRegistry.supported?("unknown-harness")
  end

  test "POST /v1/sessions allows all 4 supported harnesses in sandbox-optional mode and rejects unsupported harnesses with 422" do
    with_broker do
      [
        ["pi", "rpc", "10000000000000000000000000000001"],
        ["claude", "stream-json", "10000000000000000000000000000002"],
        ["codex", "rpc", "10000000000000000000000000000003"],
        ["agy", "stream-json", "10000000000000000000000000000004"]
      ].each do |harness, iface, op_id|
        reply 200, {"harness_id" => op_id, "status" => "running"}
        token = sign_hosted(
          "jti" => op_id,
          "session_id" => op_id,
          "harness" => harness,
          "interface" => iface,
          "sandbox_id" => nil,
          "model_id" => "local/model"
        )
        post "/v1/sessions", params: {launch: token}, headers: AUTH, as: :json
        assert_response :ok, "expected 200 for #{harness}/#{iface}, got #{response.status}: #{response.body}"
        assert_equal harness, response.parsed_body["harness"]
        assert_nil response.parsed_body["sandbox_id"]
      end

      broker_calls_before = @broker_requests.length
      unsupported_token = sign_hosted(
        "jti" => "10000000000000000000000000000099",
        "session_id" => "10000000000000000000000000000099",
        "harness" => "unsupported-harness",
        "interface" => "rpc",
        "sandbox_id" => nil,
        "model_id" => "local/model"
      )
      post "/v1/sessions", params: {launch: unsupported_token}, headers: AUTH, as: :json
      assert_response :unprocessable_entity
      assert_equal "unsupported_harness", response.parsed_body["error"]
      assert_includes response.parsed_body["reason"], "unsupported-harness"
      assert_equal broker_calls_before, @broker_requests.length
      assert_nil HostedPlacement.find_by(operation_id: "10000000000000000000000000000099")
    end
  end

  private

  def sign_hosted(overrides = {})
    now = Time.now.to_i
    claims = launch_claims(now).except("command", "cpus", "memory_mib").merge(
      "session_id" => SESSION_ID,
      "harness" => "pi",
      "interface" => "rpc",
      "model_id" => "local/model",
      "sandbox_id" => nil,
      "resume_from" => nil
    ).merge(overrides)
    sign(claims, header: {alg: "EdDSA", typ: "ap-host+jwt"})
  end
end
