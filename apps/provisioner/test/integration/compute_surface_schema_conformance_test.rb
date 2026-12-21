# frozen_string_literal: true

require "test_helper"
require_relative "../support/harness_lease_fixture"
require "digest"
require "fileutils"
require "json"
require "stringio"
require "tmpdir"

class ComputeSurfaceSchemaConformanceTest < ActionDispatch::IntegrationTest
  include SignedLeaseFixture
  include HarnessLeaseFixture

  self.use_transactional_tests = false

  SCHEMA_PATH = File.expand_path("../../../../contracts/compute_surface/v1/schema.json", __dir__)
  FIXTURES_PATH = File.expand_path("../../../../contracts/compute_surface/v1/fixtures/conformance.json", __dir__)

  setup do
    @plugin_dir = Dir.mktmpdir("ap-schema-plugin-")
    @prev_provisioner_config = Rails.application.config.x.provisioner
    Rails.application.config.x.provisioner = configure("/tmp/unused-schema-conformance.sock")
    ComputeSurfaceRecord.delete_all
    SandboxOperation.delete_all
    HarnessOperation.delete_all
    RemoteHarnessSession.delete_all
    ComputeSurfaceRegistry.reset!
  end

  teardown do
    Rails.application.config.x.provisioner = @prev_provisioner_config
    ComputeSurfaceRecord.delete_all
    SandboxOperation.delete_all
    HarnessOperation.delete_all
    RemoteHarnessSession.delete_all
    ComputeSurfaceRegistry.reset!
    FileUtils.rm_rf(@plugin_dir) if @plugin_dir && Dir.exist?(@plugin_dir)
  end

  test "contracts/compute_surface/v1 schema and fixtures stay aligned with Provisioner constants" do
    schema = JSON.parse(File.read(SCHEMA_PATH))
    fixtures = JSON.parse(File.read(FIXTURES_PATH))

    env_meta = schema.fetch("x-execution-environment")
    assert_equal JsonRpcSurfacePluginDriver::SAFE_PATH, env_meta.fetch("safe_path")
    assert_equal JsonRpcSurfacePluginDriver::MAX_RESPONSE_BYTES, env_meta.fetch("max_response_bytes")
    assert_equal SurfaceSandboxDispatcher::RETRYABLE_REASONS.sort, env_meta.fetch("retryable_reason_codes").sort
    assert_equal SurfaceHarnessDispatcher::RETRYABLE_REASONS.sort, env_meta.fetch("retryable_reason_codes").sort

    schema_ops = schema.dig("$defs", "operationName", "enum")
    assert_equal ComputeSurfaceContract::ALL_OPERATIONS.sort, schema_ops.sort

    schema_states = schema.dig("$defs", "authoritativeState", "enum")
    assert_equal ComputeSurfaceContract::AUTHORITATIVE_STATES.sort, schema_states.sort

    fixture_ops = fixtures.fetch("operations")
    assert_equal ComputeSurfaceContract::ALL_OPERATIONS.sort, fixture_ops.keys.sort

    schema_op_defs = schema.dig("$defs", "operations")
    ComputeSurfaceContract::ALL_OPERATIONS.each do |op|
      assert schema_op_defs.key?(op), "schema missing operation definition for #{op}"
      req_params = Array(schema_op_defs.dig(op, "params", "required"))
      fixture_params = fixture_ops.dig(op, "params")
      req_params.each do |key|
        assert fixture_params.key?(key), "fixture for #{op} missing required param #{key}"
      end
    end
  end

  test "JsonRpcSurfacePluginDriver logs sanitized stderr on plugin failure and redacts secrets" do
    script = <<~RUBY
      #!/usr/bin/env ruby
      require "json"
      req = JSON.parse($stdin.gets)
      $stderr.puts("provider boom token=super-secret-xyz123")
      exit 1
    RUBY
    plugin_path = File.join(@plugin_dir, "failing-plugin.rb")
    File.write(plugin_path, script)
    File.chmod(0o755, plugin_path)
    sha = Digest::SHA256.file(plugin_path).hexdigest

    surface = ComputeSurface.from_h(
      "id" => "stderr-test",
      "kind" => "plugin",
      "tier" => "elastic",
      "runtimes" => ["cloud"],
      "operations" => %w[state terminate],
      "plugin" => {"protocol" => "jsonrpc-2.0", "command" => [plugin_path], "sha256" => sha}
    )

    log_io = StringIO.new
    prev_logger = Rails.logger
    Rails.logger = ActiveSupport::Logger.new(log_io)
    begin
      err = assert_raises(ComputeSurfaceContract::StructuredError) do
        JsonRpcSurfacePluginDriver.new(surface).call(
          operation: "state",
          params: {"sandbox_id" => "sbx-1"},
          forbidden_values: ["super-secret-xyz123"]
        )
      end
      assert_equal "plugin_crashed", err.reason_code
    ensure
      Rails.logger = prev_logger
    end

    logged = log_io.string
    assert_includes logged, "surface_plugin_stderr"
    assert_includes logged, "provider boom"
    refute_includes logged, "super-secret-xyz123"
    assert_includes logged, "[REDACTED]"
  end

  test "SandboxesController and HarnessesController forward sealed_operation_credential to plugin" do
    capture_file = File.join(@plugin_dir, "captured.jsonl")
    script = <<~RUBY
      #!/usr/bin/env ruby
      require "json"
      req = JSON.parse($stdin.gets)
      File.open(#{capture_file.inspect}, "a") { |f| f.puts(JSON.generate(req)) }
      m = req["method"]
      res = case m
      when "surface.create"
        {"sandbox_id" => req["params"]["sandbox_id"], "state" => "running"}
      when "surface.exec_bounded"
        {"exit_code" => 0, "stdout" => "hello\n", "stderr" => "", "timed_out" => false, "truncated" => false}
      when "surface.terminate"
        {"terminated" => true, "state" => "missing"}
      when "surface.place_harness"
        {"harness_id" => req["params"]["harness_id"], "status" => "starting"}
      else
        {"ok" => true}
      end
      $stdout.puts(JSON.generate({"jsonrpc" => "2.0", "id" => req["id"], "result" => res}))
    RUBY
    plugin_path = File.join(@plugin_dir, "capture-plugin.rb")
    File.write(plugin_path, script)
    File.chmod(0o755, plugin_path)
    sha = Digest::SHA256.file(plugin_path).hexdigest

    ComputeSurfaceRegistry.configure!([
      ComputeSurface.from_h(
        "id" => "cred-surface",
        "kind" => "plugin",
        "tier" => "elastic",
        "runtimes" => ["cloud"],
        "operations" => %w[create state exec_bounded terminate place_harness],
        "plugin" => {"protocol" => "jsonrpc-2.0", "command" => [plugin_path], "sha256" => sha}
      )
    ])

    sealed = {
      "v" => 1,
      "alg" => "AES-256-GCM",
      "surface" => "cred-surface",
      "operation" => "create",
      "operation_id" => "op-cred-1",
      "jti" => "jti-cred-1",
      "iat" => Time.now.to_i,
      "exp" => Time.now.to_i + 30,
      "iv" => "AAAAAAAAAAAAAAAA",
      "tag" => "AAAAAAAAAAAAAAAAAAAAAA==",
      "ciphertext" => "sealed-ciphertext-demo-123"
    }

    sbx_lease = sign(claims.merge("aud" => "cred-surface"))
    post "/v1/sandboxes",
      params: JSON.generate({"lease" => sbx_lease, "sealed_operation_credential" => sealed}),
      headers: broker_json_headers
    assert_response :ok

    hrn_lease = sign_harness(harness_claims.merge("aud" => "cred-surface"))
    post "/v1/harnesses",
      params: JSON.generate({"lease" => hrn_lease, "sealed_operation_credential" => sealed}),
      headers: broker_json_headers
    assert_response :ok

    captured = File.readlines(capture_file).map { |line| JSON.parse(line) }
    create_call = captured.find { |r| r["method"] == "surface.create" }
    harness_call = captured.find { |r| r["method"] == "surface.place_harness" }
    assert_equal "sealed-ciphertext-demo-123", create_call.dig("params", "sealed_operation_credential", "ciphertext")
    assert_equal "sealed-ciphertext-demo-123", harness_call.dig("params", "sealed_operation_credential", "ciphertext")
  end

  private

  def broker_json_headers
    {
      "Authorization" => "Bearer #{BROKER_TOKEN}",
      "Content-Type" => "application/json"
    }
  end
end
