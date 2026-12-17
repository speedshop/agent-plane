# frozen_string_literal: true

require "test_helper"
require "digest"
require "fileutils"
require "json"
require "tmpdir"

class ComputeSurfaceContractAndPluginTest < ActionDispatch::IntegrationTest
  include SignedLeaseFixture

  self.use_transactional_tests = false

  setup do
    @data_dir = Dir.mktmpdir("ap-surface-contract-")
    @prev_data_dir = ENV["PROVISIONER_DATA_DIR"]
    ENV["PROVISIONER_DATA_DIR"] = @data_dir
    @prev_provisioner_config = Rails.application.config.x.provisioner
    Rails.application.config.x.provisioner = configure("/tmp/unused-surface-contract.sock")
    ComputeSurfaceRegistry.reset!
  end

  teardown do
    Rails.application.config.x.provisioner = @prev_provisioner_config
    ComputeSurfaceRegistry.reset!
    if @prev_data_dir.nil?
      ENV.delete("PROVISIONER_DATA_DIR")
    else
      ENV["PROVISIONER_DATA_DIR"] = @prev_data_dir
    end
    FileUtils.rm_rf(@data_dir) if @data_dir && Dir.exist?(@data_dir)
  end

  test "built-in local, nomad, and kubernetes surfaces implement the uniform contract and static optional ops" do
    ComputeSurfaceRegistry.configure!([
      ComputeSurface.new(
        id: "local-box",
        kind: "local",
        runtimes: %w[smolvm],
        os: "linux",
        arch: "amd64",
        optional_operations: %w[suspend wake snapshot place_harness]
      ),
      ComputeSurface.new(
        id: "nomad-pool",
        kind: "nomad",
        runtimes: %w[smolvm],
        os: "linux",
        arch: "amd64",
        optional_operations: %w[suspend wake snapshot place_harness egress_policy preview_tunnel]
      ),
      ComputeSurface.new(
        id: "k8s-ns",
        kind: "kubernetes",
        runtimes: %w[kata],
        os: "linux",
        arch: "amd64",
        optional_operations: %w[prepare_image egress_policy]
      )
    ])

    # Placement filters by required_operations: only nomad-pool advertises preview_tunnel + egress_policy
    post "/v1/surfaces/place",
      params: JSON.generate({
        workload: "sandbox",
        runtime: "smolvm",
        required_operations: %w[egress_policy preview_tunnel]
      }),
      headers: broker_json_headers
    assert_response :ok
    assert_equal "nomad-pool", response.parsed_body["compute_surface"]
    assert_equal ComputeSurfaceContract::MANDATORY_OPERATIONS, response.parsed_body.dig("operations", "mandatory")
    assert_includes response.parsed_body.dig("operations", "optional"), "preview_tunnel"

    # Placement rejects when no surface advertises a required optional operation
    post "/v1/surfaces/place",
      params: JSON.generate({
        workload: "sandbox",
        runtime: "kata",
        required_operations: %w[suspend wake]
      }),
      headers: broker_json_headers
    assert_response :service_unavailable
    assert_equal "no_qualifying_surface", response.parsed_body["error"]

    # Mandatory contract lifecycle on local-box: create -> state -> write_file -> read_file -> exec_bounded -> terminate (idempotent)
    post "/v1/surfaces/local-box/operations/create",
      params: JSON.generate({sandbox_id: "sb-local-1", runtime: "smolvm", identity: "id-1"}),
      headers: broker_json_headers
    assert_response :ok
    assert_equal "running", response.parsed_body.dig("result", "state")

    post "/v1/surfaces/local-box/operations/state",
      params: JSON.generate({sandbox_id: "sb-local-1"}),
      headers: broker_json_headers
    assert_response :ok
    assert_equal "running", response.parsed_body.dig("result", "state")

    post "/v1/surfaces/local-box/operations/write_file",
      params: JSON.generate({sandbox_id: "sb-local-1", path: "hello.txt", content: "world"}),
      headers: broker_json_headers
    assert_response :ok
    assert_equal 5, response.parsed_body.dig("result", "bytes_written")

    post "/v1/surfaces/local-box/operations/read_file",
      params: JSON.generate({sandbox_id: "sb-local-1", path: "hello.txt"}),
      headers: broker_json_headers
    assert_response :ok
    assert_equal "world", response.parsed_body.dig("result", "content")

    # exec_bounded enforces max_output_bytes truncation
    post "/v1/surfaces/local-box/operations/exec_bounded",
      params: JSON.generate({
        sandbox_id: "sb-local-1",
        command: ["/usr/bin/env", "python3", "-c", "print('A' * 500)"],
        timeout_ms: 5000,
        max_output_bytes: 32
      }),
      headers: broker_json_headers
    assert_response :ok
    assert_equal true, response.parsed_body.dig("result", "truncated")
    assert_equal false, response.parsed_body.dig("result", "timed_out")
    assert_operator response.parsed_body.dig("result", "stdout").bytesize, :<=, 32

    # exec_bounded enforces timeout_ms
    post "/v1/surfaces/local-box/operations/exec_bounded",
      params: JSON.generate({
        sandbox_id: "sb-local-1",
        command: ["/bin/sleep", "5"],
        timeout_ms: 150,
        max_output_bytes: 1024
      }),
      headers: broker_json_headers
    assert_response :ok
    assert_equal true, response.parsed_body.dig("result", "timed_out")

    # Unadvertised optional operation on local-box (preview_tunnel) returns structured unsupported_operation error
    post "/v1/surfaces/local-box/operations/preview_tunnel",
      params: JSON.generate({sandbox_id: "sb-local-1", port: 3000}),
      headers: broker_json_headers
    assert_response :unprocessable_entity
    err = response.parsed_body.fetch("error")
    assert_equal "unsupported_operation", err["reason_code"]
    assert_predicate err["message"], :present?
    assert_predicate err["corrective_action"], :present?

    # Idempotent terminate: first removes sandbox, second succeeds with already_absent=true
    post "/v1/surfaces/local-box/operations/terminate",
      params: JSON.generate({sandbox_id: "sb-local-1"}),
      headers: broker_json_headers
    assert_response :ok
    assert_equal "missing", response.parsed_body.dig("result", "state")
    assert_equal false, response.parsed_body.dig("result", "already_absent")

    post "/v1/surfaces/local-box/operations/terminate",
      params: JSON.generate({sandbox_id: "sb-local-1"}),
      headers: broker_json_headers
    assert_response :ok
    assert_equal "missing", response.parsed_body.dig("result", "state")
    assert_equal true, response.parsed_body.dig("result", "already_absent")

    post "/v1/surfaces/local-box/operations/state",
      params: JSON.generate({sandbox_id: "sb-local-1"}),
      headers: broker_json_headers
    assert_response :ok
    assert_equal "missing", response.parsed_body.dig("result", "state")
  end

  test "out-of-process JSON-RPC plugin runs in isolated env without broker secrets, verifies digest, and scrubs structured errors" do
    plugin_path = write_mock_plugin("modal_plugin.py")
    plugin_sha256 = Digest::SHA256.file(plugin_path).hexdigest

    # 1. Provisioner rejects raw credentials during surface enrollment (SEC-SURFACE-PLUGIN-BOUNDARY)
    post "/v1/surfaces",
      params: JSON.generate({
        id: "modal-us",
        kind: "elastic",
        tier: "elastic",
        runtimes: %w[cloud],
        optional_operations: %w[prepare_image],
        credential: "sk-live-super-secret-provider-key",
        plugin: {path: plugin_path, sha256: plugin_sha256}
      }),
      headers: broker_json_headers
    assert_response :unprocessable_entity
    assert_equal "credentials_forbidden_in_provisioner", response.parsed_body.dig("error", "reason_code")

    # 2. Enroll non-secret surface descriptor with verified plugin digest
    post "/v1/surfaces",
      params: JSON.generate({
        id: "modal-us",
        kind: "elastic",
        tier: "elastic",
        runtimes: %w[cloud],
        os: "linux",
        arch: "amd64",
        optional_operations: %w[prepare_image],
        plugin: {path: plugin_path, sha256: plugin_sha256}
      }),
      headers: broker_json_headers
    assert_response :created
    assert_equal %w[prepare_image], response.parsed_body.dig("surface", "operations", "optional")

    # Set sentinel broker env vars in parent process to verify plugin NEVER inherits them
    prev_broker_secret = ENV["BROKER_MASTER_SECRET"]
    prev_db_url = ENV["BROKER_DATABASE_PATH"]
    ENV["BROKER_MASTER_SECRET"] = "top-secret-broker-key"
    ENV["BROKER_DATABASE_PATH"] = "/var/lib/broker/private.sqlite3"

    begin
      # 3. Invoke plugin `create` with per-operation sealed credential envelope
      sealed_envelope = {
        "v" => 1,
        "surface" => "modal-us",
        "operation" => "create",
        "operation_id" => "op-123",
        "ciphertext" => "sealed-op-only-payload"
      }
      post "/v1/surfaces/modal-us/operations/create",
        params: JSON.generate({
          params: {sandbox_id: "sb-modal-1", runtime: "cloud"},
          sealed_operation_credential: sealed_envelope
        }),
        headers: broker_json_headers
      assert_response :ok
      result = response.parsed_body.fetch("result")
      assert_equal "running", result["state"]
      assert_equal "untrusted-provisioner", result["boundary"]
      assert_equal true, result["received_sealed_credential"]
      assert_equal "op-123", result["sealed_operation_id"]
      assert_equal false, result["saw_broker_env"], "plugin must never inherit broker/provisioner env vars"
      refute_includes result["env_keys"], "BROKER_MASTER_SECRET"
      refute_includes result["env_keys"], "BROKER_DATABASE_PATH"
      refute_includes result["env_keys"], "PROVISIONER_DATA_DIR"
      assert_includes result["env_keys"], "AP_SURFACE_ID"
      assert_includes result["env_keys"], "AP_PLUGIN_BOUNDARY"

      # 4. Unadvertised optional operation (`suspend`) fails closed without calling plugin
      post "/v1/surfaces/modal-us/operations/suspend",
        params: JSON.generate({sandbox_id: "sb-modal-1"}),
        headers: broker_json_headers
      assert_response :unprocessable_entity
      assert_equal "unsupported_operation", response.parsed_body.dig("error", "reason_code")

      # 5. Structured error scrubbing: plugin tries to leak Bearer token, API key, prompt, and raw HTML/JSON body
      post "/v1/surfaces/modal-us/operations/exec_bounded",
        params: JSON.generate({
          sandbox_id: "sb-modal-1",
          command: ["trigger-leaky-error"]
        }),
        headers: broker_json_headers
      assert_response :service_unavailable
      err = response.parsed_body.fetch("error")
      assert_equal "capacity_exhausted", err["reason_code"]
      assert_equal 15.0, err["retry_after_seconds"]
      assert_predicate err["corrective_action"], :present?
      refute_includes err["message"], "sk-secretprovider999999"
      refute_includes err["message"], "Bearer eyJleaked"
      refute_includes err["message"], "<html>"
      refute_includes err["message"], "confidential user prompt"
      refute_includes err["corrective_action"], "ghp_1234567890abcdef"

      # 6. Transport failure / crash on `state` MUST NOT infer `missing`
      post "/v1/surfaces/modal-us/operations/state",
        params: JSON.generate({sandbox_id: "crash-now"}),
        headers: broker_json_headers
      assert_response :bad_gateway
      err = response.parsed_body.fetch("error")
      assert_equal "plugin_crashed", err["reason_code"]
      assert_nil response.parsed_body["result"]

      # 7. Tampered plugin binary fails SHA-256 verification before spawn
      File.write(plugin_path, "#!/bin/sh\necho tampered\n")
      post "/v1/surfaces/modal-us/operations/state",
        params: JSON.generate({sandbox_id: "sb-modal-1"}),
        headers: broker_json_headers
      assert_response :forbidden
      assert_equal "unauthorized_operation", response.parsed_body.dig("error", "reason_code")
    ensure
      prev_broker_secret.nil? ? ENV.delete("BROKER_MASTER_SECRET") : ENV["BROKER_MASTER_SECRET"] = prev_broker_secret
      prev_db_url.nil? ? ENV.delete("BROKER_DATABASE_PATH") : ENV["BROKER_DATABASE_PATH"] = prev_db_url
    end
  end

  private

  def broker_json_headers
    {
      "Authorization" => "Bearer #{BROKER_TOKEN}",
      "Content-Type" => "application/json"
    }
  end

  def write_mock_plugin(filename)
    path = File.join(@data_dir, filename)
    File.write(path, <<~PYTHON)
      #!/usr/bin/env python3
      import json, os, sys

      raw = sys.stdin.readline()
      req = json.loads(raw)
      req_id = req["id"]
      method = req["method"]
      params = req.get("params", {})

      if method == "surface.state" and params.get("sandbox_id") == "crash-now":
          sys.exit(2)

      if method == "surface.exec_bounded" and params.get("command") == ["trigger-leaky-error"]:
          resp = {
              "jsonrpc": "2.0",
              "id": req_id,
              "error": {
                  "code": -32001,
                  "message": "Upstream failed with Bearer eyJleaked and sk-secretprovider999999 prompt=confidential user prompt <html>raw body</html>",
                  "data": {
                      "reason_code": "capacity_exhausted",
                      "corrective_action": "Retry later without ghp_1234567890abcdef",
                      "retry_after_seconds": 15
                  }
              }
          }
          print(json.dumps(resp))
          sys.exit(0)

      if method == "surface.create":
          sealed = params.get("sealed_operation_credential")
          env_keys = sorted(os.environ.keys())
          saw_broker = any(k.startswith("BROKER_") or k.startswith("PROVISIONER_") for k in env_keys)
          resp = {
              "jsonrpc": "2.0",
              "id": req_id,
              "result": {
                  "sandbox_id": params.get("sandbox_id"),
                  "state": "running",
                  "boundary": os.environ.get("AP_PLUGIN_BOUNDARY"),
                  "received_sealed_credential": sealed is not None,
                  "sealed_operation_id": sealed.get("operation_id") if isinstance(sealed, dict) else None,
                  "saw_broker_env": saw_broker,
                  "env_keys": env_keys
              }
          }
          print(json.dumps(resp))
          sys.exit(0)

      print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"state": "running"}}))
    PYTHON
    FileUtils.chmod(0o700, path)
    path
  end
end
