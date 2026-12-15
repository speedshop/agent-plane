require "test_helper"
require "fileutils"

class SandboxSuspendWakeTest < ActionDispatch::IntegrationTest
  self.use_transactional_tests = false

  SECRET = "test-sandbox-capability-secret"
  PROVISIONER_TOKEN = "test-provisioner-admin-token"

  setup do
    @data_dir = Dir.mktmpdir("provisioner-suspend-wake-test-")
    @prev_env = {
      "PROVISIONER_DATA_DIR" => ENV["PROVISIONER_DATA_DIR"],
      "PROVISIONER_SANDBOX_CAPABILITY_SECRET" => ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"],
      "PROVISIONER_TOKEN" => ENV["PROVISIONER_TOKEN"]
    }
    ENV["PROVISIONER_DATA_DIR"] = @data_dir
    ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"] = SECRET
    ENV["PROVISIONER_TOKEN"] = PROVISIONER_TOKEN

    ManagedSandbox.delete_all
    SandboxArtifact.delete_all
  end

  teardown do
    ManagedSandbox.find_each do |sb|
      SandboxMcpService.cancel_sandbox_record!(sb)
    end
    ManagedSandbox.delete_all
    SandboxArtifact.delete_all

    @prev_env.each do |k, v|
      v.nil? ? ENV.delete(k) : ENV[k] = v
    end
    FileUtils.rm_rf(@data_dir)
  end

  def issue_token(overrides = {})
    payload = {
      "session_id" => "sess-suspend-wake",
      "compartment" => "engineering",
      "project" => "demo",
      "repository" => "speedshop/demo",
      "max_cpus" => 4,
      "max_memory_mib" => 4096,
      "max_concurrent" => 4,
      "allowed_features" => %w[docker],
      "broker_id" => "broker-1",
      "exp" => Time.now.to_i + 300
    }.merge(overrides)
    SandboxCapabilityToken.sign(payload, secret: SECRET)
  end

  def call_tool(name, arguments = {}, token: issue_token)
    post "/mcp/sandbox",
      params: JSON.generate({
        "jsonrpc" => "2.0",
        "id" => 1,
        "method" => "tools/call",
        "params" => {"name" => name, "arguments" => arguments}
      }),
      headers: {
        "Content-Type" => "application/json",
        "Authorization" => "Bearer #{token}"
      }
    assert_response :success
    JSON.parse(response.body).fetch("result")
  end

  def admin_headers
    {
      "Content-Type" => "application/json",
      "Authorization" => "Bearer #{PROVISIONER_TOKEN}"
    }
  end

  test "lifecycle HTTP endpoints require provisioner authentication" do
    post "/v1/managed_sandboxes/reap_idle"
    assert_response :unauthorized
    assert_equal "Bearer", response.headers["WWW-Authenticate"]

    post "/v1/managed_sandboxes/nonexistent/suspend", headers: {"Authorization" => "Bearer wrong-token"}
    assert_response :unauthorized
  end

  test "suspend preserves workspace disk, clears live identity, and next tool call transparently wakes and runs resume hook" do
    token = issue_token

    created = call_tool("create_sandbox", {"name" => "dev-interactive"}, token: token)
    assert_equal false, created["isError"]
    sandbox_id = created.dig("structuredContent", "sandbox_id")
    initial_endpoint = created.dig("structuredContent", "endpoint_url")
    assert initial_endpoint.present?

    # Write user file and a project .agents/resume hook into the workspace
    wr = call_tool("write_file", {"path" => "notes/state.txt", "content" => "preserved across suspend\n"}, token: token)
    assert_equal false, wr["isError"]

    hook = call_tool("write_file", {
      "path" => ".agents/resume",
      "content" => "#!/bin/sh\necho woken >> resume_runs.log\n"
    }, token: token)
    assert_equal false, hook["isError"]

    record = ManagedSandbox.find_by!(sandbox_id: sandbox_id)
    workspace_dir = record.workspace_dir
    assert Dir.exist?(workspace_dir)

    # Drop a simulated live identity token file on disk to verify suspend clears it
    identity_file = File.join(workspace_dir, ".agent-plane-identity")
    File.write(identity_file, "live-secret-token")

    # Suspend via HTTP endpoint
    post "/v1/managed_sandboxes/#{sandbox_id}/suspend", headers: admin_headers
    assert_response :ok
    suspended_json = JSON.parse(response.body)
    assert_equal "suspended", suspended_json["status"]
    assert suspended_json["suspended_at"].present?
    assert_nil suspended_json["endpoint_url"]

    # Workspace disk and user file are preserved; live identity file is cleared
    assert Dir.exist?(workspace_dir)
    assert File.file?(File.join(workspace_dir, "notes/state.txt"))
    refute File.exist?(identity_file)

    # Next read_file transparently wakes the sandbox and reads the preserved file
    rd = call_tool("read_file", {"path" => "notes/state.txt"}, token: token)
    assert_equal false, rd["isError"]
    assert_equal "preserved across suspend\n", rd.dig("structuredContent", "content")

    record.reload
    assert_equal "running", record.status
    assert_nil record.suspended_at
    assert record.last_activity_at.present?
    assert record.endpoint_url.present?
    assert_not_equal initial_endpoint, record.endpoint_url

    # Resume hook ran on wake and exec works seamlessly
    ex = call_tool("exec", {"command" => "cat resume_runs.log"}, token: token)
    assert_equal false, ex["isError"]
    assert_equal 0, ex.dig("structuredContent", "exit_code")
    assert_equal "woken\n", ex.dig("structuredContent", "stdout")

    # Explicit suspend + explicit wake via HTTP endpoint
    post "/v1/managed_sandboxes/#{sandbox_id}/suspend", headers: admin_headers
    assert_response :ok
    assert_equal "suspended", ManagedSandbox.find_by!(sandbox_id: sandbox_id).status

    post "/v1/managed_sandboxes/#{sandbox_id}/wake", headers: admin_headers
    assert_response :ok
    woken_json = JSON.parse(response.body)
    assert_equal "running", woken_json["status"]
    assert_nil woken_json["suspended_at"]
    assert woken_json["endpoint_url"].present?
  end

  test "reap_idle suspends idle sandboxes and leaves recently-active sandboxes running" do
    token_idle = issue_token("session_id" => "sess-idle")
    token_active = issue_token("session_id" => "sess-active")
    token_custom = issue_token("session_id" => "sess-custom-timeout")

    idle_sb_id = call_tool("create_sandbox", {"name" => "idle-box"}, token: token_idle)
      .dig("structuredContent", "sandbox_id")
    active_sb_id = call_tool("create_sandbox", {"name" => "active-box"}, token: token_active)
      .dig("structuredContent", "sandbox_id")
    custom_sb_id = call_tool("create_sandbox", {"name" => "custom-box"}, token: token_custom)
      .dig("structuredContent", "sandbox_id")

    now = Time.current
    ManagedSandbox.find_by!(sandbox_id: idle_sb_id).update!(last_activity_at: now - 1200.seconds)
    ManagedSandbox.find_by!(sandbox_id: active_sb_id).update!(last_activity_at: now - 60.seconds)
    ManagedSandbox.find_by!(sandbox_id: custom_sb_id).update!(
      last_activity_at: now - 120.seconds,
      idle_timeout_seconds: 60
    )

    post "/v1/managed_sandboxes/reap_idle",
      params: JSON.generate({"idle_threshold_seconds" => 900}),
      headers: admin_headers
    assert_response :ok
    body = JSON.parse(response.body)

    assert_includes body["suspended_sandboxes"], idle_sb_id
    assert_includes body["suspended_sandboxes"], custom_sb_id
    refute_includes body["suspended_sandboxes"], active_sb_id
    assert_equal 2, body["count"]

    assert_equal "suspended", ManagedSandbox.find_by!(sandbox_id: idle_sb_id).status
    assert_equal "suspended", ManagedSandbox.find_by!(sandbox_id: custom_sb_id).status
    assert_equal "running", ManagedSandbox.find_by!(sandbox_id: active_sb_id).status
  end

  test "archive deletes workspace disk, marks archived, and refuses subsequent wake and exec" do
    token = issue_token

    created = call_tool("create_sandbox", {"name" => "disposable-box"}, token: token)
    sandbox_id = created.dig("structuredContent", "sandbox_id")
    call_tool("write_file", {"path" => "scratch.txt", "content" => "ephemeral"}, token: token)

    record = ManagedSandbox.find_by!(sandbox_id: sandbox_id)
    workspace_dir = record.workspace_dir
    assert Dir.exist?(workspace_dir)

    # Archive via HTTP endpoint
    post "/v1/managed_sandboxes/#{sandbox_id}/archive", headers: admin_headers
    assert_response :ok
    archived_json = JSON.parse(response.body)
    assert_equal "archived", archived_json["status"]
    assert archived_json["archived_at"].present?
    assert_nil archived_json["endpoint_url"]

    # Workspace disk is deleted cleanly
    refute Dir.exist?(workspace_dir)

    # Subsequent wake is refused with 409 conflict
    post "/v1/managed_sandboxes/#{sandbox_id}/wake", headers: admin_headers
    assert_response :conflict
    assert_equal "invalid_state", JSON.parse(response.body)["error"]

    # Subsequent exec targeting the archived sandbox is refused
    ex = call_tool("exec", {"sandbox_id" => sandbox_id, "command" => "ls"}, token: token)
    assert_equal true, ex["isError"]
    assert_equal "invalid_state", ex.dig("structuredContent", "error")

    # Subsequent read_file targeting the archived sandbox is refused
    rd = call_tool("read_file", {"sandbox_id" => sandbox_id, "path" => "scratch.txt"}, token: token)
    assert_equal true, rd["isError"]
    assert_equal "invalid_state", rd.dig("structuredContent", "error")
  end
end
