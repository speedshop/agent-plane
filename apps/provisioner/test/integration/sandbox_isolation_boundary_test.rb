# frozen_string_literal: true

require "test_helper"
require "fileutils"

# Integration tests verifying the Sandbox host isolation boundary oaths:
#   - SANDBOX-ISOLATION-BOUNDARY (spec/5_sandbox.md#sandbox)
#   - SEC-P21-SANDBOX-ISOLATION (SECURITY.md#isolation)
#   - SEC-P22-UNTRUSTED-CODE-ONLY-IN-SANDBOX (SECURITY.md#isolation)
#
# Proves that every untrusted execution path in Provisioner (exec, oneshot,
# .agents/setup, setup_script, .agents/resume, resume_script, .agents/services.yaml,
# and service ready_cmd) runs strictly inside an isolated OS/container sandbox,
# cannot access Provisioner secrets, files, processes, or other sandboxes
# (even within the same session), and fails closed if isolation is misconfigured.
class SandboxIsolationBoundaryTest < ActionDispatch::IntegrationTest
  include SignedLeaseFixture

  self.use_transactional_tests = false

  PROVISIONER_TOKEN = "secret-provisioner-admin-token-isolation-test"
  SECRET = "secret-sandbox-capability-key-isolation-test"

  setup do
    @data_dir = Dir.mktmpdir("provisioner-isolation-test-")
    @prev_env = {
      "PROVISIONER_DATA_DIR" => ENV["PROVISIONER_DATA_DIR"],
      "PROVISIONER_SANDBOX_CAPABILITY_SECRET" => ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"],
      "PROVISIONER_TOKEN" => ENV["PROVISIONER_TOKEN"],
      "PROVISIONER_SANDBOX_ISOLATION" => ENV["PROVISIONER_SANDBOX_ISOLATION"]
    }
    ENV["PROVISIONER_DATA_DIR"] = @data_dir
    ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"] = SECRET
    ENV["PROVISIONER_TOKEN"] = PROVISIONER_TOKEN
    ENV.delete("PROVISIONER_SANDBOX_ISOLATION")
    SandboxIsolationRunner.reset!

    @prev_provisioner_config = Rails.application.config.x.provisioner
    Rails.application.config.x.provisioner = configure("/tmp/unused-isolation.sock")

    # Drop a canary file in PROVISIONER_DATA_DIR outside any sandbox workspace
    @host_canary_path = File.join(@data_dir, "provisioner-host-canary.secret")
    File.write(@host_canary_path, "PROVISIONER_HOST_SECRET_CANARY")

    ManagedSandbox.delete_all
    SandboxArtifact.delete_all
  end

  teardown do
    ManagedSandbox.where(status: ManagedSandbox::ACTIVE_STATUSES).find_each do |sb|
      SandboxMcpService.cancel_sandbox_record!(sb)
    end
    ManagedSandbox.delete_all
    SandboxArtifact.delete_all
    Rails.application.config.x.provisioner = @prev_provisioner_config

    @prev_env.each do |k, v|
      v.nil? ? ENV.delete(k) : ENV[k] = v
    end
    SandboxIsolationRunner.reset!
    FileUtils.rm_rf(@data_dir)
  end

  def issue_token(overrides = {})
    now = Time.now.to_i
    payload = {
      "session_id" => "sess-iso-alpha",
      "compartment" => "engineering",
      "project" => "demo",
      "repository" => "speedshop/demo",
      "max_cpus" => 4,
      "max_memory_mib" => 4096,
      "max_concurrent" => 4,
      "allowed_features" => [],
      "broker_id" => "broker-1",
      "iat" => now,
      "exp" => now + 60
    }.merge(overrides)
    SandboxCapabilityToken.sign(payload, secret: SECRET)
  end

  def call_mcp_tool(name, arguments = {}, token: issue_token)
    post "/mcp/sandbox",
      params: JSON.generate({
        "jsonrpc" => "2.0",
        "id" => 1,
        "method" => "tools/call",
        "params" => {"name" => name, "arguments" => arguments}
      }),
      headers: {"Content-Type" => "application/json", "Authorization" => "Bearer #{token}"}
    assert_response :success
    JSON.parse(response.body).fetch("result")
  end

  test "exec is isolated from Provisioner env, Provisioner files, host processes, and other sandboxes (same and cross session)" do
    token_a = issue_token("session_id" => "sess-iso-a")
    token_b = issue_token("session_id" => "sess-iso-b")

    sb_a1 = call_mcp_tool("create_sandbox", {"name" => "a1"}, token: token_a).fetch("structuredContent")
    sb_a2 = call_mcp_tool("create_sandbox", {"name" => "a2"}, token: token_a).fetch("structuredContent")
    sb_b1 = call_mcp_tool("create_sandbox", {"name" => "b1"}, token: token_b).fetch("structuredContent")

    call_mcp_tool("write_file", {"sandbox_id" => sb_a2["sandbox_id"], "path" => "same_session_secret.txt", "content" => "SAME_SESSION_OTHER_SANDBOX_SECRET"}, token: token_a)
    call_mcp_tool("write_file", {"sandbox_id" => sb_b1["sandbox_id"], "path" => "other_session_secret.txt", "content" => "OTHER_SESSION_SANDBOX_SECRET"}, token: token_b)

    rec_a2 = ManagedSandbox.find_by!(sandbox_id: sb_a2["sandbox_id"])
    rec_b1 = ManagedSandbox.find_by!(sandbox_id: sb_b1["sandbox_id"])

    # 1. Environment variables: Provisioner secrets must not leak
    env_res = call_mcp_tool("exec", {"sandbox_id" => sb_a1["sandbox_id"], "command" => "env"}, token: token_a).fetch("structuredContent")
    assert_equal 0, env_res["exit_code"]
    refute_includes env_res["stdout"], PROVISIONER_TOKEN
    refute_includes env_res["stdout"], SECRET

    # 2. Cross-sandbox filesystem isolation (other session)
    cross_session = call_mcp_tool(
      "exec",
      {"sandbox_id" => sb_a1["sandbox_id"], "command" => "cat #{File.join(rec_b1.workspace_dir, "other_session_secret.txt")}"},
      token: token_a
    ).fetch("structuredContent")
    refute_equal 0, cross_session["exit_code"]
    refute_includes cross_session["stdout"], "OTHER_SESSION_SANDBOX_SECRET"

    # 3. Same-session sibling sandbox filesystem isolation
    same_session = call_mcp_tool(
      "exec",
      {"sandbox_id" => sb_a1["sandbox_id"], "command" => "cat #{File.join(rec_a2.workspace_dir, "same_session_secret.txt")}"},
      token: token_a
    ).fetch("structuredContent")
    refute_equal 0, same_session["exit_code"]
    refute_includes same_session["stdout"], "SAME_SESSION_OTHER_SANDBOX_SECRET"

    # 4. Provisioner host data directory isolation
    host_canary = call_mcp_tool(
      "exec",
      {"sandbox_id" => sb_a1["sandbox_id"], "command" => "cat #{@host_canary_path}"},
      token: token_a
    ).fetch("structuredContent")
    refute_equal 0, host_canary["exit_code"]
    refute_includes host_canary["stdout"], "PROVISIONER_HOST_SECRET_CANARY"

    # 5. Provisioner process isolation (cannot signal Provisioner PID)
    sig_res = call_mcp_tool(
      "exec",
      {"sandbox_id" => sb_a1["sandbox_id"], "command" => "kill -0 #{Process.pid}"},
      token: token_a
    ).fetch("structuredContent")
    refute_equal 0, sig_res["exit_code"], "sandbox must not be able to signal the Provisioner process"
  end

  test "oneshot commands, setup/resume hooks, and declared services run inside the isolated sandbox" do
    token = issue_token(
      "session_id" => "sess-iso-hooks",
      "setup_script" => "printf 'SETUP_TOK=%s\\n' \"$PROVISIONER_TOKEN\" > setup_probe.txt\n(cat #{@host_canary_path} 2>/dev/null || echo BLOCKED_HOST) >> setup_probe.txt\n",
      "resume_script" => "printf 'RESUME_TOK=%s\\n' \"$PROVISIONER_TOKEN\" > resume_probe.txt\n(cat #{@host_canary_path} 2>/dev/null || echo BLOCKED_HOST) >> resume_probe.txt\n"
    )

    # Interactive sandbox with setup_script, resume_script, and declared background service + ready_cmd
    created = call_mcp_tool(
      "create_sandbox",
      {
        "name" => "hook-and-svc-iso",
        "services" => [
          {
            "name" => "probe-svc",
            "command" => "printf 'SVC_TOK=%s\\n' \"$PROVISIONER_TOKEN\" > svc_probe.txt; (cat #{@host_canary_path} 2>/dev/null || echo SVC_BLOCKED) >> svc_probe.txt; echo READY; sleep 30",
            "until" => "READY",
            "ready_cmd" => "test -z \"$PROVISIONER_TOKEN\" && ! cat #{@host_canary_path} >/dev/null 2>&1"
          }
        ]
      },
      token: token
    )
    assert_equal false, created["isError"], "unexpected error: #{created.inspect}"
    sandbox_id = created.dig("structuredContent", "sandbox_id")

    setup_probe = call_mcp_tool("read_file", {"sandbox_id" => sandbox_id, "path" => "setup_probe.txt"}, token: token).dig("structuredContent", "content")
    refute_includes setup_probe, PROVISIONER_TOKEN
    refute_includes setup_probe, "PROVISIONER_HOST_SECRET_CANARY"
    assert_includes setup_probe, "BLOCKED_HOST"

    resume_probe = call_mcp_tool("read_file", {"sandbox_id" => sandbox_id, "path" => "resume_probe.txt"}, token: token).dig("structuredContent", "content")
    refute_includes resume_probe, PROVISIONER_TOKEN
    refute_includes resume_probe, "PROVISIONER_HOST_SECRET_CANARY"
    assert_includes resume_probe, "BLOCKED_HOST"

    svc_probe = call_mcp_tool("read_file", {"sandbox_id" => sandbox_id, "path" => "svc_probe.txt"}, token: token).dig("structuredContent", "content")
    refute_includes svc_probe, PROVISIONER_TOKEN
    refute_includes svc_probe, "PROVISIONER_HOST_SECRET_CANARY"
    assert_includes svc_probe, "SVC_BLOCKED"

    # Repo .agents/resume hook on suspend -> wake also runs isolated
    call_mcp_tool(
      "write_file",
      {
        "sandbox_id" => sandbox_id,
        "path" => ".agents/resume",
        "content" => "#!/bin/sh\nprintf 'WAKE_TOK=%s\\n' \"$PROVISIONER_TOKEN\" > wake_probe.txt\n(cat #{@host_canary_path} 2>/dev/null || echo WAKE_BLOCKED) >> wake_probe.txt\n"
      },
      token: token
    )
    sb = ManagedSandbox.find_by!(sandbox_id: sandbox_id)
    SandboxLifecycleService.suspend!(sb)
    SandboxLifecycleService.wake!(sb.reload)

    wake_probe = call_mcp_tool("read_file", {"sandbox_id" => sandbox_id, "path" => "wake_probe.txt"}, token: token).dig("structuredContent", "content")
    refute_includes wake_probe, PROVISIONER_TOKEN
    refute_includes wake_probe, "PROVISIONER_HOST_SECRET_CANARY"
    assert_includes wake_probe, "WAKE_BLOCKED"

    # Oneshot command runs isolated
    oneshot = call_mcp_tool(
      "create_sandbox",
      {
        "name" => "oneshot-iso",
        "command" => "printf 'ONESHOT_TOK=%s\\n' \"$PROVISIONER_TOKEN\"; (cat #{@host_canary_path} 2>/dev/null || echo ONESHOT_BLOCKED)",
        "wait_seconds" => 10
      },
      token: token
    ).fetch("structuredContent")
    assert_equal "finished", oneshot["status"]
    logs = call_mcp_tool("sandbox_logs", {"sandbox_id" => oneshot["sandbox_id"]}, token: token).dig("structuredContent", "output")
    refute_includes logs, PROVISIONER_TOKEN
    refute_includes logs, "PROVISIONER_HOST_SECRET_CANARY"
    assert_includes logs, "ONESHOT_BLOCKED"
  end

  test "SandboxIsolationRunner fails closed and refuses unisolated host execution modes" do
    token = issue_token("session_id" => "sess-iso-failclosed")
    created = call_mcp_tool("create_sandbox", {"name" => "fc-box"}, token: token).fetch("structuredContent")
    sandbox_id = created["sandbox_id"]

    %w[host none disabled unsafe].each do |bad_mode|
      ENV["PROVISIONER_SANDBOX_ISOLATION"] = bad_mode
      SandboxIsolationRunner.reset!

      res = call_mcp_tool("exec", {"sandbox_id" => sandbox_id, "command" => "echo should-not-run"}, token: token)
      assert_equal true, res["isError"], "expected error for PROVISIONER_SANDBOX_ISOLATION=#{bad_mode}"
      assert_equal "isolation_unavailable", res.dig("structuredContent", "error")
    end
  end
end
