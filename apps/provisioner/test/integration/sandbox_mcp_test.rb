require "test_helper"
require "digest"
require "fileutils"

class SandboxMcpTest < ActionDispatch::IntegrationTest
  self.use_transactional_tests = false

  SECRET = "test-sandbox-capability-secret"
  PROVISIONER_TOKEN = "test-provisioner-admin-token"

  setup do
    @data_dir = Dir.mktmpdir("provisioner-mcp-test-")
    @prev_env = {
      "PROVISIONER_DATA_DIR" => ENV["PROVISIONER_DATA_DIR"],
      "PROVISIONER_SANDBOX_CAPABILITY_SECRET" => ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"],
      "PROVISIONER_TOKEN" => ENV["PROVISIONER_TOKEN"],
      "PROVISIONER_MAX_ARTIFACT_BYTES" => ENV["PROVISIONER_MAX_ARTIFACT_BYTES"]
    }
    ENV["PROVISIONER_DATA_DIR"] = @data_dir
    ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"] = SECRET
    ENV["PROVISIONER_TOKEN"] = PROVISIONER_TOKEN
    ENV.delete("PROVISIONER_MAX_ARTIFACT_BYTES")

    ManagedSandbox.delete_all
    SandboxArtifact.delete_all
  end

  teardown do
    ManagedSandbox.where(status: ManagedSandbox::ACTIVE_STATUSES).find_each do |sb|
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
      "session_id" => "sess-alpha",
      "compartment" => "engineering",
      "project" => "demo",
      "repository" => "speedshop/demo",
      "max_cpus" => 4,
      "max_memory_mib" => 4096,
      "max_concurrent" => 4,
      "allowed_features" => %w[docker browser],
      "broker_id" => "broker-1",
      "exp" => Time.now.to_i + 300
    }.merge(overrides)
    SandboxCapabilityToken.sign(payload, secret: SECRET)
  end

  def mcp_post(body, token:)
    headers = {"Content-Type" => "application/json"}
    headers["Authorization"] = "Bearer #{token}" if token
    post "/mcp/sandbox", params: JSON.generate(body), headers: headers
    JSON.parse(response.body)
  end

  def call_tool(name, arguments = {}, token: issue_token)
    res = mcp_post(
      {"jsonrpc" => "2.0", "id" => 1, "method" => "tools/call", "params" => {"name" => name, "arguments" => arguments}},
      token: token
    )
    assert_response :success
    res.fetch("result")
  end

  test "initialize, tools/list, and 401 on missing, tampered, or expired token" do
    post "/mcp/sandbox", params: JSON.generate({"jsonrpc" => "2.0", "id" => 1, "method" => "initialize"}), headers: {"Content-Type" => "application/json"}
    assert_response :unauthorized
    assert_equal "Bearer", response.headers["WWW-Authenticate"]

    bad_token = "#{issue_token[0..-3]}00"
    mcp_post({"jsonrpc" => "2.0", "id" => 1, "method" => "initialize"}, token: bad_token)
    assert_response :unauthorized

    expired_token = issue_token("exp" => Time.now.to_i - 10)
    mcp_post({"jsonrpc" => "2.0", "id" => 1, "method" => "initialize"}, token: expired_token)
    assert_response :unauthorized

    token = issue_token
    init_res = mcp_post({"jsonrpc" => "2.0", "id" => 42, "method" => "initialize"}, token: token)
    assert_response :success
    assert_equal "2.0", init_res["jsonrpc"]
    assert_equal 42, init_res["id"]
    assert_equal "2024-11-05", init_res.dig("result", "protocolVersion")
    assert_equal "agent-plane-sandbox", init_res.dig("result", "serverInfo", "name")

    list_res = mcp_post({"jsonrpc" => "2.0", "id" => 43, "method" => "tools/list"}, token: token)
    assert_response :success
    tool_names = list_res.dig("result", "tools").map { |t| t["name"] }.sort
    expected_tools = %w[
      cancel_sandbox
      create_sandbox
      exec
      list_sandboxes
      read_file
      read_sandbox_artifact
      sandbox_logs
      wait_sandbox
      write_file
    ].sort
    assert_equal expected_tools, tool_names
  end

  test "interactive default sandbox supports write_file, read_file, edit, exec, and rejects path traversal" do
    token = issue_token

    created = call_tool("create_sandbox", {"name" => "dev-box"}, token: token)
    assert_equal false, created["isError"]
    sb = created["structuredContent"]
    assert_equal "interactive", sb["mode"]
    assert_equal "running", sb["status"]
    assert_equal true, sb["is_default"]
    assert sb["endpoint_url"].present?

    wr = call_tool("write_file", {"path" => "app/hello.txt", "content" => "line1\nhello world\nline3\n"}, token: token)
    assert_equal false, wr["isError"]
    assert_equal 24, wr.dig("structuredContent", "bytes_written")

    rd = call_tool("read_file", {"path" => "app/hello.txt"}, token: token)
    assert_equal false, rd["isError"]
    assert_equal "line1\nhello world\nline3\n", rd.dig("structuredContent", "content")

    rd_slice = call_tool("read_file", {"path" => "app/hello.txt", "offset" => 2, "limit" => 1}, token: token)
    assert_equal "hello world\n", rd_slice.dig("structuredContent", "content")

    ed = call_tool("write_file", {"path" => "app/hello.txt", "old_text" => "hello world", "new_text" => "hello agent-plane"}, token: token)
    assert_equal false, ed["isError"]

    ex = call_tool("exec", {"command" => "cat app/hello.txt"}, token: token)
    assert_equal false, ex["isError"]
    assert_equal 0, ex.dig("structuredContent", "exit_code")
    assert_equal "line1\nhello agent-plane\nline3\n", ex.dig("structuredContent", "stdout")

    trav_read = call_tool("read_file", {"path" => "../../etc/passwd"}, token: token)
    assert_equal true, trav_read["isError"]
    assert_equal "invalid_path", trav_read.dig("structuredContent", "error")

    trav_write = call_tool("write_file", {"path" => "../escape.txt", "content" => "nope"}, token: token)
    assert_equal true, trav_write["isError"]
    assert_equal "invalid_path", trav_write.dig("structuredContent", "error")

    call_tool("exec", {"command" => "ln -s /etc/hosts evil_link"}, token: token)
    sym_read = call_tool("read_file", {"path" => "evil_link"}, token: token)
    assert_equal true, sym_read["isError"]
    assert_equal "invalid_path", sym_read.dig("structuredContent", "error")
  end

  test "ephemeral scratch git handoff passes uncommitted edits to isolated child sandbox without mutating parent" do
    token = issue_token

    default_sb = call_tool("create_sandbox", {"name" => "workspace"}, token: token)["structuredContent"]
    call_tool("write_file", {"path" => "feature.rb", "content" => "puts 'uncommitted v1'\n"}, token: token)

    child_res = call_tool(
      "create_sandbox",
      {
        "name" => "test-runner",
        "command" => "cat feature.rb && echo 'child-mutation' > feature.rb && echo 'extra' > child_only.txt",
        "wait_seconds" => 10
      },
      token: token
    )
    assert_equal false, child_res["isError"]
    child = child_res["structuredContent"]
    assert_equal "finished", child["status"]
    assert_equal 0, child["exit_code"]
    assert child["ref"].start_with?("refs/scratch/")

    logs = call_tool("sandbox_logs", {"sandbox_id" => child["sandbox_id"]}, token: token)["structuredContent"]
    assert_includes logs["output"], "uncommitted v1"

    parent_file = call_tool("read_file", {"path" => "feature.rb", "sandbox_id" => default_sb["sandbox_id"]}, token: token)["structuredContent"]
    assert_equal "puts 'uncommitted v1'\n", parent_file["content"]

    child_only = call_tool("read_file", {"path" => "child_only.txt", "sandbox_id" => default_sb["sandbox_id"]}, token: token)
    assert_equal true, child_only["isError"]
    assert_equal "not_found", child_only.dig("structuredContent", "error")

    git_status = call_tool("exec", {"command" => "git status --porcelain"}, token: token)["structuredContent"]
    assert_includes git_status["stdout"], "?? feature.rb"
  end

  test "artifacts are captured before teardown on both passing and failing commands, and size cap is enforced" do
    token = issue_token

    pass_sb = call_tool(
      "create_sandbox",
      {
        "command" => "mkdir -p reports && printf 'all tests passed\\n' > reports/summary.txt",
        "artifacts" => ["reports/*.txt"],
        "wait_seconds" => 10
      },
      token: token
    )["structuredContent"]
    assert_equal "finished", pass_sb["status"]
    assert_equal 0, pass_sb["exit_code"]
    assert_equal 1, pass_sb["artifacts"].length
    assert_equal "reports/summary.txt", pass_sb["artifacts"].first["path"]

    record = ManagedSandbox.find_by!(sandbox_id: pass_sb["sandbox_id"])
    refute Dir.exist?(record.workspace_dir), "oneshot workspace_dir should be deleted after teardown"

    art = call_tool("read_sandbox_artifact", {"sandbox_id" => pass_sb["sandbox_id"], "path" => "reports/summary.txt"}, token: token)["structuredContent"]
    assert_equal "all tests passed\n", art["content"]
    assert_equal "utf-8", art["encoding"]
    assert_equal Digest::SHA256.hexdigest("all tests passed\n"), art["sha256"]
    assert_equal true, art["untrusted"]

    fail_sb = call_tool(
      "create_sandbox",
      {
        "command" => "mkdir -p out && printf 'failure trace\\n' > out/error.log && exit 1",
        "artifacts" => ["out/*.log"],
        "wait_seconds" => 10
      },
      token: token
    )["structuredContent"]
    assert_equal "failed", fail_sb["status"]
    assert_equal 1, fail_sb["exit_code"]

    fail_art = call_tool("read_sandbox_artifact", {"sandbox_id" => fail_sb["sandbox_id"], "path" => "out/error.log"}, token: token)["structuredContent"]
    assert_equal "failure trace\n", fail_art["content"]
    assert_equal true, fail_art["untrusted"]

    ENV["PROVISIONER_MAX_ARTIFACT_BYTES"] = "50"
    capped_sb = call_tool(
      "create_sandbox",
      {
        "command" => "printf 'small' > a.txt && dd if=/dev/zero bs=100 count=1 2>/dev/null | tr '\\0' 'x' > b.txt",
        "artifacts" => ["*.txt"],
        "wait_seconds" => 10
      },
      token: token
    )["structuredContent"]
    assert_equal "finished", capped_sb["status"]
    captured_paths = capped_sb["artifacts"].map { |a| a["path"] }
    assert_includes captured_paths, "a.txt"
    warnings = capped_sb["artifacts"].select { |a| a["warning"].present? }
    assert warnings.any?, "expected size cap warning in artifact manifest"
  end

  test "supersede_key cancels older active sandbox and frees concurrency slot" do
    token = issue_token("max_concurrent" => 1)

    first = call_tool(
      "create_sandbox",
      {"command" => "sleep 30", "supersede_key" => "test-suite"},
      token: token
    )["structuredContent"]
    assert_includes ManagedSandbox::ACTIVE_STATUSES, first["status"]

    blocked = call_tool("create_sandbox", {"command" => "echo hi"}, token: token)
    assert_equal true, blocked["isError"]
    assert_equal "concurrency_limit_exceeded", blocked.dig("structuredContent", "error")

    second = call_tool(
      "create_sandbox",
      {"command" => "echo superseded-ok", "supersede_key" => "test-suite", "wait_seconds" => 10},
      token: token
    )["structuredContent"]
    assert_equal "finished", second["status"]
    assert_equal 0, second["exit_code"]

    first_after = ManagedSandbox.find_by!(sandbox_id: first["sandbox_id"])
    assert_equal "cancelled", first_after.status
  end

  test "grant enforces allowed_features, max_cpus, and max_memory_mib" do
    token = issue_token("allowed_features" => ["docker"], "max_cpus" => 2, "max_memory_mib" => 1024)

    bad_feat = call_tool("create_sandbox", {"command" => "echo hi", "features" => ["gpu"]}, token: token)
    assert_equal true, bad_feat["isError"]
    assert_equal "feature_not_allowed", bad_feat.dig("structuredContent", "error")

    bad_cpu = call_tool("create_sandbox", {"command" => "echo hi", "resources" => {"cpus" => 8}}, token: token)
    assert_equal true, bad_cpu["isError"]
    assert_equal "resource_limit_exceeded", bad_cpu.dig("structuredContent", "error")

    bad_mem = call_tool("create_sandbox", {"command" => "echo hi", "resources" => {"memory_mib" => 8192}}, token: token)
    assert_equal true, bad_mem["isError"]
    assert_equal "resource_limit_exceeded", bad_mem.dig("structuredContent", "error")
  end

  test "sandbox_logs with until unblocks on readiness pattern and wait_sandbox waits for terminal state" do
    token = issue_token

    sb = call_tool(
      "create_sandbox",
      {"command" => "echo booting; sleep 0.15; echo READY_ON_PORT_3000; sleep 0.4; echo done"},
      token: token
    )["structuredContent"]

    logs = call_tool(
      "sandbox_logs",
      {"sandbox_id" => sb["sandbox_id"], "until" => "READY_ON_PORT_\\d+", "timeout_seconds" => 10},
      token: token
    )["structuredContent"]
    assert_equal true, logs["matched"]
    assert_includes logs["output"], "READY_ON_PORT_3000"

    waited = call_tool(
      "wait_sandbox",
      {"sandbox_ids" => [sb["sandbox_id"]], "timeout_seconds" => 10},
      token: token
    )["structuredContent"]
    assert_equal false, waited["timed_out"]
    assert_equal "finished", waited["sandboxes"].first["status"]

    tail_logs = call_tool("sandbox_logs", {"sandbox_id" => sb["sandbox_id"], "tail" => 1}, token: token)["structuredContent"]
    assert_equal "done\n", tail_logs["output"]
  end

  test "cross-session isolation blocks Session B from accessing Session A sandboxes and artifacts" do
    token_a = issue_token("session_id" => "sess-a")
    token_b = issue_token("session_id" => "sess-b")

    sb_a = call_tool("create_sandbox", {"name" => "a-interactive"}, token: token_a)["structuredContent"]
    call_tool("write_file", {"path" => "secret.txt", "content" => "top-secret"}, token: token_a)

    oneshot_a = call_tool(
      "create_sandbox",
      {"command" => "printf 'artifact-a' > out.txt", "artifacts" => ["out.txt"], "wait_seconds" => 10},
      token: token_a
    )["structuredContent"]

    list_b = call_tool("list_sandboxes", {}, token: token_b)["structuredContent"]
    assert_empty list_b["sandboxes"]

    %w[exec read_file write_file cancel_sandbox wait_sandbox sandbox_logs read_sandbox_artifact].each do |tool|
      args = case tool
      when "exec" then {"sandbox_id" => sb_a["sandbox_id"], "command" => "id"}
      when "read_file" then {"sandbox_id" => sb_a["sandbox_id"], "path" => "secret.txt"}
      when "write_file" then {"sandbox_id" => sb_a["sandbox_id"], "path" => "secret.txt", "content" => "hacked"}
      when "cancel_sandbox" then {"sandbox_id" => sb_a["sandbox_id"]}
      when "wait_sandbox" then {"sandbox_ids" => [oneshot_a["sandbox_id"]]}
      when "sandbox_logs" then {"sandbox_id" => oneshot_a["sandbox_id"]}
      when "read_sandbox_artifact" then {"sandbox_id" => oneshot_a["sandbox_id"], "path" => "out.txt"}
      end

      res = call_tool(tool, args, token: token_b)
      assert_equal true, res["isError"], "Session B should be denied #{tool} on Session A's sandbox"
      assert_equal "not_found", res.dig("structuredContent", "error")
    end
  end

  test "POST /v1/sessions/:session_id/revoke requires auth, cancels active sandboxes, and cleans up scratch git store" do
    token = issue_token("session_id" => "sess-revoke")

    default_sb = call_tool("create_sandbox", {"name" => "interactive"}, token: token)["structuredContent"]
    call_tool("write_file", {"path" => "a.txt", "content" => "hello"}, token: token)
    running_sb = call_tool("create_sandbox", {"command" => "sleep 30"}, token: token)["structuredContent"]

    scratch_repo = ScratchGitStore.bare_repo_path("sess-revoke")
    assert Dir.exist?(scratch_repo), "expected scratch git bare repo to exist"

    post "/v1/sessions/sess-revoke/revoke"
    assert_response :unauthorized

    post "/v1/sessions/sess-revoke/revoke", headers: {"Authorization" => "Bearer #{PROVISIONER_TOKEN}"}
    assert_response :success
    body = JSON.parse(response.body)
    assert_equal "sess-revoke", body["session_id"]
    assert_equal true, body["scratch_git_cleaned"]
    assert_includes body["cancelled_sandboxes"], default_sb["sandbox_id"]
    assert_includes body["cancelled_sandboxes"], running_sb["sandbox_id"]

    assert_equal "cancelled", ManagedSandbox.find_by!(sandbox_id: default_sb["sandbox_id"]).status
    assert_equal "cancelled", ManagedSandbox.find_by!(sandbox_id: running_sb["sandbox_id"]).status
    refute Dir.exist?(scratch_repo), "scratch git bare repo should be deleted on revoke"
  end

  test "exec injects live AP_HARNESS and AP_MODEL from capability token across mid-session model switches" do
    token_v1 = issue_token("session_id" => "sess-env", "harness" => "claude", "model" => "claude-sonnet-4-6")
    sb = call_tool("create_sandbox", {"name" => "interactive"}, token: token_v1)["structuredContent"]

    res1 = call_tool(
      "exec",
      {"sandbox_id" => sb["sandbox_id"], "command" => 'printf "%s|%s" "$AP_HARNESS" "$AP_MODEL"'},
      token: token_v1
    )["structuredContent"]
    assert_equal 0, res1["exit_code"]
    assert_equal "claude|claude-sonnet-4-6", res1["stdout"]

    token_v2 = issue_token("session_id" => "sess-env", "harness" => "claude", "model" => "claude-opus-4-6")
    res2 = call_tool(
      "exec",
      {"sandbox_id" => sb["sandbox_id"], "command" => 'printf "%s|%s" "$AP_HARNESS" "$AP_MODEL"'},
      token: token_v2
    )["structuredContent"]
    assert_equal 0, res2["exit_code"]
    assert_equal "claude|claude-opus-4-6", res2["stdout"]
  end

  test "interactive exec and oneshot commands run real bash with SHELL=/bin/bash" do
    token = issue_token("session_id" => "sess-bash")
    sb = call_tool("create_sandbox", {"name" => "bash-box"}, token: token)["structuredContent"]

    bash_probe = <<~'SH'
      set -o pipefail
      ! (false | true)
      test -n "$BASH_VERSION"
      printf '%s|%s|%s' "$SHELL" "$(echo {a,b})" "$(cat <(printf ok))"
    SH

    exec_res = call_tool(
      "exec",
      {"sandbox_id" => sb["sandbox_id"], "command" => bash_probe},
      token: token
    )["structuredContent"]
    assert_equal 0, exec_res["exit_code"], "stderr: #{exec_res["stderr"]}"
    assert_equal "/bin/bash|a b|ok", exec_res["stdout"]

    oneshot = call_tool(
      "create_sandbox",
      {"name" => "bash-oneshot", "command" => bash_probe, "wait_seconds" => 10},
      token: token
    )["structuredContent"]
    assert_equal "finished", oneshot["status"]
    assert_equal 0, oneshot["exit_code"]
    logs = call_tool("sandbox_logs", {"sandbox_id" => oneshot["sandbox_id"]}, token: token)["structuredContent"]
    assert_equal "/bin/bash|a b|ok", logs["output"]
  end
end
