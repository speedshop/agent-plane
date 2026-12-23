# frozen_string_literal: true

require "test_helper"
require "digest"
require "fileutils"
require "json"
require "tmpdir"

class SurfaceLiveDispatchAndReconciliationTest < ActionDispatch::IntegrationTest
  include SignedLeaseFixture

  self.use_transactional_tests = false

  setup do
    @data_dir = Dir.mktmpdir("ap-surface-live-")
    @plugin_dir = Dir.mktmpdir("ap-surface-plugin-")
    @state_dir = File.join(@plugin_dir, "state")
    FileUtils.mkdir_p(@state_dir)

    @prev_data_dir = ENV["PROVISIONER_DATA_DIR"]
    ENV["PROVISIONER_DATA_DIR"] = @data_dir
    @prev_provisioner_config = Rails.application.config.x.provisioner
    Rails.application.config.x.provisioner = configure("/tmp/unused-surface-live.sock")
    ComputeSurfaceRecord.delete_all
    ManagedSandbox.delete_all
    SandboxOperation.delete_all
    SandboxArtifact.delete_all
    ComputeSurfaceRegistry.reset!

    @plugin_path, @plugin_sha = build_real_plugin_binary(@plugin_dir, @state_dir)
  end

  teardown do
    Rails.application.config.x.provisioner = @prev_provisioner_config
    ComputeSurfaceRecord.delete_all
    ManagedSandbox.delete_all
    SandboxOperation.delete_all
    SandboxArtifact.delete_all
    ComputeSurfaceRegistry.reset!
    if @prev_data_dir.nil?
      ENV.delete("PROVISIONER_DATA_DIR")
    else
      ENV["PROVISIONER_DATA_DIR"] = @prev_data_dir
    end
    FileUtils.rm_rf(@data_dir) if @data_dir && Dir.exist?(@data_dir)
    FileUtils.rm_rf(@plugin_dir) if @plugin_dir && Dir.exist?(@plugin_dir)
  end

  test "enrolled compute surfaces persist across registry restarts" do
    post "/v1/surfaces",
      params: JSON.generate(exedev_surface_descriptor),
      headers: broker_json_headers
    assert_response :created

    ComputeSurfaceRegistry.reset!

    get "/v1/surfaces", headers: {"Authorization" => "Bearer #{BROKER_TOKEN}"}
    assert_response :ok
    ids = response.parsed_body.fetch("surfaces").map { |s| s["id"] }
    assert_includes ids, "exedev"
  end

  test "operation-based placement supports harness-only and sandbox-only surfaces plus tier filtering" do
    ComputeSurfaceRegistry.configure!([
      ComputeSurface.new(
        id: "control-plane-harness",
        kind: "local",
        tier: "owned",
        os: "linux",
        arch: "amd64",
        operations: %w[place_harness]
      ),
      ComputeSurface.from_h(exedev_surface_descriptor)
    ])

    placement_service = SurfacePlacementService.new

    harness_pick = placement_service.place!(workload: "harness")
    assert_equal "control-plane-harness", harness_pick[:surface].id

    sandbox_pick = placement_service.place!(
      workload: "sandbox",
      runtime: "exedev",
      required_operations: ComputeSurfaceContract.required_operations_for(workload: "sandbox", mode: "interactive")
    )
    assert_equal "exedev", sandbox_pick[:surface].id

    assert_raises(SurfacePlacementService::NoQualifyingSurfaceError) do
      placement_service.place!(workload: "sandbox", runtime: "exedev", required_tier: "owned")
    end
  end

  test "SandboxMcpService dispatches interactive and oneshot sandboxes end-to-end through plugin surface" do
    ComputeSurfaceRegistry.configure!([ComputeSurface.from_h(exedev_surface_descriptor)])

    grant = {
      "session_id" => "sess-plugin-1",
      "compartment" => "personal",
      "project" => "demo",
      "repository" => "acme/demo",
      "compute_surfaces" => ["exedev"],
      "runtime" => "exedev",
      "network" => "none",
      "max_cpus" => 4,
      "max_memory_mib" => 4096
    }
    service = SandboxMcpService.new(grant)

    created = service.call_tool("create_sandbox", {"name" => "dev", "resources" => {"cpus" => 1, "memory_mib" => 1024}})
    sandbox_id = created.fetch("sandbox_id")
    assert_equal "running", created["status"]
    assert_equal "exedev", created["compute_surface"]

    write_res = service.call_tool("write_file", {"sandbox_id" => sandbox_id, "path" => "notes.txt", "content" => "hello plugin"})
    assert_equal 12, write_res["bytes_written"]

    edit_res = service.call_tool("write_file", {
      "sandbox_id" => sandbox_id,
      "path" => "notes.txt",
      "old_text" => "plugin",
      "new_text" => "exedev"
    })
    assert_equal 12, edit_res["bytes_written"]

    read_res = service.call_tool("read_file", {"sandbox_id" => sandbox_id, "path" => "notes.txt"})
    assert_equal "hello exedev", read_res["content"]

    exec_res = service.call_tool("exec", {"sandbox_id" => sandbox_id, "command" => "cat notes.txt"})
    assert_equal 0, exec_res["exit_code"]
    assert_equal "hello exedev", exec_res["stdout"]

    cancelled = service.call_tool("cancel_sandbox", {"sandbox_id" => sandbox_id})
    assert_equal "cancelled", cancelled["status"]
    refute Dir.exist?(File.join(@state_dir, sandbox_id)), "plugin sandbox must be terminated on cancel"

    oneshot = service.call_tool("create_sandbox", {
      "command" => "printf 'captured-body' > result.txt && echo oneshot-ok",
      "artifacts" => ["result.txt"],
      "wait_seconds" => 5
    })
    assert_equal "finished", oneshot["status"]
    assert_equal 0, oneshot["exit_code"]

    artifact = service.call_tool("read_sandbox_artifact", {"sandbox_id" => oneshot["sandbox_id"], "path" => "result.txt"})
    assert_equal "captured-body", artifact["content"]
    refute Dir.exist?(File.join(@state_dir, oneshot["sandbox_id"])), "oneshot plugin sandbox must terminate after completion"
  end

  test "signed SandboxesController requests dispatch to plugin surfaces without ap-runtime socket" do
    post "/v1/surfaces",
      params: JSON.generate(exedev_surface_descriptor),
      headers: broker_json_headers
    assert_response :created

    now = Time.now.to_i
    sandbox_id = SecureRandom.hex(16)
    lease = sign({
      "aud" => "exedev",
      "jti" => SecureRandom.hex(16),
      "sub" => sandbox_id,
      "iat" => now,
      "exp" => now + 300,
      "repository" => "acme/demo",
      "cpus" => 1,
      "memory_mib" => 1024,
      "command" => "echo signed-plugin-ok"
    })

    post "/v1/sandboxes",
      params: JSON.generate({"lease" => lease}),
      headers: broker_json_headers
    assert_response :ok
    assert_equal "exedev", response.parsed_body["surface_id"]
    assert_equal "exedev", SandboxOperation.find_by!(sandbox_id: sandbox_id).surface_id
    assert_equal 0, response.parsed_body["exit_code"]
    assert_equal "signed-plugin-ok\n", response.parsed_body["stdout"]
    create = JSON.parse(File.read(File.join(@state_dir, "#{sandbox_id}.create.json")))
    exec = JSON.parse(File.read(File.join(@state_dir, "#{sandbox_id}.exec_bounded.json")))
    assert_equal "acme/demo", create.fetch("repository")
    assert_equal now + 300, create.fetch("expires_at")
    assert_equal create.fetch("expires_at"), exec.fetch("expires_at")
    assert_operator exec.fetch("timeout_ms"), :>, 8_000
    assert_operator exec.fetch("timeout_ms"), :<=, 300_000
    assert_equal 256 * 1024, exec.fetch("max_output_bytes")

    ws_id = SecureRandom.hex(16)
    ws_lease = sign({
      "aud" => "exedev",
      "jti" => SecureRandom.hex(16),
      "sub" => ws_id,
      "iat" => now,
      "exp" => now + 300,
      "repository" => "acme/demo",
      "cpus" => 1,
      "memory_mib" => 1024,
      "workspace" => {
        "id" => ws_id,
        "session_id" => SecureRandom.hex(16),
        "project" => "demo",
        "compartment" => "personal",
        "resume_from" => nil,
        "token_sha256" => Digest::SHA256.hexdigest("tok")
      }
    })

    post "/v1/sandboxes",
      params: JSON.generate({"lease" => ws_lease}),
      headers: broker_json_headers
    assert_response :ok
    assert_equal "running", response.parsed_body["status"]

    get "/v1/sandboxes/#{ws_id}", headers: {"Authorization" => "Bearer #{BROKER_TOKEN}"}
    assert_response :ok
    assert_equal "running", response.parsed_body["status"]

    cancel_grant = sign(
      {"aud" => "exedev", "sub" => ws_id, "iat" => now, "exp" => now + 30},
      header: {alg: "EdDSA", typ: "ap-cancel+jwt"}
    )
    post "/v1/sandboxes/#{ws_id}/cancel",
      params: JSON.generate({"lease" => cancel_grant}),
      headers: broker_json_headers
    assert_response :ok
    assert_equal "exedev", SandboxOperation.find_by!(sandbox_id: ws_id).surface_id
    assert_equal "exedev", ComputeSurfaceRegistry.default.find("exedev").id
    refute Dir.exist?(File.join(@state_dir, ws_id)), "cancelled plugin workspace must be terminated"
  end

  test "reconcile terminates expired plugin sandboxes and marks missing ones failed" do
    post "/v1/surfaces",
      params: JSON.generate(exedev_surface_descriptor),
      headers: broker_json_headers
    assert_response :created

    surface = ComputeSurfaceRegistry.default.find("exedev")
    adapter = ComputeSurfaceAdapter.new(surface)

    expired_id = SecureRandom.hex(16)
    adapter.invoke!(operation: "create", params: {"sandbox_id" => expired_id, "runtime" => "exedev"})
    ManagedSandbox.create!(
      sandbox_id: expired_id,
      session_id: "sess-reconcile",
      mode: "interactive",
      status: "running",
      compute_surface: "exedev",
      expires_at: 2.minutes.ago
    )

    missing_id = SecureRandom.hex(16)
    ManagedSandbox.create!(
      sandbox_id: missing_id,
      session_id: "sess-reconcile",
      mode: "interactive",
      status: "running",
      compute_surface: "exedev",
      expires_at: 2.minutes.ago
    )

    post "/v1/surfaces/reconcile", headers: {"Authorization" => "Bearer #{BROKER_TOKEN}"}
    assert_response :ok
    assert_includes response.parsed_body["terminated"], expired_id
    assert_includes response.parsed_body["marked_missing"], missing_id
    assert_equal "cancelled", ManagedSandbox.find_by!(sandbox_id: expired_id).status
    assert_equal "failed", ManagedSandbox.find_by!(sandbox_id: missing_id).status
    refute Dir.exist?(File.join(@state_dir, expired_id))
  end

  test "plugin surface exec and oneshot dispatch run real bash with SHELL=/bin/bash" do
    ComputeSurfaceRegistry.configure!([ComputeSurface.from_h(exedev_surface_descriptor)])

    bash_probe = <<~'SH'
      set -o pipefail
      ! (false | true)
      test -n "$BASH_VERSION"
      printf '%s|%s|%s' "$SHELL" "$(echo {a,b})" "$(cat <(printf ok))"
    SH

    grant = {
      "session_id" => "sess-plugin-bash",
      "compartment" => "personal",
      "project" => "demo",
      "repository" => "acme/demo",
      "compute_surfaces" => ["exedev"],
      "runtime" => "exedev",
      "network" => "none",
      "max_cpus" => 4,
      "max_memory_mib" => 4096
    }
    service = SandboxMcpService.new(grant)

    created = service.call_tool("create_sandbox", {"name" => "bash-dev", "resources" => {"cpus" => 1, "memory_mib" => 1024}})
    exec_res = service.call_tool("exec", {"sandbox_id" => created.fetch("sandbox_id"), "command" => bash_probe})
    assert_equal 0, exec_res["exit_code"], "stderr: #{exec_res["stderr"]}"
    assert_equal "/bin/bash|a b|ok", exec_res["stdout"]

    oneshot = service.call_tool(
      "create_sandbox",
      {"name" => "bash-oneshot", "command" => bash_probe, "wait_seconds" => 10}
    )
    assert_equal "finished", oneshot["status"]
    assert_equal 0, oneshot["exit_code"]
    logs = service.call_tool("sandbox_logs", {"sandbox_id" => oneshot.fetch("sandbox_id")})
    assert_equal "/bin/bash|a b|ok", logs["output"]

    dispatcher = SurfaceSandboxDispatcher.new(configuration: Rails.application.config.x.provisioner)
    now = Time.now.to_i
    resp = dispatcher.create(
      "unused-lease",
      claims: {
        "aud" => "exedev",
        "cpus" => 1,
        "memory_mib" => 1024,
        "exp" => now + 60,
        "command" => bash_probe
      },
      sandbox_id: SecureRandom.hex(16)
    )
    assert_equal 200, resp.status
    body = JSON.parse(resp.body)
    assert_equal 0, body["exit_code"], "stderr: #{body["stderr"]}"
    assert_equal "/bin/bash|a b|ok", body["stdout"]
  end

  private

  def exedev_surface_descriptor
    {
      "id" => "exedev",
      "kind" => "plugin",
      "tier" => "elastic",
      "runtimes" => ["exedev"],
      "os" => "linux",
      "arch" => "amd64",
      "operations" => %w[create state exec_bounded read_file write_file terminate],
      "plugin" => {
        "protocol" => "jsonrpc-2.0",
        "command" => [@plugin_path],
        "sha256" => @plugin_sha
      }
    }
  end

  def broker_json_headers
    {
      "Authorization" => "Bearer #{BROKER_TOKEN}",
      "Content-Type" => "application/json"
    }
  end

  def build_real_plugin_binary(dir, state_dir)
    path = File.join(dir, "exedev-plugin")
    ruby_bin = RbConfig.ruby
    script = <<~RUBY
      #!#{ruby_bin}
      require "fileutils"
      require "json"
      require "open3"

      STATE_DIR = #{state_dir.inspect}
      req = JSON.parse($stdin.read)
      id = req["id"]
      method = req["method"].to_s.delete_prefix("surface.")
      params = req["params"] || {}
      sb_id = params["sandbox_id"].to_s
      sb_dir = File.join(STATE_DIR, sb_id)
      if %w[create exec_bounded].include?(method)
        File.write("\#{sb_dir}.\#{method}.json", JSON.generate(params.slice("repository", "expires_at", "timeout_ms", "max_output_bytes")))
      end

      result = case method
      when "capabilities"
        {"operations" => %w[create state exec_bounded read_file write_file terminate]}
      when "create"
        FileUtils.mkdir_p(sb_dir)
        {"sandbox_id" => sb_id, "state" => "running"}
      when "state"
        {"sandbox_id" => sb_id, "state" => Dir.exist?(sb_dir) ? "running" : "missing"}
      when "write_file"
        target = File.join(sb_dir, params.fetch("path"))
        FileUtils.mkdir_p(File.dirname(target))
        content = params.fetch("content").to_s
        File.write(target, content)
        {"sandbox_id" => sb_id, "path" => params["path"], "bytes_written" => content.bytesize}
      when "read_file"
        target = File.join(sb_dir, params.fetch("path"))
        content = File.read(target)
        {"sandbox_id" => sb_id, "path" => params["path"], "content" => content, "size_bytes" => content.bytesize}
      when "exec_bounded"
        out, err, status = Open3.capture3(*params.fetch("command"), chdir: sb_dir)
        {"sandbox_id" => sb_id, "exit_code" => status.exitstatus, "stdout" => out, "stderr" => err, "timed_out" => false, "truncated" => false}
      when "terminate"
        FileUtils.rm_rf(sb_dir)
        {"sandbox_id" => sb_id, "state" => "missing"}
      else
        raise "unsupported method: \#{method}"
      end

      $stdout.puts(JSON.generate({"jsonrpc" => "2.0", "id" => id, "result" => result}))
    RUBY
    File.write(path, script)
    FileUtils.chmod(0o755, path)
    [path, Digest::SHA256.file(path).hexdigest]
  end
end
