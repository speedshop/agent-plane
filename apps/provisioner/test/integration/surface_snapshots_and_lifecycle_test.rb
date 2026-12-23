# frozen_string_literal: true

require "test_helper"
require "digest"
require "fileutils"
require "json"
require "tmpdir"

class SurfaceSnapshotsAndLifecycleTest < ActionDispatch::IntegrationTest
  include SignedLeaseFixture

  self.use_transactional_tests = false

  setup do
    @data_dir = Dir.mktmpdir("ap-surface-phase3-")
    @plugin_dir = Dir.mktmpdir("ap-surface-phase3-plugin-")
    @state_dir = File.join(@plugin_dir, "state")
    FileUtils.mkdir_p(@state_dir)

    @prev_data_dir = ENV["PROVISIONER_DATA_DIR"]
    ENV["PROVISIONER_DATA_DIR"] = @data_dir
    @prev_provisioner_config = Rails.application.config.x.provisioner
    Rails.application.config.x.provisioner = configure("/tmp/unused-surface-phase3.sock")
    ComputeSurfaceRecord.delete_all
    SurfaceSnapshot.delete_all
    ManagedSandbox.delete_all
    SandboxOperation.delete_all
    ComputeSurfaceRegistry.reset!

    @plugin_path, @plugin_sha = build_lifecycle_plugin(@plugin_dir, @state_dir)
    ComputeSurfaceRegistry.configure!([
      ComputeSurface.from_h(
        "id" => "exedev",
        "kind" => "plugin",
        "tier" => "elastic",
        "runtimes" => ["exedev"],
        "os" => "linux",
        "arch" => "amd64",
        "operations" => %w[create state exec_bounded read_file write_file terminate suspend wake snapshot egress_policy],
        "plugin" => {
          "protocol" => "jsonrpc-2.0",
          "command" => [@plugin_path],
          "sha256" => @plugin_sha
        }
      )
    ])
  end

  teardown do
    Rails.application.config.x.provisioner = @prev_provisioner_config
    ComputeSurfaceRecord.delete_all
    SurfaceSnapshot.delete_all
    ManagedSandbox.delete_all
    SandboxOperation.delete_all
    ComputeSurfaceRegistry.reset!
    if @prev_data_dir.nil?
      ENV.delete("PROVISIONER_DATA_DIR")
    else
      ENV["PROVISIONER_DATA_DIR"] = @prev_data_dir
    end
    FileUtils.rm_rf(@data_dir) if @data_dir && Dir.exist?(@data_dir)
    FileUtils.rm_rf(@plugin_dir) if @plugin_dir && Dir.exist?(@plugin_dir)
  end

  test "snapshot build seals and publishes atomically, passes current snapshot on create, and GC retires unpinned snapshots" do
    surface = ComputeSurfaceRegistry.default.find("exedev")
    svc = SurfaceSnapshotService.new

    snap1 = svc.seal_and_publish!(
      surface: surface,
      project: "demo",
      compartment: "personal",
      runtime: "exedev",
      build_sandbox_id: "build-1"
    )
    assert_equal "current", snap1.status
    assert_equal snap1.snapshot_id, SurfaceSnapshotService.current_for(surface_id: "exedev", project: "demo", compartment: "personal", runtime: "exedev").snapshot_id
    assert_nil SurfaceSnapshotService.current_for(surface_id: "exedev", project: "demo", compartment: "other", runtime: "exedev")
    svc.seal_and_publish!(surface: surface, project: "demo", compartment: "other", runtime: "exedev", build_sandbox_id: "other-build")
    assert_equal "current", snap1.reload.status

    pinned_sb = ManagedSandbox.create!(
      sandbox_id: SecureRandom.hex(16),
      session_id: "sess-snap",
      mode: "interactive",
      status: "running",
      compute_surface: "exedev",
      pinned_snapshot_id: snap1.snapshot_id
    )

    snap2 = svc.seal_and_publish!(
      surface: surface,
      project: "demo",
      compartment: "personal",
      runtime: "exedev",
      build_sandbox_id: "build-2"
    )
    assert_equal "superseded", snap1.reload.status
    assert_equal "current", snap2.status

    assert_empty svc.gc!(surface: surface), "pinned superseded snapshot must not be GC'd"

    pinned_sb.update!(status: "archived")
    retired = svc.gc!(surface: surface)
    assert_equal [snap1.snapshot_id], retired
    assert_equal "retired", snap1.reload.status
  end

  test "SandboxLifecycleService suspend, wake, and archive dispatch to plugin surface" do
    surface = ComputeSurfaceRegistry.default.find("exedev")
    sb_id = SecureRandom.hex(16)
    ComputeSurfaceAdapter.new(surface).invoke!(operation: "create", params: {"sandbox_id" => sb_id, "runtime" => "exedev"})

    sb = ManagedSandbox.create!(
      sandbox_id: sb_id,
      session_id: "sess-life",
      mode: "interactive",
      status: "running",
      compute_surface: "exedev",
      endpoint_url: "sandbox://#{sb_id}"
    )

    SandboxLifecycleService.suspend!(sb)
    assert_equal "suspended", sb.reload.status
    assert_equal "stopped", File.read(File.join(@state_dir, sb_id, "state")).strip

    SandboxLifecycleService.wake!(sb)
    assert_equal "running", sb.reload.status
    assert_equal "running", File.read(File.join(@state_dir, sb_id, "state")).strip

    SandboxLifecycleService.archive!(sb, reason: "explicit")
    assert_equal "archived", sb.reload.status
    refute Dir.exist?(File.join(@state_dir, sb_id))
  end

  test "signed snapshot build and egress_policy invoke plugin operations" do
    now = Time.now.to_i
    build_id = SecureRandom.hex(16)
    build_lease = sign({
      "aud" => "exedev",
      "jti" => SecureRandom.hex(16),
      "sub" => build_id,
      "iat" => now,
      "exp" => now + 300,
      "repository" => "acme/demo",
      "cpus" => 1,
      "memory_mib" => 1024,
      "snapshot" => {"project" => "demo", "compartment" => "personal", "build" => true},
      "resume_script" => "exit 1",
      "network" => {"mode" => "public", "allow_hosts" => [], "allow_patterns" => [], "allow_private" => [], "deny_cidrs" => []}
    })

    post "/v1/sandboxes",
      params: JSON.generate({"lease" => build_lease}),
      headers: {"Authorization" => "Bearer #{BROKER_TOKEN}", "Content-Type" => "application/json"}
    assert_response :ok
    scope = JSON.parse(File.read(File.join(@state_dir, "scope-#{build_id}.json")))
    assert_equal({"project" => "demo", "compartment" => "personal"}, scope)
    published_id = response.parsed_body["snapshot_id"]
    assert published_id.present?
    assert_equal published_id, SurfaceSnapshotService.current_for(surface_id: "exedev", project: "demo", compartment: "personal", runtime: "exedev").snapshot_id
    assert File.exist?(File.join(@state_dir, "egress-#{build_id}.json")), "egress_policy must be invoked for non-none network"
  end

  private

  def build_lifecycle_plugin(dir, state_dir)
    path = File.join(dir, "exedev-lifecycle-plugin")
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

      result = case method
      when "create"
        File.write(File.join(STATE_DIR, "scope-\#{sb_id}.json"), JSON.generate(params.slice("project", "compartment")))
        FileUtils.mkdir_p(sb_dir)
        File.write(File.join(sb_dir, "state"), "running")
        {"sandbox_id" => sb_id, "state" => "running"}
      when "state"
        st = File.exist?(File.join(sb_dir, "state")) ? File.read(File.join(sb_dir, "state")).strip : "missing"
        {"sandbox_id" => sb_id, "state" => st}
      when "suspend"
        File.write(File.join(sb_dir, "state"), "stopped")
        {"sandbox_id" => sb_id, "state" => "stopped"}
      when "wake"
        File.write(File.join(sb_dir, "state"), "running")
        {"sandbox_id" => sb_id, "state" => "running"}
      when "snapshot"
        snap_id = "snap-\#{sb_id}"
        FileUtils.mkdir_p(File.join(STATE_DIR, snap_id))
        {"snapshot_id" => snap_id, "status" => "sealed"}
      when "egress_policy"
        File.write(File.join(STATE_DIR, "egress-\#{sb_id}.json"), JSON.generate(params["network"]))
        {"sandbox_id" => sb_id, "status" => "applied"}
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
