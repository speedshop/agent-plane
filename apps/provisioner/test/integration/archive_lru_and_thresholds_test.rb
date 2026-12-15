require "test_helper"
require "fileutils"

class ArchiveLruAndThresholdsTest < ActionDispatch::IntegrationTest
  self.use_transactional_tests = false

  SECRET = "test-sandbox-capability-secret"
  PROVISIONER_TOKEN = "test-provisioner-admin-token"

  ENV_KEYS = %w[
    PROVISIONER_DATA_DIR
    PROVISIONER_SANDBOX_CAPABILITY_SECRET
    PROVISIONER_TOKEN
    SANDBOX_IDLE_SUSPEND_SECONDS
    HARNESS_IDLE_SUSPEND_SECONDS
    ARCHIVE_AFTER_SECONDS
    DISK_HIGH_WATER_PERCENT
    ARCHIVED_SESSION_REINVOCATION_POLICY
  ].freeze

  setup do
    @data_dir = Dir.mktmpdir("provisioner-archive-lru-test-")
    @prev_env = ENV_KEYS.each_with_object({}) { |k, acc| acc[k] = ENV[k] }
    ENV["PROVISIONER_DATA_DIR"] = @data_dir
    ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"] = SECRET
    ENV["PROVISIONER_TOKEN"] = PROVISIONER_TOKEN
    %w[
      SANDBOX_IDLE_SUSPEND_SECONDS
      HARNESS_IDLE_SUSPEND_SECONDS
      ARCHIVE_AFTER_SECONDS
      DISK_HIGH_WATER_PERCENT
      ARCHIVED_SESSION_REINVOCATION_POLICY
    ].each { |k| ENV.delete(k) }

    ComputeSurfaceRegistry.reset!
    ManagedSandbox.delete_all
    SandboxArtifact.delete_all
  end

  teardown do
    ManagedSandbox.find_each do |sb|
      SandboxMcpService.cancel_sandbox_record!(sb)
    end
    ManagedSandbox.delete_all
    SandboxArtifact.delete_all
    ComputeSurfaceRegistry.reset!

    @prev_env.each do |k, v|
      v.nil? ? ENV.delete(k) : ENV[k] = v
    end
    FileUtils.rm_rf(@data_dir)
  end

  def issue_token(overrides = {})
    payload = {
      "session_id" => "sess-archive-lru",
      "compartment" => "engineering",
      "project" => "demo",
      "repository" => "speedshop/demo",
      "max_cpus" => 4,
      "max_memory_mib" => 4096,
      "max_concurrent" => 10,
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

  def create_suspended_sandbox(name:, session_id:, surface_id: "local-fast", last_activity_at:, suspended_at:, archive_timeout_seconds: nil, pinned_snapshot_id: nil, transcript_content: nil)
    token = issue_token("session_id" => session_id)
    created = call_tool("create_sandbox", {"name" => name}, token: token)
    assert_equal false, created["isError"]
    sandbox_id = created.dig("structuredContent", "sandbox_id")

    record = ManagedSandbox.find_by!(sandbox_id: sandbox_id)
    harness_dir = File.join(@data_dir, "harness-state", sandbox_id)
    FileUtils.mkdir_p(harness_dir)
    File.write(File.join(harness_dir, "session.state"), "saved-harness-conversation-state")
    if transcript_content
      File.write(File.join(harness_dir, "transcript.jsonl"), transcript_content)
    end

    post "/v1/managed_sandboxes/#{sandbox_id}/suspend", headers: admin_headers
    assert_response :ok

    record.reload
    record.update!(
      compute_surface: surface_id,
      last_activity_at: last_activity_at,
      suspended_at: suspended_at,
      archive_timeout_seconds: archive_timeout_seconds,
      pinned_snapshot_id: pinned_snapshot_id,
      harness_state_dir: harness_dir
    )
    record.reload
  end

  test "resolves lifecycle thresholds with plane env defaults, per-surface overrides, and per-template overrides" do
    ENV["SANDBOX_IDLE_SUSPEND_SECONDS"] = "600"
    ENV["HARNESS_IDLE_SUSPEND_SECONDS"] = "1200"
    ENV["ARCHIVE_AFTER_SECONDS"] = "7200"
    ENV["DISK_HIGH_WATER_PERCENT"] = "85"
    ENV["ARCHIVED_SESSION_REINVOCATION_POLICY"] = "refuse"

    surface = ComputeSurface.from_h(
      "id" => "edge-nvme",
      "kind" => "local",
      "runtimes" => %w[smolvm],
      "disk_high_water_percent" => 70,
      "sandbox_idle_suspend_seconds" => 450,
      "archive_after_seconds" => 3600
    )
    ComputeSurfaceRegistry.configure!([surface])

    plane_only = LifecycleThresholds.resolve
    assert_equal 600, plane_only[:sandbox_idle_suspend_seconds]
    assert_equal 1200, plane_only[:harness_idle_suspend_seconds]
    assert_equal 7200, plane_only[:archive_after_seconds]
    assert_equal 85, plane_only[:disk_high_water_percent]
    assert_equal "refuse", plane_only[:archived_session_reinvocation_policy]

    with_surface = LifecycleThresholds.resolve(surface: "edge-nvme")
    assert_equal 450, with_surface[:sandbox_idle_suspend_seconds]
    assert_equal 1200, with_surface[:harness_idle_suspend_seconds]
    assert_equal 3600, with_surface[:archive_after_seconds]
    assert_equal 70, with_surface[:disk_high_water_percent]

    template_override = {
      "lifecycle" => {
        "sandbox_idle_suspend_seconds" => 300,
        "harness_idle_suspend_seconds" => 900,
        "archive_after_seconds" => 1800,
        "archived_reinvocation" => "resume"
      }
    }
    with_both = LifecycleThresholds.resolve(template: template_override, surface: surface)
    assert_equal 300, with_both[:sandbox_idle_suspend_seconds]
    assert_equal 900, with_both[:harness_idle_suspend_seconds]
    assert_equal 1800, with_both[:archive_after_seconds]
    assert_equal 70, with_both[:disk_high_water_percent]
    assert_equal "resume", with_both[:archived_session_reinvocation_policy]

    # Surfaces API exposes configured surface thresholds
    broker_auth = Rails.application.config.x.provisioner.broker_authorization
    get "/v1/surfaces", headers: {"Authorization" => broker_auth}
    assert_response :ok
    surfaces = JSON.parse(response.body).fetch("surfaces")
    assert_equal 70, surfaces.first["disk_high_water_percent"]
    assert_equal 3600, surfaces.first["archive_after_seconds"]
  end

  test "reap_archive archives suspended sandboxes past archive threshold, preserves hosted transcript, deletes disk and harness state, and releases pinned snapshot" do
    surface = ComputeSurface.from_h(
      "id" => "local-archive-test",
      "kind" => "local",
      "runtimes" => %w[smolvm],
      "archive_after_seconds" => 3600
    )
    ComputeSurfaceRegistry.configure!([surface])

    now = Time.current
    transcript_payload = "{\"role\":\"user\",\"content\":\"preserve this hosted transcript before cleanup\"}\n"

    expired = create_suspended_sandbox(
      name: "expired-suspended",
      session_id: "sess-expired",
      surface_id: "local-archive-test",
      last_activity_at: now - 5000.seconds,
      suspended_at: now - 4000.seconds,
      pinned_snapshot_id: "snap-demo-v1",
      transcript_content: transcript_payload
    )

    recent = create_suspended_sandbox(
      name: "recent-suspended",
      session_id: "sess-recent",
      surface_id: "local-archive-test",
      last_activity_at: now - 1000.seconds,
      suspended_at: now - 600.seconds,
      pinned_snapshot_id: "snap-demo-v2"
    )

    custom_short = create_suspended_sandbox(
      name: "custom-short-archive",
      session_id: "sess-custom",
      surface_id: "local-archive-test",
      last_activity_at: now - 400.seconds,
      suspended_at: now - 300.seconds,
      archive_timeout_seconds: 120,
      pinned_snapshot_id: "snap-demo-v3"
    )

    # Also keep a running sandbox to ensure reap_archive never touches running sandboxes
    running_token = issue_token("session_id" => "sess-running-untouched")
    running_id = call_tool("create_sandbox", {"name" => "running-box"}, token: running_token)
      .dig("structuredContent", "sandbox_id")
    running = ManagedSandbox.find_by!(sandbox_id: running_id)
    running.update!(compute_surface: "local-archive-test", pinned_snapshot_id: "snap-running")

    post "/v1/managed_sandboxes/reap_archive", headers: admin_headers
    assert_response :ok
    body = JSON.parse(response.body)

    assert_equal 2, body["count"]
    assert_includes body["archived_sandboxes"], expired.sandbox_id
    assert_includes body["archived_sandboxes"], custom_short.sandbox_id
    refute_includes body["archived_sandboxes"], recent.sandbox_id
    refute_includes body["archived_sandboxes"], running.sandbox_id

    expired.reload
    assert_equal "archived", expired.status
    assert_equal "archive_threshold_exceeded", expired.archive_reason
    assert_nil expired.pinned_snapshot_id
    assert expired.archived_at.present?
    assert expired.transcript_preserved_at.present?
    refute Dir.exist?(expired.workspace_dir)
    refute Dir.exist?(expired.harness_state_dir)

    # Durable transcript preserved before disk & harness state deletion
    durable_path = SandboxLifecycleService.durable_transcript_path(expired)
    assert File.file?(durable_path)
    preserved = JSON.parse(File.read(durable_path))
    assert_equal expired.session_id, preserved["session_id"]
    assert_equal "archive_threshold_exceeded", preserved["archive_reason"]
    assert_equal transcript_payload, preserved["content"]

    # Recent suspended and running sandboxes remain intact with their pinned snapshots
    recent.reload
    assert_equal "suspended", recent.status
    assert_equal "snap-demo-v2", recent.pinned_snapshot_id
    assert Dir.exist?(recent.workspace_dir)

    running.reload
    assert_equal "running", running.status
    assert_equal "snap-running", running.pinned_snapshot_id
    assert Dir.exist?(running.workspace_dir)
  end

  test "evict_disk_pressure evicts LRU suspended sandboxes first until below surface high-water mark without touching running sandboxes" do
    surface = ComputeSurface.from_h(
      "id" => "nomad-pool-a",
      "kind" => "nomad",
      "runtimes" => %w[smolvm],
      "disk_high_water_percent" => 80
    )
    ComputeSurfaceRegistry.configure!([surface])

    now = Time.current
    oldest = create_suspended_sandbox(
      name: "lru-oldest",
      session_id: "sess-lru-1",
      surface_id: "nomad-pool-a",
      last_activity_at: now - 3000.seconds,
      suspended_at: now - 2500.seconds,
      pinned_snapshot_id: "snap-1",
      transcript_content: "{\"role\":\"assistant\",\"content\":\"lru-1 transcript\"}\n"
    )
    middle = create_suspended_sandbox(
      name: "lru-middle",
      session_id: "sess-lru-2",
      surface_id: "nomad-pool-a",
      last_activity_at: now - 2000.seconds,
      suspended_at: now - 1500.seconds,
      pinned_snapshot_id: "snap-2"
    )
    newest = create_suspended_sandbox(
      name: "lru-newest",
      session_id: "sess-lru-3",
      surface_id: "nomad-pool-a",
      last_activity_at: now - 500.seconds,
      suspended_at: now - 200.seconds,
      pinned_snapshot_id: "snap-3"
    )

    # Running sandbox with even older activity MUST NOT be touched
    running_token = issue_token("session_id" => "sess-running-old")
    running_id = call_tool("create_sandbox", {"name" => "running-old"}, token: running_token)
      .dig("structuredContent", "sandbox_id")
    running = ManagedSandbox.find_by!(sandbox_id: running_id)
    running.update!(
      compute_surface: "nomad-pool-a",
      last_activity_at: now - 9000.seconds,
      pinned_snapshot_id: "snap-running"
    )

    # Below threshold: no eviction
    post "/v1/managed_sandboxes/evict_disk_pressure",
      params: JSON.generate({"surface_id" => "nomad-pool-a", "disk_usage_percent" => 75}),
      headers: admin_headers
    assert_response :ok
    below = JSON.parse(response.body)
    assert_equal 0, below["count"]
    assert_equal [], below["evicted_sandboxes"]

    # Above high-water (92% >= 80%), reclaiming 8% per sandbox -> needs 2 evictions (92 -> 84 -> 76 < 80)
    post "/v1/managed_sandboxes/evict_disk_pressure",
      params: JSON.generate({
        "surface_id" => "nomad-pool-a",
        "disk_usage_percent" => 92,
        "reclaimed_percent_per_sandbox" => 8
      }),
      headers: admin_headers
    assert_response :ok
    result = JSON.parse(response.body)

    assert_equal "nomad-pool-a", result["surface_id"]
    assert_equal 80, result["high_water_percent"]
    assert_equal 2, result["count"]
    assert_equal [oldest.sandbox_id, middle.sandbox_id], result["evicted_sandboxes"]
    assert_equal 76.0, result["remaining_usage_percent"]

    # Oldest and middle were archived in LRU order, disks & harness state deleted, snapshots released, transcript preserved
    oldest.reload
    middle.reload
    newest.reload
    running.reload

    assert_equal "archived", oldest.status
    assert_equal "disk_pressure_lru", oldest.archive_reason
    assert_nil oldest.pinned_snapshot_id
    refute Dir.exist?(oldest.workspace_dir)
    refute Dir.exist?(oldest.harness_state_dir)
    assert File.file?(SandboxLifecycleService.durable_transcript_path(oldest))

    assert_equal "archived", middle.status
    assert_equal "disk_pressure_lru", middle.archive_reason
    assert_nil middle.pinned_snapshot_id
    refute Dir.exist?(middle.workspace_dir)

    # Newest suspended sandbox and running sandbox were untouched
    assert_equal "suspended", newest.status
    assert_equal "snap-3", newest.pinned_snapshot_id
    assert Dir.exist?(newest.workspace_dir)

    assert_equal "running", running.status
    assert_equal "snap-running", running.pinned_snapshot_id
    assert Dir.exist?(running.workspace_dir)
  end
end
