require "test_helper"
require "fileutils"

class SessionEndCleanupTest < ActionDispatch::IntegrationTest
  PROVISIONER_TOKEN = "prov-session-end-test-token-1234567890".freeze
  AUTH = {"Authorization" => "Bearer #{PROVISIONER_TOKEN}"}.freeze

  setup do
    @prev_token = ENV["PROVISIONER_TOKEN"]
    @prev_data_dir = ENV["PROVISIONER_DATA_DIR"]
    @tmp_dir = Dir.mktmpdir("ap-prov-session-end-")
    ENV["PROVISIONER_TOKEN"] = PROVISIONER_TOKEN
    ENV["PROVISIONER_DATA_DIR"] = @tmp_dir
    ManagedSandbox.delete_all
  end

  teardown do
    ManagedSandbox.delete_all
    FileUtils.rm_rf(@tmp_dir) if @tmp_dir
    @prev_token.nil? ? ENV.delete("PROVISIONER_TOKEN") : ENV["PROVISIONER_TOKEN"] = @prev_token
    @prev_data_dir.nil? ? ENV.delete("PROVISIONER_DATA_DIR") : ENV["PROVISIONER_DATA_DIR"] = @prev_data_dir
  end

  test "POST /v1/sessions/:session_id/revoke preserves durable transcript and deletes workspace, harness state, and pinned snapshot" do
    session_id = "sess-end-#{SecureRandom.hex(6)}"
    sandbox_id = "sbx-end-#{SecureRandom.hex(6)}"
    workspace_dir = File.join(@tmp_dir, "ws-#{sandbox_id}")
    harness_dir = File.join(@tmp_dir, "harness-#{sandbox_id}")
    FileUtils.mkdir_p(workspace_dir)
    FileUtils.mkdir_p(harness_dir)
    File.write(File.join(workspace_dir, "work.txt"), "workspace data")
    File.write(File.join(harness_dir, "transcript.jsonl"), "{\"role\":\"assistant\",\"content\":\"final durable reply\"}\n")

    sandbox = ManagedSandbox.create!(
      sandbox_id: sandbox_id,
      session_id: session_id,
      project: "test-project",
      compartment: "test-compartment",
      mode: "interactive",
      status: "running",
      workspace_dir: workspace_dir,
      harness_state_dir: harness_dir,
      pinned_snapshot_id: "snap-pinned-1",
      compute_surface: "nomad"
    )

    post "/v1/sessions/#{session_id}/revoke", headers: AUTH
    assert_response :ok
    assert_equal [sandbox_id], response.parsed_body["cancelled_sandboxes"]

    sandbox.reload
    assert_equal "cancelled", sandbox.status
    assert_nil sandbox.pinned_snapshot_id
    assert sandbox.transcript_preserved_at.present?
    refute Dir.exist?(workspace_dir)
    refute Dir.exist?(harness_dir)

    durable_path = SandboxLifecycleService.durable_transcript_path(sandbox)
    assert File.file?(durable_path)
    assert_includes File.read(durable_path), "final durable reply"
  end
end
