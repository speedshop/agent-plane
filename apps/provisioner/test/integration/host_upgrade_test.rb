# frozen_string_literal: true

require "test_helper"
require "digest"

class HostUpgradeTest < ActionDispatch::IntegrationTest
  include SignedLeaseFixture

  setup do
    @releases_dir = Dir.mktmpdir("provisioner-host-releases-")
    @previous_dir = ENV["PROVISIONER_HOST_RELEASES_DIR"]
    ENV["PROVISIONER_HOST_RELEASES_DIR"] = @releases_dir
    configure(File.join(@releases_dir, "runtime.sock"))
  end

  teardown do
    if @previous_dir.nil?
      ENV.delete("PROVISIONER_HOST_RELEASES_DIR")
    else
      ENV["PROVISIONER_HOST_RELEASES_DIR"] = @previous_dir
    end
    FileUtils.rm_rf(@releases_dir) if @releases_dir && Dir.exist?(@releases_dir)
  end

  test "non-disruptive compute host upgrade preserves running sandbox pins and switches new snapshots and sandboxes" do
    v1_payload = {
      "version" => "v1.0.0",
      "runtime_sha256" => Digest::SHA256.hexdigest("runtime-v1"),
      "sandbox_image_sha256" => Digest::SHA256.hexdigest("sandbox-v1"),
      "harness_images" => {
        "claude" => "sha256:#{Digest::SHA256.hexdigest("claude-v1")}",
        "pi" => "sha256:#{Digest::SHA256.hexdigest("pi-v1")}"
      }
    }

    post "/v1/host/upgrade",
      params: JSON.generate(v1_payload),
      headers: auth_headers
    assert_response :ok
    body = JSON.parse(response.body)
    assert_nil body["previous_version"]
    assert_equal "v1.0.0", body["active_version"]

    service = HostUpgradeService.new
    v1_scope = service.snapshot_scope_for(project: "acme/app", compartment: "default", repository: "acme/app")
    pin_a = service.pin_sandbox!(
      sandbox_id: "sb-running-a",
      cow_clone_path: "/var/lib/ap/sandboxes/sb-running-a/disk.raw",
      snapshot_scope: v1_scope
    )
    assert_equal "v1.0.0", pin_a["release_version"]

    v2_payload = {
      "version" => "v2.0.0",
      "runtime_sha256" => Digest::SHA256.hexdigest("runtime-v2"),
      "sandbox_image_sha256" => Digest::SHA256.hexdigest("sandbox-v2"),
      "harness_images" => {
        "claude" => "sha256:#{Digest::SHA256.hexdigest("claude-v2")}",
        "pi" => "sha256:#{Digest::SHA256.hexdigest("pi-v2")}"
      }
    }

    post "/v1/host/upgrade",
      params: JSON.generate(v2_payload),
      headers: auth_headers
    assert_response :ok
    upgrade = JSON.parse(response.body)
    assert_equal "v1.0.0", upgrade["previous_version"]
    assert_equal "v2.0.0", upgrade["active_version"]
    assert_equal ["sb-running-a"], upgrade["untouched_running_sandboxes"]

    # Running sandbox A stays pinned to v1 while current host release is v2.
    get "/v1/host/release", headers: {"Authorization" => "Bearer #{BROKER_TOKEN}"}
    assert_response :ok
    state = JSON.parse(response.body)
    assert_equal "v2.0.0", state.dig("current_release", "version")
    assert_equal 1, state["running_sandboxes"].size
    assert_equal "v1.0.0", state["running_sandboxes"].first["release_version"]

    # New snapshot builds and newly launched sandboxes use upgraded v2.
    v2_scope = service.snapshot_scope_for(project: "acme/app", compartment: "default", repository: "acme/app")
    refute_equal v1_scope, v2_scope
    pin_b = service.pin_sandbox!(
      sandbox_id: "sb-new-b",
      cow_clone_path: "/var/lib/ap/sandboxes/sb-new-b/disk.raw",
      snapshot_scope: v2_scope
    )
    assert_equal "v2.0.0", pin_b["release_version"]
    assert_equal v2_payload["harness_images"], pin_b["harness_images"]

    # GC retains v1 while sb-running-a is still running.
    post "/v1/host/gc", headers: {"Authorization" => "Bearer #{BROKER_TOKEN}"}
    assert_response :ok
    gc_before = JSON.parse(response.body)
    assert_empty gc_before["removed_versions"]
    assert_equal %w[v1.0.0 v2.0.0], gc_before["retained_versions"]

    # Once sb-running-a stops, GC reclaims v1 and keeps v2.
    service.stop_sandbox!(sandbox_id: "sb-running-a")
    post "/v1/host/gc", headers: {"Authorization" => "Bearer #{BROKER_TOKEN}"}
    assert_response :ok
    gc_after = JSON.parse(response.body)
    assert_equal ["v1.0.0"], gc_after["removed_versions"]
    assert_equal ["v2.0.0"], gc_after["retained_versions"]
  end

  test "host upgrade requires broker authorization and rejects invalid digests" do
    post "/v1/host/upgrade",
      params: JSON.generate({"version" => "v1.0.0"}),
      headers: {"Content-Type" => "application/json"}
    assert_response :unauthorized

    post "/v1/host/upgrade",
      params: JSON.generate({
        "version" => "v1.0.0",
        "runtime_sha256" => "not-a-sha256",
        "sandbox_image_sha256" => Digest::SHA256.hexdigest("sandbox-v1"),
        "harness_images" => {"claude" => "sha256:#{Digest::SHA256.hexdigest("claude-v1")}"}
      }),
      headers: auth_headers
    assert_response :unprocessable_entity
  end

  private

  def auth_headers
    {
      "Authorization" => "Bearer #{BROKER_TOKEN}",
      "Content-Type" => "application/json"
    }
  end
end
