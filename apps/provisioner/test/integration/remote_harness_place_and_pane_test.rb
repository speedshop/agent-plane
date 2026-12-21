# frozen_string_literal: true

require "test_helper"
require "base64"
require "digest"
require "fileutils"
require "json"
require "tmpdir"

class RemoteHarnessPlaceAndPaneTest < ActionDispatch::IntegrationTest
  include SignedLeaseFixture
  include HarnessLeaseFixture

  self.use_transactional_tests = false

  setup do
    @data_dir = Dir.mktmpdir("ap-remote-harness-")
    @plugin_dir = Dir.mktmpdir("ap-remote-harness-plugin-")
    @state_dir = File.join(@plugin_dir, "state")
    FileUtils.mkdir_p(@state_dir)

    @prev_data_dir = ENV["PROVISIONER_DATA_DIR"]
    ENV["PROVISIONER_DATA_DIR"] = @data_dir
    @prev_provisioner_config = Rails.application.config.x.provisioner
    Rails.application.config.x.provisioner = configure("/tmp/unused-remote-harness.sock")
    ComputeSurfaceRecord.delete_all
    RemoteHarnessSession.delete_all
    HarnessOperation.delete_all
    ComputeSurfaceRegistry.reset!

    @plugin_path, @plugin_sha = build_harness_plugin(@plugin_dir, @state_dir)
    post "/v1/surfaces",
      params: JSON.generate(
        "id" => "exedev",
        "kind" => "plugin",
        "tier" => "elastic",
        "runtimes" => ["exedev"],
        "os" => "linux",
        "arch" => "amd64",
        "operations" => %w[create state exec_bounded read_file write_file terminate place_harness],
        "plugin" => {
          "protocol" => "jsonrpc-2.0",
          "command" => [@plugin_path],
          "sha256" => @plugin_sha
        }
      ),
      headers: broker_json_headers
    assert_response :created
  end

  teardown do
    Rails.application.config.x.provisioner = @prev_provisioner_config
    ComputeSurfaceRecord.delete_all
    RemoteHarnessSession.delete_all
    HarnessOperation.delete_all
    ComputeSurfaceRegistry.reset!
    if @prev_data_dir.nil?
      ENV.delete("PROVISIONER_DATA_DIR")
    else
      ENV["PROVISIONER_DATA_DIR"] = @prev_data_dir
    end
    FileUtils.rm_rf(@data_dir) if @data_dir && Dir.exist?(@data_dir)
    FileUtils.rm_rf(@plugin_dir) if @plugin_dir && Dir.exist?(@plugin_dir)
  end

  test "network-native place_harness runs ready, bidirectional pane exchange, suspend, and exit without ap-runtime" do
    now = Time.now.to_i
    harness_id = SecureRandom.hex(16)
    session_id = SecureRandom.hex(16)
    claims = harness_claims(now).merge(
      "aud" => "exedev",
      "jti" => SecureRandom.hex(16),
      "sub" => harness_id,
      "session_id" => session_id
    )
    lease = sign_harness(claims)

    post "/v1/harnesses",
      params: JSON.generate({"lease" => lease}),
      headers: broker_json_headers
    assert_response :ok
    assert_equal harness_id, response.parsed_body["harness_id"]
    assert_equal "starting", response.parsed_body["status"]
    assert_equal "exedev", HarnessOperation.find_by!(harness_id: harness_id).surface_id

    bootstrap = JSON.parse(File.read(File.join(@state_dir, "#{harness_id}.bootstrap.json")))
    guest_auth = bootstrap.fetch("guest_auth")
    assert_equal ["ap-harness-guest", "remote", "pi", claims["interface"], claims["exp"].to_s], bootstrap["command"]
    assert_includes bootstrap["control_url"], "/v1/harnesses/#{harness_id}/guest"

    post "/v1/harnesses/#{harness_id}/guest/ready",
      params: "{}",
      headers: {"Authorization" => "Bearer wrong-token", "Content-Type" => "application/json"}
    assert_response :unauthorized

    post "/v1/harnesses/#{harness_id}/guest/ready",
      params: "{}",
      headers: {"Authorization" => "Bearer #{guest_auth}", "Content-Type" => "application/json"}
    assert_response :ok
    assert_equal "running", response.parsed_body["status"]

    get "/v1/harnesses/#{harness_id}", headers: {"Authorization" => "Bearer #{BROKER_TOKEN}"}
    assert_response :ok
    assert_equal "running", response.parsed_body["status"]

    pane_token = "A" * 86
    post "/v1/harnesses/#{harness_id}/pane",
      params: JSON.generate({"offset" => 0, "input" => Base64.urlsafe_encode64("hello harness\n", padding: false), "eof" => false}),
      headers: {"Authorization" => "Bearer #{pane_token}", "Content-Type" => "application/json"}
    assert_response :ok
    assert_equal 0, response.parsed_body["offset"]
    assert_equal "", response.parsed_body["output"]

    post "/v1/harnesses/#{harness_id}/guest/exchange",
      params: JSON.generate({"output" => Base64.urlsafe_encode64("hello dispatcher\n", padding: false), "eof" => false}),
      headers: {"Authorization" => "Bearer #{guest_auth}", "Content-Type" => "application/json"}
    assert_response :ok
    assert_equal "hello harness\n", Base64.urlsafe_decode64(response.parsed_body["input"])
    assert_equal false, response.parsed_body["stop"]

    post "/v1/harnesses/#{harness_id}/pane",
      params: JSON.generate({"offset" => 0, "input" => "", "eof" => false}),
      headers: {"Authorization" => "Bearer #{pane_token}", "Content-Type" => "application/json"}
    assert_response :ok
    assert_equal 17, response.parsed_body["offset"]
    assert_equal "hello dispatcher\n", Base64.urlsafe_decode64(response.parsed_body["output"])

    suspend_grant = sign(
      {"aud" => "exedev", "sub" => harness_id, "iat" => now, "exp" => now + 30},
      header: {alg: "EdDSA", typ: "ap-harness-suspend+jwt"}
    )
    post "/v1/harnesses/#{harness_id}/suspend",
      params: JSON.generate({"lease" => suspend_grant}),
      headers: broker_json_headers
    assert_response :ok
    assert_equal "suspended", response.parsed_body["status"]
    assert File.exist?(File.join(@state_dir, "#{harness_id}.terminated")), "suspend must terminate remote harness on plugin surface"

    post "/v1/harnesses/#{harness_id}/guest/exchange",
      params: JSON.generate({"output" => "", "eof" => false}),
      headers: {"Authorization" => "Bearer #{guest_auth}", "Content-Type" => "application/json"}
    assert_response :ok
    assert_equal true, response.parsed_body["stop"]

    post "/v1/harnesses/#{harness_id}/guest/exit",
      params: JSON.generate({"exit_code" => 0}),
      headers: {"Authorization" => "Bearer #{guest_auth}", "Content-Type" => "application/json"}
    assert_response :ok
    assert_equal "exited", RemoteHarnessSession.find_by!(harness_id: harness_id).status
  end

  private

  def broker_json_headers
    {
      "Authorization" => "Bearer #{BROKER_TOKEN}",
      "Content-Type" => "application/json"
    }
  end

  def build_harness_plugin(dir, state_dir)
    path = File.join(dir, "exedev-harness-plugin")
    ruby_bin = RbConfig.ruby
    script = <<~RUBY
      #!#{ruby_bin}
      require "fileutils"
      require "json"

      STATE_DIR = #{state_dir.inspect}
      req = JSON.parse($stdin.read)
      id = req["id"]
      method = req["method"].to_s.delete_prefix("surface.")
      params = req["params"] || {}

      result = case method
      when "place_harness"
        hid = params.fetch("harness_id")
        File.write(File.join(STATE_DIR, "\#{hid}.bootstrap.json"), JSON.generate(params.fetch("guest_bootstrap")))
        {"harness_id" => hid, "status" => "starting"}
      when "terminate"
        hid = params["harness_id"] || params["sandbox_id"]
        File.write(File.join(STATE_DIR, "\#{hid}.terminated"), "1")
        {"sandbox_id" => hid, "state" => "missing"}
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
