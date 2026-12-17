# frozen_string_literal: true

require "test_helper"
require "fileutils"

# Skipped-for-CI regression tests tracking direct spec contradictions in Provisioner.
# Each test is linked to its corresponding `:failing` Varar rule in test/varar/*.steps.rb.
# Remove the `skip` line as each contradiction is fixed and flip the Varar rule back to `:implemented`.
class ProvisionerSpecContradictionsTest < ActionDispatch::IntegrationTest
  self.use_transactional_tests = false

  PROVISIONER_TOKEN = "test-provisioner-admin-token"
  SECRET = "test-provisioner-contradiction-secret"

  setup do
    @data_dir = Dir.mktmpdir("provisioner-contradictions-")
    @prev_env = {
      "PROVISIONER_DATA_DIR" => ENV["PROVISIONER_DATA_DIR"],
      "PROVISIONER_SANDBOX_CAPABILITY_SECRET" => ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"],
      "PROVISIONER_TOKEN" => ENV["PROVISIONER_TOKEN"],
      "PROVISIONER_TRANSCRIPT_DIR" => ENV["PROVISIONER_TRANSCRIPT_DIR"]
    }
    ENV["PROVISIONER_DATA_DIR"] = @data_dir
    ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"] = SECRET
    ENV["PROVISIONER_TOKEN"] = PROVISIONER_TOKEN
    ENV.delete("PROVISIONER_TRANSCRIPT_DIR")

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
      "session_id" => "sess-contradiction",
      "compartment" => "engineering",
      "project" => "demo",
      "repository" => "speedshop/demo",
      "max_cpus" => 4,
      "max_memory_mib" => 4096,
      "max_concurrent" => 4,
      "allowed_features" => [],
      "broker_id" => "broker-1",
      "exp" => Time.now.to_i + 300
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

  # SEC-P21-SANDBOX-ISOLATION, SEC-P22-UNTRUSTED-CODE-ONLY-IN-SANDBOX, SANDBOX-ISOLATION-BOUNDARY
  test "sandbox MCP exec does not execute untrusted code directly on the provisioner host" do
    token = issue_token("allowed_features" => [])
    created = call_mcp_tool("create_sandbox", {"repository" => "speedshop/demo"}, token: token)
    sandbox_id = JSON.parse(created.dig("content", 0, "text")).fetch("sandbox_id")

    exec_res = call_mcp_tool(
      "exec",
      {"sandbox_id" => sandbox_id, "command" => "printf '%s' \"$PROVISIONER_TOKEN\""},
      token: token
    )
    payload = JSON.parse(exec_res.dig("content", 0, "text"))
    refute_includes payload.fetch("stdout", ""), PROVISIONER_TOKEN,
      "sandbox exec must never run on the Provisioner host or inherit Provisioner secrets"
  end

  # SEC-P23-AUTHENTICATED-CONTROL-PLANE, SANDBOX-ENDPOINT-ISOLATION
  test "SandboxCapabilityToken fails closed instead of using a hardcoded secret when env var is unset" do
    ENV.delete("PROVISIONER_SANDBOX_CAPABILITY_SECRET")
    ENV.delete("PROVISIONER_BROKER_TOKEN")
    ENV.delete("PROVISIONER_TOKEN")
    now = Time.now.to_i
    assert_raises(SandboxCapabilityToken::MissingSecret, "must fail closed when capability secret env vars are unset") do
      SandboxCapabilityToken.sign({"session_id" => "sess-1", "iat" => now, "exp" => now + 60})
    end
  end

  # SEC-P19-ENCRYPTED-TRANSCRIPTS, LIFECYCLE-ENCRYPTED-TRANSCRIPT-SAVE
  test "archived session transcripts are encrypted at rest rather than written as plaintext JSON" do
    token = issue_token
    created = call_mcp_tool("create_sandbox", {"name" => "transcript-test"}, token: token)
    sandbox_id = created.dig("structuredContent", "sandbox_id")
    sb = ManagedSandbox.find_by!(sandbox_id: sandbox_id)

    secret_line = "CONFIDENTIAL_TRANSCRIPT_MARKER_#{SecureRandom.hex(8)}"
    src_path = File.join(sb.workspace_dir, "transcript.json")
    File.write(src_path, JSON.generate({"messages" => [secret_line]}))
    sb.update!(transcript_source_path: src_path)

    SandboxLifecycleService.suspend!(sb)
    SandboxLifecycleService.archive!(sb.reload)

    dest = SandboxLifecycleService.durable_transcript_path(sb)
    assert File.file?(dest), "expected archived transcript at #{dest}"
    refute_includes File.binread(dest), secret_line.b,
      "archived transcript #{dest} must be encrypted at rest, not plaintext JSON"
    decrypted = JSON.parse(TranscriptCipher.decrypt(File.read(dest)))
    assert_includes decrypted.fetch("content"), secret_line
  end

  # SEC-P05-SCOPED-GRANTS
  test "sandbox MCP enforce_features fails closed when allowed_features is empty" do
    token = issue_token("allowed_features" => [])
    res = call_mcp_tool(
      "create_sandbox",
      {"repository" => "speedshop/demo", "features" => ["docker"]},
      token: token
    )
    assert_includes res.to_s, "feature_not_allowed",
      "requesting feature 'docker' with empty allowed_features must be refused with feature_not_allowed"
  end

  # PROV-LEASE-ENFORCEMENT, CAP-PROVIDER-LEASE-ENFORCEMENT
  test "waking a suspended ManagedSandbox requires a verified broker compute lease" do
    token = issue_token
    created = call_mcp_tool("create_sandbox", {"name" => "wake-lease-test"}, token: token)
    sandbox_id = created.dig("structuredContent", "sandbox_id")

    post "/v1/managed_sandboxes/#{sandbox_id}/suspend",
      headers: {"Content-Type" => "application/json", "Authorization" => "Bearer #{PROVISIONER_TOKEN}"}
    assert_response :ok

    post "/v1/managed_sandboxes/#{sandbox_id}/wake",
      params: JSON.generate({}),
      headers: {"Content-Type" => "application/json", "Authorization" => "Bearer #{PROVISIONER_TOKEN}"}

    assert_includes [400, 401, 403], response.status,
      "waking a sandbox without a verified broker compute lease must be refused (got #{response.status})"
  end
end
