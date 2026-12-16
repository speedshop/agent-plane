# frozen_string_literal: true

require_relative "../test_helper"
require "base64"
require "fileutils"
require "json"
require "open3"
require "openssl"

class DispatcherMcpTest < ActionDispatch::IntegrationTest
  setup do
    @catalog_dir = Dir.mktmpdir("ap-dispatcher-mcp-")
    @rev = init_catalog(@catalog_dir)
    @key_file = Tempfile.new("op-pub")
    @key_file.write(OpenSSL::PKey.generate_key("ED25519").public_to_pem)
    @key_file.flush
    @previous_config = Rails.configuration.x.dispatcher
    @broker_token = SecureRandom.hex(32)
    @env = {
      "DISPATCHER_BROKER_URL" => "http://127.0.0.1:4000",
      "DISPATCHER_BROKER_TOKEN" => @broker_token,
      "DISPATCHER_BROKER_ID" => "broker-test-1",
      "DISPATCHER_OPERATOR_TOKEN" => SecureRandom.hex(32),
      "DISPATCHER_OPERATOR_PUBLIC_KEY_FILE" => @key_file.path,
      "DISPATCHER_PROJECT" => "agent-plane",
      "DISPATCHER_COMPARTMENT" => "personal",
      "DISPATCHER_REPOSITORY" => "puma/puma",
      "DISPATCHER_POLICY_REVISION" => @rev,
      "DISPATCHER_CATALOG_PATH" => @catalog_dir
    }
    Rails.configuration.x.dispatcher = DispatcherConfiguration.new(@env)

    HostedPlacement.delete_all
    SessionInvocation.delete_all
    SessionTranscript.delete_all
    TranscriptEntry.delete_all
    SessionUsage.delete_all
    SandboxOperation.delete_all
  end

  teardown do
    Rails.configuration.x.dispatcher = @previous_config
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
    @key_file&.close!
  end

  test "POST /mcp/dispatcher enforces compartment isolation, tool allowlists, and executes all 9 tools" do
    # Seed a personal session and a cookpad session (other compartment)
    personal_session = HostedPlacement.create!(
      owner: "operator",
      broker_id: "broker-test-1",
      operation_id: SecureRandom.hex(16),
      launch_digest: "launch:personal:1",
      session_id: SecureRandom.hex(16),
      harness_id: SecureRandom.hex(16),
      project: "puma/puma",
      compartment: "personal",
      policy_revision: @rev,
      repository: "puma/puma",
      harness: "agy",
      interface: "rpc",
      model_id: "gemini-4-neon",
      template_name: "puma",
      status: "running"
    )
    other_session = HostedPlacement.create!(
      owner: "operator",
      broker_id: "broker-test-1",
      operation_id: SecureRandom.hex(16),
      launch_digest: "launch:cookpad:1",
      session_id: SecureRandom.hex(16),
      harness_id: SecureRandom.hex(16),
      project: "cookpad/global-web",
      compartment: "cookpad",
      policy_revision: @rev,
      repository: "cookpad/global-web",
      harness: "claude",
      interface: "rpc",
      model_id: "claude-opus-5-5",
      template_name: "cookpad",
      status: "running"
    )

    SessionTranscript.append!(
      placement: personal_session,
      role: "user",
      content: "Check puma issue #3412"
    )
    SessionUsage.create!(
      owner: "operator",
      broker_id: "broker-test-1",
      session_id: personal_session.session_id,
      input_tokens: 1200,
      output_tokens: 300,
      cost_usd_micros: 4500
    )

    all_tools = %w[
      list_projects list_sessions get_session read_transcript get_usage
      start_session prompt_session end_session trigger_snapshot
    ]
    cap_token = mint_cap_token(
      session_id: "sess-cos-1",
      compartment: "personal",
      project: "agent-plane",
      template: "setup",
      allowed_tools: all_tools
    )
    headers = {"Authorization" => "Bearer #{cap_token}", "Content-Type" => "application/json"}

    # Unauthenticated is rejected
    post "/mcp/dispatcher", params: JSON.generate(jsonrpc: "2.0", id: 0, method: "tools/list"), headers: {"Content-Type" => "application/json"}
    assert_response :unauthorized

    # initialize + tools/list
    post "/mcp/dispatcher", params: JSON.generate(jsonrpc: "2.0", id: 1, method: "initialize"), headers: headers
    assert_response :ok
    assert_equal "agent-plane-dispatcher", response.parsed_body.dig("result", "serverInfo", "name")

    post "/mcp/dispatcher", params: JSON.generate(jsonrpc: "2.0", id: 2, method: "tools/list"), headers: headers
    assert_response :ok
    assert_equal all_tools, response.parsed_body.dig("result", "tools").map { |t| t["name"] }

    # 1. list_projects -> only personal projects, never cookpad
    res = call_tool(headers, "list_projects", {})
    proj_names = res.fetch("projects").map { |p| p["name"] }
    assert_includes proj_names, "puma/puma"
    refute_includes proj_names, "cookpad/global-web"

    # 2. list_sessions -> only personal sessions, never cookpad
    res = call_tool(headers, "list_sessions", {})
    sess_ids = res.fetch("sessions").map { |s| s["session_id"] }
    assert_equal [personal_session.session_id], sess_ids

    # 3. get_session -> personal works, cookpad is not_found
    res = call_tool(headers, "get_session", {"session_id" => personal_session.session_id})
    assert_equal "puma/puma", res["project"]
    assert_equal 1200, res.dig("usage", "input_tokens")

    err = call_tool_expect_error(headers, "get_session", {"session_id" => other_session.session_id})
    assert_equal "not_found", err["error"]

    # 4. read_transcript -> personal works, cookpad blocked
    res = call_tool(headers, "read_transcript", {"session_id" => personal_session.session_id})
    assert_equal 1, res.fetch("entries").size
    assert_includes res["entries"].first["content"], "3412"

    err = call_tool_expect_error(headers, "read_transcript", {"session_id" => other_session.session_id})
    assert_equal "not_found", err["error"]

    # 5. get_usage
    res = call_tool(headers, "get_usage", {"project" => "puma/puma"})
    assert_equal 4500, res.dig("usage", "cost_usd_micros")

    # 6. start_session -> personal works, cookpad forbidden
    res = call_tool(headers, "start_session", {"project" => "puma/puma", "prompt" => "Run tests"})
    started_id = res.fetch("session_id")
    assert_equal "puma/puma", res["project"]
    assert_equal "personal", res["compartment"]

    err = call_tool_expect_error(headers, "start_session", {"project" => "cookpad/global-web", "prompt" => "Nope"})
    assert_equal "forbidden", err["error"]

    # 7. prompt_session -> submits invocation on personal session
    res = call_tool(headers, "prompt_session", {"session_id" => personal_session.session_id, "prompt" => "Follow up"})
    assert res["invocation_id"].present?

    # 8. trigger_snapshot -> queues snapshot for personal project, rejects cookpad
    res = call_tool(headers, "trigger_snapshot", {"project" => "puma/puma"})
    assert res["snapshot_request_id"].present?
    assert_equal "personal", res["compartment"]

    err = call_tool_expect_error(headers, "trigger_snapshot", {"project" => "cookpad/global-web"})
    assert_equal "forbidden", err["error"]

    # 9. end_session -> ends started session
    res = call_tool(headers, "end_session", {"session_id" => started_id, "reason" => "done"})
    assert_equal "ended", res["status"]

    # Per-tool allowlist blocks non-granted tools
    readonly_token = mint_cap_token(
      session_id: "sess-ro-1",
      compartment: "personal",
      project: "agent-plane",
      template: "setup",
      allowed_tools: %w[list_sessions]
    )
    ro_headers = {"Authorization" => "Bearer #{readonly_token}", "Content-Type" => "application/json"}
    err = call_tool_expect_error(ro_headers, "end_session", {"session_id" => personal_session.session_id})
    assert_equal "forbidden", err["error"]
  end

  test "list_sessions returns newest sessions first, defaults to 20 with total/truncated, and supports status/limit filters" do
    created_ids = 25.times.map do |i|
      sid = format("%032x", i + 1)
      HostedPlacement.create!(
        owner: "operator",
        broker_id: "broker-test-1",
        operation_id: SecureRandom.hex(16),
        launch_digest: "launch:list:#{i}",
        session_id: sid,
        harness_id: SecureRandom.hex(16),
        project: "puma/puma",
        compartment: "personal",
        policy_revision: @rev,
        repository: "puma/puma",
        harness: "agy",
        interface: "rpc",
        model_id: "gemini-4-neon",
        template_name: "puma",
        status: i >= 22 ? "running" : "exited"
      )
      sid
    end

    cap_token = mint_cap_token(
      session_id: "sess-cos-2",
      compartment: "personal",
      project: "agent-plane",
      template: "setup",
      allowed_tools: %w[list_sessions]
    )
    headers = {"Authorization" => "Bearer #{cap_token}", "Content-Type" => "application/json"}

    # Default limit = 20, newest first
    post "/mcp/dispatcher", params: JSON.generate(
      jsonrpc: "2.0", id: 1, method: "tools/call",
      params: {name: "list_sessions", arguments: {}}
    ), headers: headers
    assert_response :ok
    payload = JSON.parse(response.parsed_body.dig("result", "content", 0, "text"))
    assert_equal 25, payload["total"]
    assert_equal true, payload["truncated"]
    assert_equal 20, payload["sessions"].length
    assert_equal created_ids.last, payload["sessions"].first["session_id"]
    assert_equal created_ids[5], payload["sessions"].last["session_id"]

    # Explicit status filter + custom limit
    post "/mcp/dispatcher", params: JSON.generate(
      jsonrpc: "2.0", id: 2, method: "tools/call",
      params: {name: "list_sessions", arguments: {status: "running", limit: 2}}
    ), headers: headers
    assert_response :ok
    filtered = JSON.parse(response.parsed_body.dig("result", "content", 0, "text"))
    assert_equal 3, filtered["total"]
    assert_equal true, filtered["truncated"]
    assert_equal created_ids.last(2).reverse, filtered["sessions"].map { |s| s["session_id"] }
  end

  private

  def call_tool(headers, name, arguments)
    post "/mcp/dispatcher",
      params: JSON.generate(jsonrpc: "2.0", id: rand(1000..9999), method: "tools/call", params: {name: name, arguments: arguments}),
      headers: headers
    assert_response :ok
    assert_equal false, response.parsed_body.dig("result", "isError"), "Unexpected tool error: #{response.parsed_body}"
    response.parsed_body.dig("result", "structuredContent")
  end

  def call_tool_expect_error(headers, name, arguments)
    post "/mcp/dispatcher",
      params: JSON.generate(jsonrpc: "2.0", id: rand(1000..9999), method: "tools/call", params: {name: name, arguments: arguments}),
      headers: headers
    assert_response :ok
    assert_equal true, response.parsed_body.dig("result", "isError")
    response.parsed_body.dig("result", "structuredContent")
  end

  def mint_cap_token(session_id:, compartment:, project:, template:, allowed_tools:)
    payload = {
      "session_id" => session_id,
      "compartment" => compartment,
      "project" => project,
      "template" => template,
      "allowed_tools" => allowed_tools,
      "iat" => Time.now.to_i,
      "exp" => Time.now.to_i + 300
    }
    b64 = Base64.urlsafe_encode64(JSON.generate(payload), padding: false)
    signing_input = "v1.#{b64}"
    sig = OpenSSL::HMAC.hexdigest("SHA256", @broker_token, signing_input)
    "#{signing_input}.#{sig}"
  end

  def init_catalog(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "routes.yml"), <<~YAML)
      claude-code:
        provider: claude-code
        inference_policies: [unrestricted, usa-no-train]
        allowed_harnesses: [pi, claude, agy]
    YAML
    File.write(File.join(dir, "models.yml"), <<~YAML)
      models:
        - id: claude-opus-5-5
          route: claude-code
          harnesses: [pi, claude, agy]
    YAML
    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: puma
      projects:
        - name: agent-plane
          title: Agent Plane
          compartment: personal
          inference_policy: unrestricted
          repositories: []
          default_template: setup
          pinned: true
        - name: puma/puma
          title: Puma
          compartment: personal
          inference_policy: unrestricted
          repositories:
            - url: https://github.com/puma/puma.git
              path: /work/puma
          default_template: puma
          pinned: true
        - name: cookpad/global-web
          title: Cookpad
          compartment: cookpad
          inference_policy: usa-no-train
          repositories:
            - url: https://github.com/cookpad/global-web.git
              path: /work/global-web
          default_template: cookpad
          pinned: true
    YAML
    File.write(File.join(dir, "templates/puma.yml"), <<~YAML)
      name: puma
      scope: reusable
      inference_policy: unrestricted
      harness: agy
      model: claude-opus-5-5
      model_set: [claude-opus-5-5]
      model_route: claude-code
    YAML
    File.write(File.join(dir, "templates/setup.yml"), <<~YAML)
      name: setup
      scope: reusable
      inference_policy: unrestricted
      harness: agy
      model: claude-opus-5-5
      model_set: [claude-opus-5-5]
      model_route: claude-code
    YAML
    File.write(File.join(dir, "templates/cookpad.yml"), <<~YAML)
      name: cookpad
      scope: compartment-pinned
      compartment: cookpad
      inference_policy: usa-no-train
      harness: claude
      model: claude-opus-5-5
      model_set: [claude-opus-5-5]
      model_route: claude-code
    YAML

    out, status = Open3.capture2e("git", "-C", dir, "init", "-b", "main")
    raise out unless status.success?
    Open3.capture2e("git", "-C", dir, "config", "user.email", "test@example.com")
    Open3.capture2e("git", "-C", dir, "config", "user.name", "Test")
    Open3.capture2e("git", "-C", dir, "add", ".")
    out, status = Open3.capture2e("git", "-C", dir, "commit", "-m", "init")
    raise out unless status.success?
    out, status = Open3.capture2e("git", "-C", dir, "rev-parse", "HEAD")
    raise out unless status.success?
    out.strip
  end
end
