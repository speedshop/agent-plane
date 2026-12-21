# frozen_string_literal: true

require_relative "../test_helper"
require "base64"
require "fileutils"
require "json"
require "open3"
require "openssl"
require "socket"

class ShareTranscriptMcpTest < ActionDispatch::IntegrationTest
  setup do
    @catalog_dir = Dir.mktmpdir("ap-share-transcript-mcp-")
    @rev = init_catalog(@catalog_dir)
    @key_file = Tempfile.new("op-pub")
    @key_file.write(OpenSSL::PKey.generate_key("ED25519").public_to_pem)
    @key_file.flush
    @previous_config = Rails.configuration.x.dispatcher
    @broker_token = SecureRandom.hex(32)

    @broker_requests = []
    @broker_status = 201
    @broker_response = {
      "gist_id" => "abcdef0123456789abcdef0123456789",
      "gist_url" => "https://gist.github.com/nateberkopec/abcdef0123456789abcdef0123456789",
      "public" => false
    }
    @broker_server, @broker_port = start_broker_stub

    @env = {
      "DISPATCHER_BROKER_URL" => "http://127.0.0.1:#{@broker_port}",
      "DISPATCHER_BROKER_TOKEN" => @broker_token,
      "DISPATCHER_BROKER_ID" => "broker-test-1",
      "DISPATCHER_OPERATOR_TOKEN" => SecureRandom.hex(32),
      "DISPATCHER_OPERATOR_PUBLIC_KEY_FILE" => @key_file.path,
      "DISPATCHER_PROJECT" => "rack-proof",
      "DISPATCHER_COMPARTMENT" => "personal",
      "DISPATCHER_REPOSITORY" => "nateberkopec/rack-proof",
      "DISPATCHER_POLICY_REVISION" => @rev,
      "DISPATCHER_CATALOG_PATH" => @catalog_dir
    }
    Rails.configuration.x.dispatcher = DispatcherConfiguration.new(@env)

    HostedPlacement.delete_all
    SessionInvocation.delete_all
    SessionTranscript.delete_all
    TranscriptEntry.delete_all
    SessionEvent.delete_all
    SessionUsage.delete_all
    SandboxOperation.delete_all
  end

  teardown do
    @broker_server&.close
    Rails.configuration.x.dispatcher = @previous_config
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
    @key_file&.close!
  end

  test "POST /mcp/dispatcher exposes share_transcript when granted, publishes canonical transcript via Broker, and returns viewer URL" do
    session_id = SecureRandom.hex(16)
    other_personal_session_id = SecureRandom.hex(16)
    other_compartment_session_id = SecureRandom.hex(16)

    placement = HostedPlacement.create!(
      owner: "operator",
      broker_id: "broker-test-1",
      operation_id: SecureRandom.hex(16),
      launch_digest: "launch:personal:share",
      session_id: session_id,
      harness_id: SecureRandom.hex(16),
      project: "rack-proof",
      compartment: "personal",
      policy_revision: @rev,
      repository: "nateberkopec/rack-proof",
      harness: "agy",
      interface: "rpc",
      model_id: "claude-opus-5-5",
      template_name: "oss",
      status: "running"
    )
    HostedPlacement.create!(
      owner: "operator",
      broker_id: "broker-test-1",
      operation_id: SecureRandom.hex(16),
      launch_digest: "launch:personal:other",
      session_id: other_personal_session_id,
      harness_id: SecureRandom.hex(16),
      project: "rack-proof",
      compartment: "personal",
      policy_revision: @rev,
      repository: "nateberkopec/rack-proof",
      harness: "agy",
      interface: "rpc",
      model_id: "claude-opus-5-5",
      template_name: "oss",
      status: "running"
    )
    HostedPlacement.create!(
      owner: "operator",
      broker_id: "broker-test-1",
      operation_id: SecureRandom.hex(16),
      launch_digest: "launch:client:secret",
      session_id: other_compartment_session_id,
      harness_id: SecureRandom.hex(16),
      project: "client-app",
      compartment: "acme",
      policy_revision: @rev,
      repository: "acme/app",
      harness: "claude",
      interface: "rpc",
      model_id: "claude-opus-5-5",
      template_name: "acme",
      status: "running"
    )

    TranscriptEntry.append!(
      owner: "operator",
      broker_id: "broker-test-1",
      session_id: session_id,
      kind: "user_prompt",
      payload: {"prompt" => "Share this transcript"}
    )
    SessionEvent.create!(
      owner: "operator",
      broker_id: "broker-test-1",
      session_id: session_id,
      harness: "agy",
      sequence: 1,
      event_type: "thread_title",
      payload_json: JSON.generate({"title" => "Fix rack-proof tests"})
    )

    snapshot = SystemContextSnapshot.build(placement: placement, configuration: Rails.configuration.x.dispatcher)
    tool_names = Array(snapshot["tools"]).map { |t| t["name"] }
    assert_includes tool_names, "share_transcript"

    cap_token = mint_cap_token(
      session_id: session_id,
      compartment: "personal",
      project: "rack-proof",
      template: "oss",
      allowed_tools: %w[share_transcript]
    )
    headers = {"Authorization" => "Bearer #{cap_token}", "Content-Type" => "application/json"}

    post "/mcp/dispatcher", params: JSON.generate(jsonrpc: "2.0", id: 1, method: "initialize"), headers: headers
    assert_response :ok
    assert_includes response.parsed_body.dig("result", "instructions"), "share_transcript"

    post "/mcp/dispatcher", params: JSON.generate(jsonrpc: "2.0", id: 2, method: "tools/list"), headers: headers
    assert_response :ok
    assert_equal ["share_transcript"], response.parsed_body.dig("result", "tools").map { |t| t["name"] }

    post "/mcp/dispatcher", params: JSON.generate(
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {"name" => "share_transcript", "arguments" => {}}
    ), headers: headers
    assert_response :ok
    result = response.parsed_body.dig("result", "structuredContent")
    assert_equal false, response.parsed_body.dig("result", "isError")
    assert_equal session_id, result["session_id"]
    assert_equal "abcdef0123456789abcdef0123456789", result["gist_id"]
    assert_equal "https://gist.github.com/nateberkopec/abcdef0123456789abcdef0123456789", result["gist_url"]
    assert_equal "https://transcripts.speedshop.co#gist=abcdef0123456789abcdef0123456789", result["viewer_url"]
    assert_equal false, result["public"]

    assert_equal 1, @broker_requests.length
    broker_req = @broker_requests.first
    assert_equal "/v1/transcripts/gist", broker_req[:path]
    assert_equal "Bearer #{@broker_token}", broker_req[:auth]
    assert_match %r{\Aapplication/json\b}, broker_req[:content_type].to_s
    assert_equal session_id, broker_req[:body]["session_id"]
    assert_equal "personal", broker_req[:body]["compartment"]
    assert_equal "transcript.json", broker_req[:body]["filename"]
    assert_equal "Agent Plane transcript: Fix rack-proof tests", broker_req[:body]["description"]
    exported = JSON.parse(broker_req[:body]["content"])
    assert_equal "agent-plane.transcript.v1", exported["schema"]
    assert_equal session_id, exported.dig("session", "id")

    post "/mcp/dispatcher", params: JSON.generate(
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {"name" => "share_transcript", "arguments" => {"session_id" => other_personal_session_id}}
    ), headers: headers
    assert_response :ok
    assert_equal true, response.parsed_body.dig("result", "isError")
    assert_equal "forbidden", response.parsed_body.dig("result", "structuredContent", "error")

    broad_token = mint_cap_token(
      session_id: session_id,
      compartment: "personal",
      project: "rack-proof",
      template: "oss",
      allowed_tools: %w[share_transcript read_transcript]
    )
    broad_headers = {"Authorization" => "Bearer #{broad_token}", "Content-Type" => "application/json"}
    post "/mcp/dispatcher", params: JSON.generate(
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {"name" => "share_transcript", "arguments" => {"session_id" => other_compartment_session_id}}
    ), headers: broad_headers
    assert_response :ok
    assert_equal true, response.parsed_body.dig("result", "isError")
    assert_equal "not_found", response.parsed_body.dig("result", "structuredContent", "error")

    @broker_status = 422
    @broker_response = {
      "error" => "gist_scope_missing",
      "detail" => "GitHub connection lacks gist scope"
    }
    post "/mcp/dispatcher", params: JSON.generate(
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: {"name" => "share_transcript", "arguments" => {}}
    ), headers: headers
    assert_response :ok
    assert_equal true, response.parsed_body.dig("result", "isError")
    assert_equal "gist_scope_missing", response.parsed_body.dig("result", "structuredContent", "error")
    assert_includes response.parsed_body.dig("result", "structuredContent", "message"), "gist scope"
  end

  private

  def start_broker_stub
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    Thread.new do
      loop do
        client = server.accept
        begin
          req_line = client.gets
          next unless req_line

          method, path, = req_line.split(" ", 3)
          headers = {}
          while (line = client.gets) && line != "\r\n"
            k, v = line.split(":", 2)
            headers[k.strip.downcase] = v.to_s.strip if k
          end
          len = headers["content-length"].to_i
          raw_body = len > 0 ? client.read(len) : ""
          @broker_requests << {
            method: method,
            path: path,
            auth: headers["authorization"],
            content_type: headers["content-type"],
            body: raw_body.empty? ? {} : JSON.parse(raw_body)
          }
          resp_body = JSON.generate(@broker_response)
          client.write(
            "HTTP/1.1 #{@broker_status} OK\r\n" \
            "Content-Type: application/json\r\n" \
            "Content-Length: #{resp_body.bytesize}\r\n" \
            "Connection: close\r\n\r\n" \
            "#{resp_body}"
          )
        rescue IOError, Errno::EPIPE, Errno::ECONNRESET
          nil
        ensure
          client.close
        end
      end
    rescue IOError
      nil
    end
    [server, port]
  end

  def mint_cap_token(session_id:, compartment:, project:, template:, allowed_tools:)
    now = Time.now.to_i
    payload = {
      "session_id" => session_id,
      "toolkit" => "dispatcher",
      "compartment" => compartment,
      "project" => project,
      "template" => template,
      "allowed_tools" => allowed_tools,
      "broker_id" => "broker-test-1",
      "iat" => now,
      "exp" => now + 600
    }
    encoded = Base64.urlsafe_encode64(JSON.generate(payload), padding: false)
    signing_input = "v1.#{encoded}"
    sig = OpenSSL::HMAC.hexdigest("SHA256", @broker_token, signing_input)
    "#{signing_input}.#{sig}"
  end

  def init_catalog(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "routes.yml"), <<~YAML)
      anthropic:
        provider: anthropic
        billing: api_key
        priority: 10
        inference_policies:
          - unrestricted
    YAML
    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: oss
      projects:
        - name: rack-proof
          compartment: personal
          inference_policy: unrestricted
          default_template: oss
          repositories:
            - url: https://github.com/nateberkopec/rack-proof.git
              path: /work/rack-proof
    YAML
    File.write(File.join(dir, "templates", "oss.yml"), <<~YAML)
      name: oss
      scope: compartment-pinned
      compartment: personal
      harnesses: [agy, claude]
      grants:
        share_transcript: true
        inference:
          policy: unrestricted
          default: claude-opus-5-5
          models: [claude-opus-5-5]
    YAML
    Open3.capture2e("git", "-C", dir, "init", "-q")
    Open3.capture2e("git", "-C", dir, "config", "user.email", "test@example.com")
    Open3.capture2e("git", "-C", dir, "config", "user.name", "Test")
    Open3.capture2e("git", "-C", dir, "add", ".")
    Open3.capture2e("git", "-C", dir, "commit", "-q", "-m", "init")
    out, = Open3.capture2("git", "-C", dir, "rev-parse", "HEAD")
    out.strip
  end
end
