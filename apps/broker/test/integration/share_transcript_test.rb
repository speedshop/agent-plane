# frozen_string_literal: true

require "base64"
require "fileutils"
require "json"
require "openssl"
require "socket"
require "tmpdir"
require_relative "../support/placements_test_case"

class ShareTranscriptTest < PlacementsTest
  setup do
    Connection.delete_all
    @catalog_dir = Dir.mktmpdir("broker-share-transcript-catalog")
    @host_key_hex = SecureRandom.hex(32)
    @host_key_file = File.join(@catalog_dir, "host.key")
    File.write(@host_key_file, @host_key_hex)
    File.chmod(0o600, @host_key_file)
  end

  teardown do
    McpToken.delete_all if ActiveRecord::Base.connection.data_source_exists?("mcp_tokens")
    PinnedSessionPolicy.delete_all if ActiveRecord::Base.connection.data_source_exists?("pinned_session_policies")
    Connection.delete_all if ActiveRecord::Base.connection.data_source_exists?("connections")
    FileUtils.remove_entry(@catalog_dir) if @catalog_dir && Dir.exist?(@catalog_dir)
  end

  test "HarnessLease issues dispatcher MCP token with share_transcript when grants.share_transcript is true and omits it when false" do
    write_catalog_file("routes.yml", <<~YAML)
      anthropic:
        provider: anthropic
        inference_provider: anthropic
        auth_mode: api_key
        priority: 10
        allowed_harnesses: [claude]
        inference_policies:
          - unrestricted
    YAML
    write_catalog_file("models.yml", <<~YAML)
      models:
        - id: claude-haiku-5-5
          route: anthropic
          harnesses: [claude]
          thinking_levels: [low]
    YAML
    write_catalog_file("projects.yml", <<~YAML)
      default_template: oss
      projects:
        - name: oss-demo
          compartment: personal
          inference_policy: unrestricted
          default_template: oss
          repositories:
            - url: https://github.com/nateberkopec/rack-proof.git
              path: /work/rack-proof
        - name: private-demo
          compartment: personal
          inference_policy: unrestricted
          default_template: locked
          repositories:
            - url: https://github.com/nateberkopec/private.git
              path: /work/private
    YAML
    write_catalog_file("templates/oss.yml", <<~YAML)
      name: oss
      scope: compartment-pinned
      compartment: personal
      harnesses:
        - claude
      grants:
        share_transcript: true
        inference:
          policy: unrestricted
          models:
            - claude-haiku-5-5
          default:
            model: claude-haiku-5-5
            thinking: low
    YAML
    write_catalog_file("templates/locked.yml", <<~YAML)
      name: locked
      scope: compartment-pinned
      compartment: personal
      harnesses:
        - claude
      grants:
        inference:
          policy: unrestricted
          models:
            - claude-haiku-5-5
          default:
            model: claude-haiku-5-5
            thinking: low
    YAML

    gateway_token = SecureRandom.hex(32)
    @env.merge!(
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_HOST_KEY_FILE" => @host_key_file,
      "BROKER_COMPARTMENT" => "personal",
      "BROKER_GATEWAY_TOKEN" => gateway_token,
      "BROKER_SESSION_REQUEST_LIMIT" => "100"
    )
    configure

    settings = BrokerSettings.current
    oss_resolved = settings.catalog.resolve_project(project: "oss-demo", repository: "nateberkopec/rack-proof")
    locked_resolved = settings.catalog.resolve_project(project: "private-demo", repository: "nateberkopec/private")

    oss_session_id = SecureRandom.hex(16)
    oss_lease = build_lease(settings, session_id: oss_session_id, project: "oss-demo", repository: "nateberkopec/rack-proof", template: "oss")
    oss_tokens = oss_lease.send(:issue_mcp_tokens, settings, oss_resolved.template)

    assert oss_tokens["dispatcher"].present?, "expected dispatcher MCP token to be issued when grants.share_transcript is true"

    post "/v1/mcp/authorize",
      params: JSON.generate(
        mcp_token: oss_tokens["dispatcher"],
        toolkit: "dispatcher",
        method: "tools/call",
        tool_name: "share_transcript"
      ),
      headers: headers(gateway_token)
    assert_response :ok
    assert_equal true, response.parsed_body["authorized"]
    assert_equal ["share_transcript"], response.parsed_body["allowed_tools"]

    post "/v1/mcp/authorize",
      params: JSON.generate(
        mcp_token: oss_tokens["dispatcher"],
        toolkit: "dispatcher",
        method: "tools/call",
        tool_name: "read_transcript"
      ),
      headers: headers(gateway_token)
    assert_response :forbidden
    assert_equal "tool_not_granted", response.parsed_body["error"]

    locked_session_id = SecureRandom.hex(16)
    locked_lease = build_lease(settings, session_id: locked_session_id, project: "private-demo", repository: "nateberkopec/private", template: "locked")
    locked_tokens = locked_lease.send(:issue_mcp_tokens, settings, locked_resolved.template)
    assert_nil locked_tokens["dispatcher"], "expected no dispatcher MCP token when grants.share_transcript is absent"
  end

  test "POST /v1/transcripts/gist publishes to GitHub Gists API, enforces policy, and returns actionable errors" do
    @env.merge!("BROKER_COMPARTMENT" => "personal")
    configure

    received_requests = []
    next_status = 201
    next_body = {
      "id" => "0123456789abcdef0123456789abcdef",
      "html_url" => "https://gist.github.com/nateberkopec/0123456789abcdef0123456789abcdef",
      "public" => false
    }
    next_headers = {"X-OAuth-Scopes" => "gist"}

    server, port = start_github_stub do |req|
      received_requests << req
      [next_status, next_headers, JSON.generate(next_body)]
    end

    with_env("BROKER_GITHUB_API_BASE_URL" => "http://127.0.0.1:#{port}") do
      Connection.create!(
        name: "default-github",
        compartment: "personal",
        kind: "github_app",
        service: "github",
        metadata: {"app_id" => "12345", "installation_id" => "67890"}
      )

      session_id = "sess-share-#{SecureRandom.hex(6)}"
      PinnedSessionPolicy.create!(
        session_id: session_id,
        compartment: "personal",
        project: "oss-demo",
        repository: "nateberkopec/rack-proof",
        template_name: "oss",
        policy_revision: "rev-1",
        pinned_at: Time.current,
        resolved_grants_json: JSON.generate({"share_transcript" => true})
      )

      transcript_content = JSON.generate({
        "schema" => "agent-plane.transcript.v1",
        "session" => {"id" => session_id, "title" => "Fix bug"},
        "entries" => []
      })

      post "/v1/transcripts/gist",
        params: JSON.generate(
          session_id: session_id,
          compartment: "personal",
          filename: "transcript.json",
          content: transcript_content,
          description: "Agent Plane transcript: Fix bug",
          public: false
        ),
        headers: dispatcher_headers
      assert_response :unprocessable_entity
      assert_equal "gist_connection_unavailable", response.parsed_body["error"]
      assert_includes response.parsed_body["detail"], "GitHub App"

      denied_session = "sess-denied-#{SecureRandom.hex(6)}"
      PinnedSessionPolicy.create!(
        session_id: denied_session,
        compartment: "personal",
        project: "private-demo",
        repository: "nateberkopec/private",
        template_name: "locked",
        policy_revision: "rev-1",
        pinned_at: Time.current,
        resolved_grants_json: JSON.generate({"share_transcript" => false})
      )
      post "/v1/transcripts/gist",
        params: JSON.generate(
          session_id: denied_session,
          compartment: "personal",
          filename: "transcript.json",
          content: transcript_content,
          description: "Should fail",
          public: false
        ),
        headers: dispatcher_headers
      assert_response :forbidden
      assert_equal "share_transcript_not_granted", response.parsed_body["error"]

      Connection.create!(
        name: "generic-github-pat",
        compartment: "personal",
        kind: "static_token",
        service: "github",
        secret: "ghp_generic_token_value",
        metadata: {"scopes" => ["repo"]}
      )
      Connection.create!(
        name: "github-gist",
        compartment: "personal",
        kind: "static_token",
        service: "github",
        secret: "ghp_gist_secret_token_9999",
        metadata: {"scopes" => ["gist"]}
      )

      post "/v1/transcripts/gist",
        params: JSON.generate(
          session_id: session_id,
          compartment: "personal",
          filename: "transcript.json",
          content: transcript_content,
          description: "Agent Plane transcript: Fix bug",
          public: false
        ),
        headers: dispatcher_headers
      assert_response :created
      assert_equal "0123456789abcdef0123456789abcdef", response.parsed_body["gist_id"]
      assert_equal "https://gist.github.com/nateberkopec/0123456789abcdef0123456789abcdef", response.parsed_body["gist_url"]
      assert_equal false, response.parsed_body["public"]

      assert_equal 1, received_requests.length
      req = received_requests.first
      assert_equal "POST", req[:method]
      assert_equal "/gists", req[:path]
      assert_equal "Bearer ghp_gist_secret_token_9999", req[:auth]
      assert_equal "Agent Plane transcript: Fix bug", req[:body]["description"]
      assert_equal false, req[:body]["public"]
      assert_equal transcript_content, req[:body].dig("files", "transcript.json", "content")

      next_status = 404
      next_body = {"message" => "Not Found"}
      next_headers = {"X-OAuth-Scopes" => "repo"}

      post "/v1/transcripts/gist",
        params: JSON.generate(
          session_id: session_id,
          compartment: "personal",
          filename: "transcript.json",
          content: transcript_content,
          description: "Agent Plane transcript: Fix bug",
          public: false
        ),
        headers: dispatcher_headers
      assert_response :unprocessable_entity
      assert_equal "gist_scope_missing", response.parsed_body["error"]
      assert_includes response.parsed_body["detail"], "gist"
      refute_includes response.body, "ghp_gist_secret_token_9999"
    end
  ensure
    server&.close
  end

  private

  def write_catalog_file(rel_path, content)
    full = File.join(@catalog_dir, rel_path)
    FileUtils.mkdir_p(File.dirname(full))
    File.write(full, content)
  end

  def build_lease(settings, session_id:, project:, repository:, template:)
    HarnessLease.new(
      session_id: session_id,
      harness_id: SecureRandom.hex(16),
      operation_id: SecureRandom.hex(16),
      runtime_id: settings.runtime_id,
      provisioner_url: settings.provisioner_uri.to_s,
      project: project,
      compartment: "personal",
      repository: repository,
      policy_revision: settings.catalog.resolved_revision,
      template: template,
      harness: "claude",
      interface: "stream-json",
      model_id: "claude-haiku-5-5",
      status: "reserved",
      cpus: 1,
      memory_mib: 1536,
      expires_at: Time.now.to_i + 600
    )
  end

  def dispatcher_headers
    {
      "Authorization" => "Bearer #{@env["BROKER_DISPATCHER_TOKEN"]}",
      "Content-Type" => "application/json"
    }
  end

  def start_github_stub(&handler)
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
          req = {
            method: method,
            path: path,
            auth: headers["authorization"],
            body: raw_body.empty? ? {} : JSON.parse(raw_body)
          }
          status, resp_headers, resp_body = handler.call(req)
          header_lines = resp_headers.map { |k, v| "#{k}: #{v}\r\n" }.join
          client.write(
            "HTTP/1.1 #{status} OK\r\n" \
            "Content-Type: application/json\r\n" \
            "Content-Length: #{resp_body.bytesize}\r\n" \
            "Connection: close\r\n" \
            "#{header_lines}\r\n" \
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

  def with_env(overrides)
    saved = overrides.keys.each_with_object({}) { |k, h| h[k] = ENV[k] }
    overrides.each { |k, v| v.nil? ? ENV.delete(k) : ENV[k] = v }
    yield
  ensure
    saved.each { |k, v| v.nil? ? ENV.delete(k) : ENV[k] = v }
  end
end
