# frozen_string_literal: true

require_relative "../support/placements_test_case"
require "fileutils"
require "open3"
require "openssl"
require "socket"

class OnboardingAndCoverageTest < PlacementsTest
  setup do
    CatalogProposal.delete_all
    Connection.delete_all
    McpToken.delete_all
    @catalog_dir = Dir.mktmpdir("ap-broker-onboarding-")
    @host_key_file = Tempfile.new("host-key")
    @host_key_file.write(SecureRandom.hex(32))
    @host_key_file.flush
    @rev1 = init_onboarding_catalog(@catalog_dir)
    @env["BROKER_CATALOG_PATH"] = @catalog_dir
    @env["BROKER_POLICY_REVISION"] = @rev1
    @env["BROKER_PROJECT"] = "agent-plane"
    @env["BROKER_COMPARTMENT"] = "personal"
    @env["BROKER_REPOSITORY"] = "puma/puma"
    @env["BROKER_HOST_KEY_FILE"] = @host_key_file.path
    @env["BROKER_PUBLIC_URL"] = "https://broker.example.test"
    @env["BROKER_GITHUB_APP_INSTALL_URL"] = "https://github.com/apps/agent-plane-test/installations/new"
    configure
  end

  teardown do
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
    @host_key_file&.close!
  end

  test "setup template auto-mints catalog MCP token with onboarding tools and check_connection_coverage verifies GitHub App coverage" do
    rsa_key = OpenSSL::PKey::RSA.generate(2048).to_pem

    with_stub_github_server do |base_url, routes|
      Connection.create!(
        name: "default-github",
        compartment: "personal",
        kind: "github_app",
        service: "github",
        secret_value: JSON.generate(
          app_id: "12345",
          installation_id: "999",
          private_key_pem: rsa_key,
          api_base_url: base_url
        ),
        metadata_json: JSON.generate(
          app_id: "12345",
          installation_id: "999",
          api_base_url: base_url
        )
      )

      settings = BrokerSettings.current
      setup_tpl = settings.catalog.templates.fetch("setup")
      lease = HarnessLease.new(
        session_id: "sess-onboard-1",
        harness_id: SecureRandom.hex(16),
        runtime_id: settings.runtime_id,
        project: "agent-plane",
        compartment: "personal",
        template: "setup",
        expires_at: Time.now.to_i + 600
      )
      sealed = lease.sealed_tokens(settings, template: setup_tpl)
      tokens = unseal_tokens(settings, lease, sealed)
      catalog_token = tokens.dig("mcp_tokens", "catalog")
      assert catalog_token.present?

      mcp_headers = {
        "Authorization" => "Bearer #{catalog_token}",
        "Content-Type" => "application/json"
      }

      # initialize advertises onboarding tools
      post "/mcp/catalog",
        params: JSON.generate(jsonrpc: "2.0", id: 1, method: "initialize", params: {}),
        headers: mcp_headers
      assert_response :ok
      instr = response.parsed_body.dig("result", "instructions").to_s
      assert_includes instr, "check_connection_coverage"
      assert_includes instr, "propose_new_project"

      # tools/list exposes all 4 tools
      post "/mcp/catalog",
        params: JSON.generate(jsonrpc: "2.0", id: 2, method: "tools/list", params: {}),
        headers: mcp_headers
      assert_response :ok
      tool_names = response.parsed_body.dig("result", "tools").map { |t| t.fetch("name") }
      assert_equal %w[get_catalog_config propose_catalog_change propose_new_project check_connection_coverage], tool_names

      # get_catalog_config includes catalog overview metadata for onboarding
      post "/mcp/catalog",
        params: JSON.generate(jsonrpc: "2.0", id: 3, method: "tools/call", params: {name: "get_catalog_config", arguments: {}}),
        headers: mcp_headers
      assert_response :ok
      cfg = response.parsed_body.dig("result", "structuredContent")
      assert_includes cfg.fetch("declared_projects"), "agent-plane"
      assert_includes cfg.fetch("available_templates"), "github"
      assert_includes cfg.fetch("compartments"), "personal"

      # 1) Repo not installed on GitHub App -> 404 -> uncovered with Broker connect_url
      routes["/repos/puma/puma/installation"] = [404, {message: "Not Found"}]
      post "/mcp/catalog",
        params: JSON.generate(
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "check_connection_coverage",
            arguments: {
              compartment: "personal",
              repository: "puma/puma",
              permissions: {contents: "write", pull_requests: "write"}
            }
          }
        ),
        headers: mcp_headers
      assert_response :ok
      res = response.parsed_body.dig("result", "structuredContent")
      assert_equal false, res["covered"]
      assert_equal "repository_not_installed", res["reason"]
      assert_equal "https://broker.example.test/connections/github/add?compartment=personal&repo=puma%2Fpuma", res["connect_url"]

      # 2) Installed with insufficient permissions (read instead of write)
      routes["/repos/puma/puma/installation"] = [200, {id: 999, permissions: {contents: "read", pull_requests: "write"}}]
      post "/mcp/catalog",
        params: JSON.generate(
          jsonrpc: "2.0",
          id: 5,
          method: "tools/call",
          params: {
            name: "check_connection_coverage",
            arguments: {
              compartment: "personal",
              repository: "puma/puma",
              permissions: {contents: "write", pull_requests: "write"}
            }
          }
        ),
        headers: mcp_headers
      assert_response :ok
      res = response.parsed_body.dig("result", "structuredContent")
      assert_equal false, res["covered"]
      assert_equal "insufficient_permissions", res["reason"]
      assert_includes res["detail"], "contents:write"

      # 3) Installed with matching installation_id and sufficient permissions -> covered!
      routes["/repos/puma/puma/installation"] = [200, {id: 999, permissions: {contents: "write", pull_requests: "write", issues: "write"}}]
      post "/mcp/catalog",
        params: JSON.generate(
          jsonrpc: "2.0",
          id: 6,
          method: "tools/call",
          params: {
            name: "check_connection_coverage",
            arguments: {
              compartment: "personal",
              repository: "puma/puma",
              permissions: {contents: "write", pull_requests: "write"}
            }
          }
        ),
        headers: mcp_headers
      assert_response :ok
      res = response.parsed_body.dig("result", "structuredContent")
      assert_equal true, res["covered"]
      assert_equal "default-github", res["connection"]
      assert_equal "github_app", res["kind"]
    end
  end

  test "propose_new_project creates, validates, and applies a new project in projects.yml with approval_url and operator UI" do
    _record, raw_token = McpToken.issue!(
      session_id: "sess-onboard-2",
      compartment: "personal",
      toolkit: McpToken::CATALOG_TOOLKIT,
      allowed_tools: %w[get_catalog_config propose_catalog_change propose_new_project check_connection_coverage],
      metadata: {"compartment" => "personal", "project" => "agent-plane", "template" => "setup"}
    )
    mcp_headers = {
      "Authorization" => "Bearer #{raw_token}",
      "Content-Type" => "application/json"
    }

    post "/mcp/catalog",
      params: JSON.generate(
        jsonrpc: "2.0",
        id: 10,
        method: "tools/call",
        params: {
          name: "propose_new_project",
          arguments: {
            project: {
              name: "puma/puma",
              title: "Puma",
              compartment: "personal",
              inference_policy: "unrestricted",
              repositories: [{url: "https://github.com/puma/puma.git", path: "/work/puma"}],
              default_template: "github",
              git_author: "Nate Berkopec <nate@example.com>",
              setup: "bundle install\nbundle exec rake compile",
              pinned: true
            },
            reason: "Onboard puma/puma for maintainer workflow"
          }
        }
      ),
      headers: mcp_headers
    assert_response :ok
    assert_equal false, response.parsed_body.dig("result", "isError")

    proposal = response.parsed_body.dig("result", "structuredContent")
    proposal_id = proposal.fetch("proposal_id")
    assert_equal "new_project", proposal["target_kind"]
    assert_equal "projects.yml", proposal["target_path"]
    assert_equal "https://broker.example.test/proposals/#{proposal_id}", proposal["approval_url"]
    assert_includes proposal["diff_preview"], "puma/puma"

    # Operator HTML UI renders proposal diff and approve command
    get "/proposals/#{proposal_id}"
    assert_response :ok
    assert_includes response.body, proposal_id
    assert_includes response.body, "puma/puma"
    assert_includes response.body, "ap proposals approve #{proposal_id}"

    # Operator HTML UI renders GitHub connect page with App install link
    get "/connections/github/add?compartment=personal&repo=puma%2Fpuma"
    assert_response :ok
    assert_includes response.body, "puma/puma"
    assert_includes response.body, "https://github.com/apps/agent-plane-test/installations/new"

    # Approve proposal -> writes projects.yml, reloads catalog, queues snapshot rebuild
    post "/v1/catalog/proposals/#{proposal_id}/approve", headers: headers
    assert_response :ok
    approved = response.parsed_body
    assert_equal "applied", approved["status"]
    assert_equal true, approved["snapshot_rebuild_queued"]
    assert BrokerSettings.current.catalog.projects.key?("puma/puma")
    assert_equal "Nate Berkopec <nate@example.com>", BrokerSettings.current.catalog.projects.fetch("puma/puma").git_author

    # Duplicate project proposal is rejected
    post "/mcp/catalog",
      params: JSON.generate(
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: {
          name: "propose_new_project",
          arguments: {
            project: {
              name: "puma/puma",
              compartment: "personal",
              default_template: "github"
            },
            reason: "Duplicate"
          }
        }
      ),
      headers: mcp_headers
    assert_response :ok
    assert_equal true, response.parsed_body.dig("result", "isError")
    assert_match(/already declared/, response.parsed_body.dig("result", "structuredContent", "message"))
  end

  test "propose_catalog_change allows updating git_author on an existing project and static_token coverage checks repo scope" do
    Connection.create!(
      name: "scoped-pat",
      compartment: "personal",
      kind: "static_token",
      service: "github",
      secret_value: "github_pat_fake_123",
      metadata_json: JSON.generate(repo: "puma/puma")
    )

    covered = ConnectionCoverageService.check(compartment: "personal", service: "github", repository: "puma/puma")
    assert_equal true, covered["covered"]
    assert_equal "scoped-pat", covered["connection"]

    uncovered = ConnectionCoverageService.check(compartment: "personal", service: "github", repository: "other/repo")
    assert_equal false, uncovered["covered"]
    assert_equal "repository_not_covered", uncovered["reason"]

    post "/v1/catalog/proposals",
      params: JSON.generate(
        session_id: "sess-git-author-1",
        compartment: "personal",
        project: "agent-plane",
        template: "setup",
        target_kind: "project",
        changes: {git_author: "Nate Berkopec <nate@example.com>"},
        reason: "Set git author identity"
      ),
      headers: headers
    assert_response :created
    assert_includes response.parsed_body.fetch("diff_preview"), "Nate Berkopec"
  end

  private

  def with_stub_github_server
    routes = {}
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    thread = Thread.new do
      loop do
        client = server.accept
        Thread.new(client) do |sock|
          request_line = sock.gets
          next unless request_line

          path = request_line.split(" ")[1].to_s.split("?").first
          while (line = sock.gets)
            break if line == "\r\n" || line == "\n"
          end
          status, body = routes[path] || [404, {message: "Not Found"}]
          payload = JSON.generate(body)
          reason = status == 200 ? "OK" : "Not Found"
          sock.write(
            "HTTP/1.1 #{status} #{reason}\r\n" \
            "Content-Type: application/json\r\n" \
            "Content-Length: #{payload.bytesize}\r\n" \
            "Connection: close\r\n\r\n#{payload}"
          )
        ensure
          sock.close rescue nil
        end
      end
    rescue IOError, Errno::EBADF
      nil
    end
    yield "http://127.0.0.1:#{port}", routes
  ensure
    server&.close rescue nil
    thread&.join(2)
  end

  def init_onboarding_catalog(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "routes.yml"), <<~YAML)
      claude-code:
        provider: claude-code
        inference_policies: [unrestricted]
        allowed_harnesses: [pi, claude]
    YAML
    File.write(File.join(dir, "models.yml"), <<~YAML)
      models:
        - id: claude-opus-5-5
          route: claude-code
          harnesses: [pi, claude]
    YAML
    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: github
      project_rules:
        - owner: "*"
          visibility: public
          compartment: personal
          inference_policy: unrestricted
          default_template: github
      projects:
        - name: agent-plane
          title: Agent Plane
          compartment: personal
          inference_policy: unrestricted
          repositories: []
          default_template: setup
          pinned: true
    YAML
    File.write(File.join(dir, "templates/github.yml"), <<~YAML)
      name: github
      scope: reusable
      inference_policy: unrestricted
      harness: pi
      model: claude-opus-5-5
      model_set: [claude-opus-5-5]
      model_route: claude-code
      grants:
        propose_catalog_change: true
        sandbox:
          granted:
            network: public
    YAML
    File.write(File.join(dir, "templates/setup.yml"), <<~YAML)
      name: setup
      scope: reusable
      inference_policy: unrestricted
      harness: pi
      model: claude-opus-5-5
      model_set: [claude-opus-5-5]
      model_route: claude-code
      grants:
        catalog:
          granted:
            - propose_catalog_change
            - propose_new_project
            - check_connection_coverage
        sandbox:
          granted:
            network: public
    YAML

    run_git!(dir, "init", "-b", "main")
    run_git!(dir, "config", "user.email", "test@example.com")
    run_git!(dir, "config", "user.name", "Test")
    run_git!(dir, "add", ".")
    run_git!(dir, "commit", "-m", "initial onboarding catalog")
    run_git!(dir, "rev-parse", "HEAD").strip
  end

  def run_git!(dir, *args)
    out, status = Open3.capture2e("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{out}" unless status.success?
    out
  end

  def unseal_tokens(settings, lease, sealed)
    raw = Base64.urlsafe_decode64(sealed)
    nonce = raw.byteslice(0, 12)
    tag = raw.byteslice(-16, 16)
    ciphertext = raw.byteslice(12, raw.bytesize - 28)
    decipher = OpenSSL::Cipher.new("aes-256-gcm").decrypt
    decipher.key = settings.host_key
    decipher.iv = nonce
    decipher.auth_tag = tag
    decipher.auth_data = "ap-harness-v1:#{lease.runtime_id}:#{lease.harness_id}"
    JSON.parse(decipher.update(ciphertext) + decipher.final)
  end
end
