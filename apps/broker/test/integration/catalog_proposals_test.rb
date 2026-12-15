require_relative "../support/placements_test_case"
require "fileutils"
require "open3"

class CatalogProposalsTest < PlacementsTest
  setup do
    CatalogProposal.delete_all
    @catalog_dir = Dir.mktmpdir("ap-broker-proposals-")
    @host_key_file = Tempfile.new("host-key")
    @host_key_file.write(SecureRandom.hex(32))
    @host_key_file.flush
    @rev1 = init_git_catalog(@catalog_dir)
    @env["BROKER_CATALOG_PATH"] = @catalog_dir
    @env["BROKER_POLICY_REVISION"] = @rev1
    @env["BROKER_PROJECT"] = "acme/web-app"
    @env["BROKER_COMPARTMENT"] = "acme"
    @env["BROKER_REPOSITORY"] = "acme/web-app"
    @env["BROKER_HOST_KEY_FILE"] = @host_key_file.path
    configure
  end

  teardown do
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
    @host_key_file&.close!
  end

  test "blank template forbids propose_catalog_change and invalid boolean type fails catalog load" do
    catalog = BrokerSettings.current.catalog
    assert_equal false, catalog.templates.fetch("locked").propose_catalog_change_granted?
    assert_equal true, catalog.templates.fetch("dev").propose_catalog_change_granted?
    assert_equal true, catalog.templates.fetch("catalog-list").propose_catalog_change_granted?

    bad_dir = Dir.mktmpdir("ap-bad-grant-")
    begin
      Dir.children(@catalog_dir).each do |entry|
        next if entry == ".git"
        FileUtils.cp_r(File.join(@catalog_dir, entry), File.join(bad_dir, entry))
      end
      File.write(File.join(bad_dir, "templates/dev.yml"), <<~YAML)
        name: dev
        scope: reusable
        inference_policy: unrestricted
        harness: pi
        model: claude-opus-5-5
        model_set: [claude-opus-5-5]
        model_route: claude-code
        grants:
          propose_catalog_change: "yes"
      YAML

      err = assert_raises(TemplateCatalog::InvalidCatalog) do
        TemplateCatalog.load(bad_dir, revision: "bad")
      end
      assert_match(/propose_catalog_change must be a boolean/, err.message)
    ensure
      FileUtils.rm_rf(bad_dir)
    end
  end

  test "POST /v1/catalog/proposals is forbidden when template omits propose_catalog_change" do
    post "/v1/catalog/proposals",
      params: JSON.generate(
        session_id: "sess-locked-1",
        compartment: "acme",
        project: "acme/web-app",
        template: "locked",
        target_kind: "project",
        changes: {setup: "bundle install"},
        reason: "Add bundle install to setup"
      ),
      headers: headers

    assert_response :forbidden
    assert_equal "forbidden", response.parsed_body.fetch("error")
    assert_equal 0, CatalogProposal.count
  end

  test "scoped project proposal creation, listing, approval, git commit, reload, and snapshot rebuild flag" do
    post "/v1/catalog/proposals",
      params: JSON.generate(
        session_id: "sess-dev-1",
        compartment: "acme",
        project: "acme/web-app",
        template: "dev",
        target_kind: "project",
        changes: {
          setup: "bundle install && yarn install",
          resume: "git fetch --all"
        },
        reason: "Install Ruby and JS dependencies in snapshot setup"
      ),
      headers: headers

    assert_response :created
    created = response.parsed_body
    proposal_id = created.fetch("proposal_id")
    assert_equal "pending", created.fetch("status")
    assert_equal "projects.yml", created.fetch("target_path")
    assert_equal false, created.fetch("snapshot_rebuild_queued")
    assert_includes created.fetch("diff_preview"), "bundle install && yarn install"
    assert_includes created.fetch("diff_preview"), "git fetch --all"

    # Never self-applies: catalog still has old setup
    assert_nil BrokerSettings.current.catalog.projects.fetch("acme/web-app").setup_script

    # List pending proposals
    get "/v1/catalog/proposals?status=pending", headers: headers
    assert_response :ok
    listed = response.parsed_body.fetch("proposals")
    assert_equal 1, listed.length
    assert_equal proposal_id, listed.first.fetch("proposal_id")

    # Approve proposal
    post "/v1/catalog/proposals/#{proposal_id}/approve", headers: headers
    assert_response :ok
    approved = response.parsed_body
    assert_equal "applied", approved.fetch("status")
    assert_equal true, approved.fetch("snapshot_rebuild_queued")
    commit_sha = approved.fetch("commit_sha")
    assert_match(/\A[0-9a-f]{40}\z/, commit_sha)
    refute_equal @rev1, commit_sha
    assert_equal commit_sha, approved.fetch("policy_revision")

    # Verify Git commit was created and BrokerSettings reloaded immediately
    assert_equal commit_sha, git(@catalog_dir, "rev-parse", "HEAD").strip
    assert_includes git(@catalog_dir, "log", "-1", "--pretty=%B"), "Catalog proposal #{proposal_id}"
    assert_equal commit_sha, BrokerSettings.current.policy_revision
    assert_equal "bundle install && yarn install", BrokerSettings.current.catalog.projects.fetch("acme/web-app").setup_script
    assert_equal "git fetch --all", BrokerSettings.current.catalog.projects.fetch("acme/web-app").resume_script

    # Re-approving returns 409 conflict
    post "/v1/catalog/proposals/#{proposal_id}/approve", headers: headers
    assert_response :conflict
  end

  test "scoped template sandbox proposal updates network and cpu on approval without snapshot rebuild" do
    post "/v1/catalog/proposals",
      params: JSON.generate(
        session_id: "sess-dev-2",
        compartment: "acme",
        project: "acme/web-app",
        template: "dev",
        target_kind: "template",
        changes: {
          sandbox: {
            cpu: 4,
            network: ["rubygems.org", "registry.npmjs.org"]
          }
        },
        reason: "Allow package registries and 4 vCPU"
      ),
      headers: headers

    assert_response :created
    proposal_id = response.parsed_body.fetch("proposal_id")
    assert_equal "templates/dev.yml", response.parsed_body.fetch("target_path")

    post "/v1/catalog/proposals/#{proposal_id}/approve", headers: headers
    assert_response :ok
    approved = response.parsed_body
    assert_equal "applied", approved.fetch("status")
    assert_equal false, approved.fetch("snapshot_rebuild_queued")

    reloaded_tpl = BrokerSettings.current.catalog.templates.fetch("dev")
    assert_equal 4, reloaded_tpl.grants.dig("sandbox", "granted", "cpu")
    assert_equal "allowlist", reloaded_tpl.sandbox_network_policy.fetch("mode")
    assert_equal %w[registry.npmjs.org rubygems.org], reloaded_tpl.sandbox_network_policy.fetch("allow_hosts").sort
  end

  test "out-of-scope edits and invalid network CIDRs are rejected" do
    # Attempt to rename template is forbidden
    post "/v1/catalog/proposals",
      params: JSON.generate(
        session_id: "sess-dev-3",
        compartment: "acme",
        project: "acme/web-app",
        template: "dev",
        target_kind: "template",
        changes: {name: "locked"},
        reason: "Try to rename template"
      ),
      headers: headers
    assert_response :unprocessable_entity

    # Attempt to modify forbidden loopback CIDR in sandbox.network
    post "/v1/catalog/proposals",
      params: JSON.generate(
        session_id: "sess-dev-3",
        compartment: "acme",
        project: "acme/web-app",
        template: "dev",
        target_kind: "template",
        changes: {
          sandbox: {
            network: {private: ["127.0.0.0/8"]}
          }
        },
        reason: "Try to reach loopback"
      ),
      headers: headers
    assert_response :unprocessable_entity

    # Attempt to modify non-setup/resume field on project
    post "/v1/catalog/proposals",
      params: JSON.generate(
        session_id: "sess-dev-3",
        compartment: "acme",
        project: "acme/web-app",
        template: "dev",
        target_kind: "project",
        changes: {inference_policy: "unrestricted"},
        reason: "Try to change inference policy"
      ),
      headers: headers
    assert_response :unprocessable_entity

    # Session token trying to target another template is forbidden
    cap_token = SandboxCapabilityToken.mint({
      "session_id" => "sess-dev-3",
      "compartment" => "acme",
      "project" => "acme/web-app",
      "template" => "dev",
      "exp" => Time.now.to_i + 300
    })
    post "/v1/catalog/proposals",
      params: JSON.generate(
        session_id: "sess-dev-3",
        compartment: "acme",
        project: "acme/web-app",
        template: "locked",
        target_kind: "template",
        changes: {sandbox: {cpu: 4}},
        reason: "Try to modify another template"
      ),
      headers: {"Authorization" => "Bearer #{cap_token}", "Content-Type" => "application/json"}
    assert_response :forbidden
    assert_equal 0, CatalogProposal.count
  end

  test "rejecting a proposal marks it rejected and leaves catalog untouched" do
    before_projects = File.read(File.join(@catalog_dir, "projects.yml"))

    post "/v1/catalog/proposals",
      params: JSON.generate(
        session_id: "sess-dev-4",
        compartment: "acme",
        project: "acme/web-app",
        template: "dev",
        target_kind: "project",
        changes: {resume: "echo hello"},
        reason: "Add echo on resume"
      ),
      headers: headers
    assert_response :created
    proposal_id = response.parsed_body.fetch("proposal_id")

    post "/v1/catalog/proposals/#{proposal_id}/reject", headers: headers
    assert_response :ok
    assert_equal "rejected", response.parsed_body.fetch("status")
    assert_nil response.parsed_body["commit_sha"]

    assert_equal before_projects, File.read(File.join(@catalog_dir, "projects.yml"))
    assert_equal @rev1, git(@catalog_dir, "rev-parse", "HEAD").strip
    assert_equal @rev1, BrokerSettings.current.policy_revision
  end

  test "POST /mcp/catalog JSON-RPC tools/call propose_catalog_change works end-to-end with McpToken" do
    # Issue a plane-provided catalog MCP token without needing an external Connection
    post "/v1/mcp/tokens",
      params: JSON.generate(
        session_id: "sess-mcp-1",
        compartment: "acme",
        toolkit: "catalog",
        metadata: {
          project: "acme/web-app",
          template: "catalog-list"
        }
      ),
      headers: headers
    assert_response :created
    mcp_raw_token = response.parsed_body.fetch("token")
    mcp_headers = {
      "Authorization" => "Bearer #{mcp_raw_token}",
      "Content-Type" => "application/json"
    }

    # initialize
    post "/mcp/catalog",
      params: JSON.generate(jsonrpc: "2.0", id: 1, method: "initialize", params: {}),
      headers: mcp_headers
    assert_response :ok
    assert_equal "agent-plane-catalog", response.parsed_body.dig("result", "serverInfo", "name")
    assert_includes response.parsed_body.dig("result", "instructions").to_s, "get_catalog_config"
    assert_includes response.parsed_body.dig("result", "instructions").to_s, "propose_catalog_change"

    # tools/list
    post "/mcp/catalog",
      params: JSON.generate(jsonrpc: "2.0", id: 2, method: "tools/list", params: {}),
      headers: mcp_headers
    assert_response :ok
    tool_names = response.parsed_body.dig("result", "tools").map { |t| t.fetch("name") }
    assert_equal %w[get_catalog_config propose_catalog_change], tool_names

    # tools/call get_catalog_config
    post "/mcp/catalog",
      params: JSON.generate(
        jsonrpc: "2.0",
        id: 21,
        method: "tools/call",
        params: {name: "get_catalog_config", arguments: {}}
      ),
      headers: mcp_headers
    assert_response :ok
    read_content = response.parsed_body.dig("result", "structuredContent")
    assert_equal "acme/web-app", read_content["project"]
    assert_equal "catalog-list", read_content["template"]
    assert_equal "acme/web-app", read_content.dig("project_config", "name")
    assert_includes read_content["template_yaml"], "propose_catalog_change"

    # tools/call propose_catalog_change
    post "/mcp/catalog",
      params: JSON.generate(
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "propose_catalog_change",
          arguments: {
            target_kind: "project",
            changes: {setup: "mise install"},
            reason: "Install toolchain in project snapshot"
          }
        }
      ),
      headers: mcp_headers
    assert_response :ok
    result = response.parsed_body.fetch("result")
    assert_equal false, result.fetch("isError")
    proposal_data = result.fetch("structuredContent")
    assert_equal "pending", proposal_data.fetch("status")
    assert_equal "sess-mcp-1", proposal_data.fetch("session_id")
    assert_equal "acme/web-app", proposal_data.fetch("project")
    assert_equal "catalog-list", proposal_data.fetch("template")

    # Attempting to target another template via MCP returns isError: true
    post "/mcp/catalog",
      params: JSON.generate(
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "propose_catalog_change",
          arguments: {
            template: "locked",
            target_kind: "template",
            changes: {sandbox: {cpu: 2}},
            reason: "Cross-template attempt"
          }
        }
      ),
      headers: mcp_headers
    assert_response :ok
    assert_equal true, response.parsed_body.dig("result", "isError")
    assert_equal "forbidden", response.parsed_body.dig("result", "structuredContent", "error")
  end

  test "template proposal can modify arbitrary template fields and push directly to a configured git remote" do
    bare_remote = Dir.mktmpdir("ap-catalog-bare-")
    work_dir = Dir.mktmpdir("ap-catalog-work-")
    git(bare_remote, "init", "--bare", "-b", "main")
    git(@catalog_dir, "remote", "add", "origin", bare_remote)
    git(@catalog_dir, "push", "-u", "origin", "main")

    post "/v1/catalog/proposals",
      params: JSON.generate(
        session_id: "sess-dev-5",
        compartment: "acme",
        project: "acme/web-app",
        template: "dev",
        target_kind: "template",
        changes: {
          description: "Updated dev template description",
          harnesses: %w[pi claude],
          grants: {
            sandbox: {
              granted: {
                cpu: 4
              }
            }
          }
        },
        reason: "Update description, harnesses, and CPU"
      ),
      headers: headers
    assert_response :created
    proposal_id = response.parsed_body.fetch("proposal_id")

    old_remote = ENV["BROKER_CATALOG_GIT_REMOTE"]
    old_branch = ENV["BROKER_CATALOG_GIT_BRANCH"]
    old_work = ENV["BROKER_CATALOG_WORK_DIR"]
    begin
      ENV["BROKER_CATALOG_GIT_REMOTE"] = bare_remote
      ENV["BROKER_CATALOG_GIT_BRANCH"] = "main"
      ENV["BROKER_CATALOG_WORK_DIR"] = work_dir

      post "/v1/catalog/proposals/#{proposal_id}/approve", headers: headers
      assert_response :ok
      body = response.parsed_body
      assert_equal "applied", body["status"]
      assert_match(/\A[0-9a-f]{40}\z/, body["commit_sha"])

      remote_head = git(bare_remote, "rev-parse", "refs/heads/main").strip
      assert_equal body["commit_sha"], remote_head

      remote_yaml = YAML.safe_load(git(bare_remote, "show", "refs/heads/main:templates/dev.yml"))
      assert_equal "Updated dev template description", remote_yaml["description"]
      assert_equal %w[pi claude], remote_yaml["harnesses"]
      assert_equal 4, remote_yaml.dig("grants", "sandbox", "granted", "cpu")
      assert_equal "2GiB", remote_yaml.dig("grants", "sandbox", "granted", "memory")
      assert_equal true, remote_yaml.dig("grants", "propose_catalog_change")
    ensure
      ENV["BROKER_CATALOG_GIT_REMOTE"] = old_remote
      ENV["BROKER_CATALOG_GIT_BRANCH"] = old_branch
      ENV["BROKER_CATALOG_WORK_DIR"] = old_work
      FileUtils.rm_rf(bare_remote)
      FileUtils.rm_rf(work_dir)
    end
  end

  test "HarnessLease auto-mints catalog MCP token when template grants propose_catalog_change" do
    settings = BrokerSettings.current
    dev_tpl = settings.catalog.templates.fetch("dev")
    locked_tpl = settings.catalog.templates.fetch("locked")

    dev_lease = HarnessLease.new(
      session_id: "sess-auto-mcp-1",
      harness_id: SecureRandom.hex(16),
      runtime_id: settings.runtime_id,
      project: "acme/web-app",
      compartment: "acme",
      template: "dev",
      expires_at: Time.now.to_i + 600
    )
    dev_sealed = dev_lease.sealed_tokens(settings, template: dev_tpl)
    dev_tokens = unseal_tokens(settings, dev_lease, dev_sealed)
    assert_includes dev_tokens.fetch("mcp_servers"), "catalog"
    catalog_token = dev_tokens.dig("mcp_tokens", "catalog")
    assert catalog_token.start_with?(McpToken::TOKEN_PREFIX)

    # Verify the minted token works against /mcp/catalog
    post "/mcp/catalog",
      params: JSON.generate(jsonrpc: "2.0", id: 1, method: "tools/list"),
      headers: {"Authorization" => "Bearer #{catalog_token}", "Content-Type" => "application/json"}
    assert_response :ok
    assert_equal %w[get_catalog_config propose_catalog_change], response.parsed_body.dig("result", "tools").map { |t| t["name"] }

    locked_lease = HarnessLease.new(
      session_id: "sess-auto-mcp-2",
      harness_id: SecureRandom.hex(16),
      runtime_id: settings.runtime_id,
      project: "acme/web-app",
      compartment: "acme",
      template: "locked",
      expires_at: Time.now.to_i + 600
    )
    locked_sealed = locked_lease.sealed_tokens(settings, template: locked_tpl)
    locked_tokens = unseal_tokens(settings, locked_lease, locked_sealed)
    assert_nil locked_tokens["mcp_servers"]
    assert_nil locked_tokens["mcp_tokens"]
  end

  private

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

  def init_git_catalog(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "routes.yml"), <<~YAML)
      claude-code:
        provider: claude-code
        inference_policies: [usa-no-train, unrestricted]
        allowed_harnesses: [pi, claude]
    YAML
    File.write(File.join(dir, "models.yml"), <<~YAML)
      models:
        - id: claude-opus-5-5
          route: claude-code
          harnesses: [pi, claude]
    YAML
    File.write(File.join(dir, "templates/locked.yml"), <<~YAML)
      name: locked
      scope: reusable
      inference_policy: unrestricted
      harness: pi
      model: claude-opus-5-5
      model_set: [claude-opus-5-5]
      model_route: claude-code
    YAML
    File.write(File.join(dir, "templates/dev.yml"), <<~YAML)
      name: dev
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
            cpu: 2
            memory: 2GiB
            network: none
    YAML
    File.write(File.join(dir, "templates/catalog-list.yml"), <<~YAML)
      name: catalog-list
      scope: reusable
      inference_policy: unrestricted
      harness: pi
      model: claude-opus-5-5
      model_set: [claude-opus-5-5]
      model_route: claude-code
      grants:
        catalog:
          granted: [propose_catalog_change]
        sandbox:
          granted:
            cpu: 2
            network: none
    YAML
    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: dev
      projects:
        - name: acme/web-app
          compartment: acme
          inference_policy: unrestricted
          repositories:
            - url: https://github.com/acme/web-app.git
          default_template: dev
    YAML

    git(dir, "init", "-b", "main")
    git(dir, "config", "user.name", "Test")
    git(dir, "config", "user.email", "test@example.com")
    git(dir, "add", ".")
    git(dir, "commit", "-m", "initial catalog")
    git(dir, "rev-parse", "HEAD").strip
  end

  def git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
