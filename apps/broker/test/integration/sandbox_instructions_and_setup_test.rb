require_relative "../support/placements_test_case"
require "open3"

class SandboxInstructionsAndSetupTest < PlacementsTest
  setup do
    McpToken.delete_all
    SandboxLease.delete_all
    HarnessLease.delete_all
    @catalog_dir = Dir.mktmpdir("ap-broker-setup-scripts-")
    @host_key_file = Tempfile.create("broker-instr-setup-host-key")
    @host_key_file.write(SecureRandom.hex(32))
    @host_key_file.flush

    @gateway_token = SecureRandom.hex(32)
    @env.merge!(
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_SESSION_REQUEST_LIMIT" => "100",
      "BROKER_PI_MODEL" => "claude-opus-5-5",
      "BROKER_PI_UPSTREAM_URL" => "https://127.0.0.1:4443/v1/chat/completions",
      "BROKER_PI_UPSTREAM_MODEL" => "claude-opus-5-5"
    )
    configure
  end

  teardown do
    if @host_key_file
      @host_key_file.close
      File.unlink(@host_key_file.path) if File.exist?(@host_key_file.path)
    end
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
    McpToken.delete_all
    SandboxLease.delete_all
    HarnessLease.delete_all
  end

  test "TemplateCatalog parses setup and resume on projects.yml and rejects NUL, blank, non-string, and oversized scripts" do
    rev = build_catalog_with_projects(@catalog_dir, projects: [
      {
        "name" => "example",
        "compartment" => "lab",
        "default_template" => "dev",
        "repositories" => ["git/git"],
        "setup" => "#!/usr/bin/env bash\nset -euo pipefail\nbundle install\n",
        "resume" => "git fetch origin\n"
      },
      {
        "name" => "plain",
        "compartment" => "lab",
        "default_template" => "dev",
        "repositories" => ["speedshop/plain"]
      }
    ])

    catalog = TemplateCatalog.load(@catalog_dir, revision: rev)
    proj = catalog.projects.fetch("example")
    assert_equal "#!/usr/bin/env bash\nset -euo pipefail\nbundle install\n", proj.setup_script
    assert_equal "git fetch origin\n", proj.resume_script

    resolved = catalog.resolve_project(project: "example", repository: "git/git")
    assert_equal proj.setup_script, resolved.setup_script
    assert_equal proj.resume_script, resolved.resume_script

    plain = catalog.projects.fetch("plain")
    assert_nil plain.setup_script
    assert_nil plain.resume_script

    # Rejects NUL bytes in setup
    Dir.mktmpdir("ap-broker-bad-nul-") do |dir|
      bad_rev = build_catalog_with_projects(dir, projects: [
        {"name" => "bad", "compartment" => "lab", "default_template" => "dev", "setup" => "echo hi\0bad"}
      ])
      assert_raises(TemplateCatalog::InvalidCatalog) { TemplateCatalog.load(dir, revision: bad_rev) }
    end

    # Rejects NUL bytes in resume
    Dir.mktmpdir("ap-broker-bad-resume-nul-") do |dir|
      bad_rev = build_catalog_with_projects(dir, projects: [
        {"name" => "bad", "compartment" => "lab", "default_template" => "dev", "resume" => "echo hi\0bad"}
      ])
      assert_raises(TemplateCatalog::InvalidCatalog) { TemplateCatalog.load(dir, revision: bad_rev) }
    end

    # Rejects > 65_536 bytes
    Dir.mktmpdir("ap-broker-bad-size-") do |dir|
      bad_rev = build_catalog_with_projects(dir, projects: [
        {"name" => "bad", "compartment" => "lab", "default_template" => "dev", "setup" => "a" * 65_537}
      ])
      assert_raises(TemplateCatalog::InvalidCatalog) { TemplateCatalog.load(dir, revision: bad_rev) }
    end

    # Rejects empty/blank string
    Dir.mktmpdir("ap-broker-bad-blank-") do |dir|
      bad_rev = build_catalog_with_projects(dir, projects: [
        {"name" => "bad", "compartment" => "lab", "default_template" => "dev", "setup" => "   \n"}
      ])
      assert_raises(TemplateCatalog::InvalidCatalog) { TemplateCatalog.load(dir, revision: bad_rev) }
    end

    # Rejects non-string
    Dir.mktmpdir("ap-broker-bad-type-") do |dir|
      bad_rev = build_catalog_with_projects(dir, projects: [
        {"name" => "bad", "compartment" => "lab", "default_template" => "dev", "resume" => 123}
      ])
      assert_raises(TemplateCatalog::InvalidCatalog) { TemplateCatalog.load(dir, revision: bad_rev) }
    end
  end

  test "SandboxLease#sign! signs setup_script and resume_script into the JWS lease and omits them when nil" do
    settings = BrokerSettings.current
    now = Time.now.to_i

    base_attrs = {
      operation_id: SecureRandom.hex(16),
      sandbox_id: SecureRandom.hex(16),
      launch_digest: Digest::SHA256.hexdigest("test-1"),
      project: "example",
      compartment: "lab",
      policy_revision: "revision-1",
      repository: "git/git",
      runtime_id: settings.runtime_id,
      provisioner_url: settings.provisioner_uri.to_s,
      cpus: 1,
      memory_mib: 512,
      status: "reserved",
      expires_at: now + 300
    }

    lease_with = SandboxLease.new(base_attrs).sign!(
      settings, now, "echo ok",
      setup_script: "bundle install",
      resume_script: "git fetch"
    )
    claims_with = payload(lease_with.signed_lease)
    assert_equal "bundle install", claims_with["setup_script"]
    assert_equal "git fetch", claims_with["resume_script"]

    lease_without = SandboxLease.new(
      base_attrs.merge(
        operation_id: SecureRandom.hex(16),
        sandbox_id: SecureRandom.hex(16),
        launch_digest: Digest::SHA256.hexdigest("test-2")
      )
    ).sign!(settings, now, "echo ok")
    claims_without = payload(lease_without.signed_lease)
    refute claims_without.key?("setup_script")
    refute claims_without.key?("resume_script")

    # End-to-end via POST /v1/sandboxes with catalog project setup & resume
    rev = build_catalog_with_projects(@catalog_dir, projects: [
      {
        "name" => "example",
        "compartment" => "lab",
        "default_template" => "dev",
        "repositories" => ["git/git"],
        "setup" => "mise install && bundle install",
        "resume" => "git status"
      }
    ])
    @env.merge!(
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_POLICY_REVISION" => rev
    )
    configure

    launch_token = CompactJws.sign(
      {
        "aud" => "lab-broker",
        "jti" => SecureRandom.hex(16),
        "project" => "example",
        "compartment" => "lab",
        "policy_revision" => rev,
        "repository" => "git/git",
        "cpus" => 1,
        "memory_mib" => 512,
        "lease_seconds" => 120,
        "command" => "bundle exec rake test",
        "iat" => now,
        "exp" => now + 120
      },
      @operator
    )

    @provider.replies << lambda do |req|
      id = payload(req.body.fetch("lease")).fetch("sub")
      reply(id, "running")
    end
    post "/v1/sandboxes", params: JSON.generate(launch: launch_token), headers: headers
    assert_response :ok

    prov_req = @provider.requests.pop(true)
    signed_claims = payload(prov_req.body.fetch("lease"))
    assert_equal "mise install && bundle install", signed_claims["setup_script"]
    assert_equal "git status", signed_claims["resume_script"]
  end

  test "POST /v1/mcp/tokens and /v1/mcp/authorize carry network, requestable, snapshot_status, and can_propose_catalog_change in SandboxCapabilityToken" do
    freeze_time do
      network_policy = {
        "mode" => "allowlist",
        "allow_hosts" => ["rubygems.org"],
        "allow_patterns" => ["*.github.com"],
        "allow_private" => ["100.69.122.10/32"],
        "deny_cidrs" => ["10.0.0.0/8"]
      }
      requestable = {
        "cpu" => 4,
        "memory_mib" => 4096,
        "features" => ["docker", "browser"],
        "network" => {"mode" => "public", "allow_hosts" => [], "allow_patterns" => [], "allow_private" => [], "deny_cidrs" => []}
      }

      # Full grant with warm snapshot and can_propose_catalog_change: true
      post "/v1/mcp/tokens",
        params: JSON.generate(
          session_id: "sess-instr-1",
          toolkit: "sandbox",
          sandbox_grant: {
            "project" => "example",
            "repository" => "git/git",
            "compartment" => "lab",
            "max_cpus" => 2,
            "max_memory_mib" => 1024,
            "max_concurrent" => 3,
            "allowed_features" => ["docker"],
            "network" => network_policy,
            "requestable" => requestable,
            "snapshot_status" => "warm",
            "can_propose_catalog_change" => true
          }
        ),
        headers: headers
      assert_response :created
      mcp_token = response.parsed_body.fetch("token")

      post "/v1/mcp/authorize",
        params: JSON.generate(mcp_token: mcp_token, toolkit: "sandbox", method: "initialize"),
        headers: headers(@gateway_token)
      assert_response :ok
      assert_equal true, response.parsed_body["credential_configured"]
      refute response.parsed_body.key?("authorization")

      _svc, svc_token = ServiceIdentity.register!(service_id: "mcp-gateway-instr-#{SecureRandom.hex(4)}", service_kind: "mcp-gateway", compartment: "lab", allowed_audiences: ["broker"])
      exchanged_1, _raw = IdentityTokenService.exchange!(gateway_token: svc_token, session_token: mcp_token, target_audience: "broker")
      internal_1 = McpGatewayAuthorizationService.authorize_internal!(
        exchanged_token: exchanged_1,
        server: "sandbox",
        method: "initialize",
        mcp_token_raw: mcp_token,
        settings: BrokerSettings.current
      )
      cap_header = nil
      internal_1.fetch("sealed_authorization").expose { |raw| cap_header = raw }
      cap_token = cap_header.delete_prefix("Bearer ")
      claims = SandboxCapabilityToken.verify(cap_token)
      assert_not_nil claims
      assert_equal network_policy, claims["network"]
      assert_equal requestable, claims["requestable"]
      assert_equal "warm", claims["snapshot_status"]
      assert_equal true, claims["can_propose_catalog_change"]

      # Minimal grant defaults snapshot_status to "base", can_propose_catalog_change to false, and omits optional network/requestable
      post "/v1/mcp/tokens",
        params: JSON.generate(
          session_id: "sess-instr-2",
          toolkit: "sandbox",
          sandbox_grant: {
            "max_cpus" => 1,
            "max_memory_mib" => 512
          }
        ),
        headers: headers
      assert_response :created
      minimal_token = response.parsed_body.fetch("token")

      post "/v1/mcp/authorize",
        params: JSON.generate(mcp_token: minimal_token, toolkit: "sandbox", method: "initialize"),
        headers: headers(@gateway_token)
      assert_response :ok
      assert_equal true, response.parsed_body["credential_configured"]
      refute response.parsed_body.key?("authorization")

      exchanged_2, _raw = IdentityTokenService.exchange!(gateway_token: svc_token, session_token: minimal_token, target_audience: "broker")
      internal_2 = McpGatewayAuthorizationService.authorize_internal!(
        exchanged_token: exchanged_2,
        server: "sandbox",
        method: "initialize",
        mcp_token_raw: minimal_token,
        settings: BrokerSettings.current
      )
      minimal_header = nil
      internal_2.fetch("sealed_authorization").expose { |raw| minimal_header = raw }
      minimal_cap = minimal_header.delete_prefix("Bearer ")
      minimal_claims = SandboxCapabilityToken.verify(minimal_cap)
      assert_not_nil minimal_claims
      assert_equal "base", minimal_claims["snapshot_status"]
      assert_equal false, minimal_claims["can_propose_catalog_change"]
      refute minimal_claims.key?("network")
      refute minimal_claims.key?("requestable")
    end
  end

  private

  def build_catalog_with_projects(dir, projects:)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "templates", "dev.yml"), <<~YAML)
      name: dev
      scope: reusable
      harness: claude
      default_model: claude-sonnet-4-6
    YAML
    File.write(File.join(dir, "projects.yml"), YAML.dump("default_template" => "dev", "projects" => projects))

    run_git!(dir, "init", "-q")
    run_git!(dir, "config", "user.email", "test@example.com")
    run_git!(dir, "config", "user.name", "Test")
    run_git!(dir, "add", ".")
    run_git!(dir, "commit", "-q", "-m", "init")
    run_git!(dir, "rev-parse", "HEAD").strip
  end

  def run_git!(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
