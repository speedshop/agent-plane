require_relative "../support/placements_test_case"
require "open3"

class GitIdentityTest < PlacementsTest
  setup do
    Connection.delete_all
    @catalog_dir = Dir.mktmpdir("ap-broker-git-identity-")
    @rev = init_git_identity_catalog(@catalog_dir)
    @captured_leases = []

    @provider.stop
    @provider = LoopbackProvisioner.new do |request|
      if request.method == "GET"
        ["200 OK", JSON.generate(sandbox_id: request.path.split("/").last, status: "running")]
      else
        claims = payload(request.body.fetch("lease"))
        @captured_leases << claims
        ["200 OK", JSON.generate(sandbox_id: claims.fetch("sub"), status: "running")]
      end
    end

    @env["BROKER_PROVISIONER_URL"] = @provider.origin
    @env["BROKER_CATALOG_PATH"] = @catalog_dir
    @env["BROKER_POLICY_REVISION"] = @rev
    @env["BROKER_MAX_CPUS"] = "4"
    @env["BROKER_MAX_MEMORY_MIB"] = "2048"
    configure
  end

  teardown do
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
  end

  test "workspace lease includes split author and github app committer without co_author" do
    Connection.create!(
      name: "speedshop-github",
      compartment: "speedshop",
      kind: "github_app",
      service: "github",
      metadata: {
        "app_id" => "12345",
        "installation_id" => "67890",
        "git_committer" => "agentplane-for-agentplane[bot] <6205839+agentplane-for-agentplane[bot]@users.noreply.github.com>"
      }
    )

    session_id = SecureRandom.hex(16)
    HarnessLease.create!(
      operation_id: SecureRandom.hex(16),
      harness_id: SecureRandom.hex(16),
      launch_digest: SecureRandom.hex(32),
      project: "speedshop/agent-plane",
      compartment: "speedshop",
      repository: "speedshop/agent-plane",
      policy_revision: @rev,
      template: "github",
      harness: "claude",
      interface: "stream-json",
      session_id: session_id,
      model_id: "claude-sonnet-4-6",
      runtime_id: @env.fetch("BROKER_RUNTIME_ID"),
      provisioner_url: @provider.origin,
      cpus: 1,
      memory_mib: 1536,
      status: "running",
      expires_at: Time.now.to_i + 600
    )

    submit(custom_workspace_launch(
      "project" => "speedshop/agent-plane",
      "compartment" => "speedshop",
      "repository" => "speedshop/agent-plane",
      "policy_revision" => @rev,
      "workspace" => {"session_id" => session_id, "resume_from" => nil}
    ))
    assert_response :success

    git = @captured_leases.last.dig("workspace", "git")
    assert_equal({"name" => "Nate Berkopec", "email" => "nate.berkopec@gmail.com"}, git["author"])
    assert_equal(
      {"name" => "agentplane-for-agentplane[bot]", "email" => "6205839+agentplane-for-agentplane[bot]@users.noreply.github.com"},
      git["committer"]
    )
    assert_nil git["co_author"]
  end

  test "declared project inherits git_author from matching rule and derives committer from app_slug and bot_user_id" do
    Connection.create!(
      name: "acme-github",
      compartment: "acme",
      kind: "github_app",
      service: "github",
      metadata: {"app_slug" => "ap-acme", "bot_user_id" => "999001"}
    )

    session_id = SecureRandom.hex(16)
    HarnessLease.create!(
      operation_id: SecureRandom.hex(16),
      harness_id: SecureRandom.hex(16),
      launch_digest: SecureRandom.hex(32),
      project: "acme/web",
      compartment: "acme",
      repository: "acme/web",
      policy_revision: @rev,
      template: "github",
      harness: "codex",
      interface: "rpc",
      session_id: session_id,
      model_id: "gpt-5.3-codex",
      runtime_id: @env.fetch("BROKER_RUNTIME_ID"),
      provisioner_url: @provider.origin,
      cpus: 1,
      memory_mib: 1536,
      status: "running",
      expires_at: Time.now.to_i + 600
    )

    submit(custom_workspace_launch(
      "project" => "acme/web",
      "compartment" => "acme",
      "repository" => "acme/web",
      "policy_revision" => @rev,
      "workspace" => {"session_id" => session_id, "resume_from" => nil}
    ))
    assert_response :success

    git = @captured_leases.last.dig("workspace", "git")
    assert_equal({"name" => "Acme Dev", "email" => "dev@acme.example"}, git["author"])
    assert_equal({"name" => "ap-acme[bot]", "email" => "999001+ap-acme[bot]@users.noreply.github.com"}, git["committer"])
    assert_nil git["co_author"]
  end

  test "sandbox capability token carries live harness and model across mid-session model switches" do
    session_id = SecureRandom.hex(16)
    harness_lease = HarnessLease.create!(
      operation_id: SecureRandom.hex(16),
      harness_id: SecureRandom.hex(16),
      launch_digest: SecureRandom.hex(32),
      project: "speedshop/agent-plane",
      compartment: "speedshop",
      repository: "speedshop/agent-plane",
      policy_revision: @rev,
      template: "github",
      harness: "claude",
      interface: "stream-json",
      session_id: session_id,
      model_id: "claude-sonnet-4-6",
      runtime_id: @env.fetch("BROKER_RUNTIME_ID"),
      provisioner_url: @provider.origin,
      cpus: 1,
      memory_mib: 1536,
      status: "running",
      expires_at: Time.now.to_i + 600
    )

    claims = McpGatewayAuthorizationService.active_harness_claims(session_id)
    assert_equal({"harness" => "claude", "model" => "claude-sonnet-4-6"}, claims)

    harness_lease.update!(model_id: "claude-opus-4-6")
    updated_claims = McpGatewayAuthorizationService.active_harness_claims(session_id)
    assert_equal({"harness" => "claude", "model" => "claude-opus-4-6"}, updated_claims)

    assert_equal({}, McpGatewayAuthorizationService.active_harness_claims(SecureRandom.hex(16)))
  end

  test "leaves git author and committer unconfigured when neither project nor rule sets git_author" do
    session_id = SecureRandom.hex(16)
    submit(custom_workspace_launch(
      "project" => "unconfigured/repo",
      "compartment" => "oss",
      "repository" => "unconfigured/repo",
      "policy_revision" => @rev,
      "workspace" => {"session_id" => session_id, "resume_from" => nil}
    ))
    assert_response :success

    assert_nil @captured_leases.last.dig("workspace", "git")
  end

  test "one-shot command lease includes git stand_in_token when template grants GH_TOKEN" do
    Connection.create!(
      name: "speedshop-github",
      compartment: "speedshop",
      kind: "github_app",
      service: "github",
      metadata: {
        "app_id" => "12345",
        "installation_id" => "67890"
      }
    )

    submit(custom_workspace_launch(
      "project" => "speedshop/agent-plane",
      "compartment" => "speedshop",
      "repository" => "speedshop/agent-plane",
      "policy_revision" => @rev,
      "command" => "echo hello"
    ))
    assert_response :success

    token = @captured_leases.last.dig("git", "stand_in_token")
    assert_kind_of String, token
    assert token.start_with?("ap_si_"), "expected ap_si_ stand-in token, got: #{token.inspect}"
    stand_in = StandIn.find_by!(sandbox_id: response.parsed_body.fetch("sandbox_id"))
    assert_equal ["speedshop/agent-plane"], stand_in.effective_repositories
  end

  test "sandbox lease wires template GH_TOKEN permissions and repositories through StandIn to GithubAppMinter" do
    rsa_key = OpenSSL::PKey::RSA.generate(2048)
    mint_requests = []
    github_stub = LoopbackProvisioner.new do |req|
      if req.method == "POST" && req.path == "/app/installations/67890/access_tokens"
        mint_requests << req.body
        ["201 Created", JSON.generate(
          token: "ghs_template_scoped_#{SecureRandom.hex(6)}",
          expires_at: (Time.now.utc + 600).iso8601,
          permissions: req.body["permissions"]
        )]
      else
        ["200 OK", JSON.generate(ok: true)]
      end
    end

    File.write(File.join(@catalog_dir, "templates", "github.yml"), <<~YAML)
      name: github
      scope: reusable
      description: General coding template
      inference_policy: unrestricted
      harness: claude
      default_model: claude-sonnet-4-6
      model_set:
        - claude-sonnet-4-6
        - gpt-5.3-codex
      grants:
        env:
          GH_TOKEN:
            connection: speedshop-github
            repositories:
              - speedshop/agent-plane
              - speedshop/agent-plane-ghsa-1234
            permissions:
              contents: read
              pull_requests: write
    YAML
    git(@catalog_dir, "add", ".")
    git(@catalog_dir, "commit", "-q", "-m", "add gh grant permissions and repositories")
    scoped_rev = git(@catalog_dir, "rev-parse", "HEAD").strip

    egress_token = SecureRandom.hex(32)
    @env["BROKER_EGRESS_TOKEN"] = egress_token
    @env["BROKER_ALLOW_LOOPBACK_UPSTREAMS"] = "1"
    @env["BROKER_POLICY_REVISION"] = scoped_rev
    configure

    Connection.create!(
      name: "speedshop-github",
      compartment: "speedshop",
      kind: "github_app",
      service: "github",
      metadata: {
        "app_id" => "12345",
        "installation_id" => "67890",
        "api_base_url" => github_stub.origin,
        "endpoints" => {"api" => github_stub.origin, "git" => github_stub.origin}
      },
      secret: rsa_key.to_pem
    )

    submit(custom_workspace_launch(
      "project" => "speedshop/agent-plane",
      "compartment" => "speedshop",
      "repository" => "speedshop/agent-plane",
      "policy_revision" => scoped_rev,
      "command" => "echo hello"
    ))
    assert_response :success

    claims = @captured_leases.last
    token = claims.dig("git", "stand_in_token")
    attestation = claims.fetch("egress_attestation")

    post "/v1/stand_ins/proxy",
      params: "",
      headers: headers(egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => token,
        "X-Agent-Plane-Sandbox-Attestation" => attestation,
        "X-Agent-Plane-Target-Endpoint" => "api",
        "X-Agent-Plane-Target-Path" => "/repos/speedshop/agent-plane-ghsa-1234/pulls",
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Auth-Mode" => "bearer"
      )
    assert_response :ok
    assert_equal 1, mint_requests.size
    assert_equal ["agent-plane", "agent-plane-ghsa-1234"], mint_requests.first["repositories"]
    assert_equal({"contents" => "read", "pull_requests" => "write"}, mint_requests.first["permissions"])
  ensure
    github_stub&.stop
  end

  test "revokes stand-in token immediately when one-shot sandbox exits" do
    Connection.create!(
      name: "speedshop-github",
      compartment: "speedshop",
      kind: "github_app",
      service: "github",
      metadata: {
        "app_id" => "12345",
        "installation_id" => "67890"
      }
    )

    sandbox_status = "running"
    @provider.stop
    @provider = LoopbackProvisioner.new do |request|
      if request.method == "GET"
        body = {sandbox_id: request.path.split("/").last, status: sandbox_status}
        if sandbox_status == "exited"
          body.merge!(exit_code: 0, stdout: "ok\n", stderr: "")
        end
        ["200 OK", JSON.generate(body)]
      else
        claims = payload(request.body.fetch("lease"))
        @captured_leases << claims
        ["200 OK", JSON.generate(sandbox_id: claims.fetch("sub"), status: "running")]
      end
    end
    @env["BROKER_PROVISIONER_URL"] = @provider.origin
    configure

    submit(custom_workspace_launch(
      "project" => "speedshop/agent-plane",
      "compartment" => "speedshop",
      "repository" => "speedshop/agent-plane",
      "policy_revision" => @rev,
      "command" => "echo hello",
      "lease_seconds" => 300
    ))
    assert_response :success

    sandbox_id = response.parsed_body.fetch("sandbox_id")
    token = @captured_leases.last.dig("git", "stand_in_token")
    attestation = @captured_leases.last.fetch("egress_attestation")
    assert token.start_with?("ap_si_")
    assert StandIn.authenticate(token).active?

    sandbox_status = "exited"
    get "/v1/sandboxes/#{sandbox_id}", headers: headers
    assert_response :ok
    assert_equal "exited", response.parsed_body.fetch("status")

    stand_in = StandIn.find_by!(sandbox_id: sandbox_id)
    assert stand_in.revoked?, "expected stand-in to be revoked when sandbox exited"

    egress_token = SecureRandom.hex(32)
    @env["BROKER_EGRESS_TOKEN"] = egress_token
    configure
    post "/v1/stand_ins/proxy",
      headers: headers(egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => token,
        "X-Agent-Plane-Sandbox-Attestation" => attestation,
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Target-Endpoint" => "api",
        "X-Agent-Plane-Target-Path" => "/repos/speedshop/agent-plane"
      )
    assert_error 401, "stand_in_revoked"
  end

  test "revokes stand-in token when workspace sandbox is suspended" do
    Connection.create!(
      name: "speedshop-github",
      compartment: "speedshop",
      kind: "github_app",
      service: "github",
      metadata: {
        "app_id" => "12345",
        "installation_id" => "67890"
      }
    )

    @provider.stop
    @provider = LoopbackProvisioner.new do |request|
      if request.method == "POST" && request.path.end_with?("/suspend")
        sandbox_id = request.path.split("/")[-2]
        ["200 OK", JSON.generate(sandbox_id: sandbox_id, status: "suspended")]
      elsif request.method == "GET"
        ["200 OK", JSON.generate(sandbox_id: request.path.split("/").last, status: "running")]
      else
        claims = payload(request.body.fetch("lease"))
        @captured_leases << claims
        ["200 OK", JSON.generate(sandbox_id: claims.fetch("sub"), status: "running")]
      end
    end
    @env["BROKER_PROVISIONER_URL"] = @provider.origin
    configure

    session_id = SecureRandom.hex(16)
    submit(custom_workspace_launch(
      "project" => "speedshop/agent-plane",
      "compartment" => "speedshop",
      "repository" => "speedshop/agent-plane",
      "policy_revision" => @rev,
      "lease_seconds" => 300,
      "workspace" => {"session_id" => session_id, "resume_from" => nil}
    ))
    assert_response :success

    sandbox_id = response.parsed_body.fetch("sandbox_id")
    token = @captured_leases.last.dig("workspace", "git", "stand_in_token")
    attestation = @captured_leases.last.fetch("egress_attestation")
    assert token.start_with?("ap_si_")
    assert StandIn.authenticate(token).active?

    now = Time.now.to_i
    suspend_token = CompactJws.sign(
      {
        "aud" => @env.fetch("BROKER_ID"),
        "sub" => sandbox_id,
        "session_id" => session_id,
        "project" => "speedshop/agent-plane",
        "compartment" => "speedshop",
        "repository" => "speedshop/agent-plane",
        "policy_revision" => @rev,
        "iat" => now,
        "exp" => now + 60
      },
      @operator,
      type: "ap-suspend+jwt"
    )
    post "/v1/sandboxes/#{sandbox_id}/suspend",
      params: JSON.generate(launch: suspend_token),
      headers: headers
    assert_response :ok
    assert_equal "suspended", response.parsed_body.fetch("status")

    egress_token = SecureRandom.hex(32)
    @env["BROKER_EGRESS_TOKEN"] = egress_token
    configure
    post "/v1/stand_ins/proxy",
      headers: headers(egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => token,
        "X-Agent-Plane-Sandbox-Attestation" => attestation,
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Target-Endpoint" => "api",
        "X-Agent-Plane-Target-Path" => "/repos/speedshop/agent-plane"
      )
    assert_error 401, "stand_in_revoked"
  end

  test "stand-in egress fails closed when owning sandbox lease is already closed" do
    Connection.create!(
      name: "speedshop-github",
      compartment: "speedshop",
      kind: "github_app",
      service: "github",
      metadata: {
        "app_id" => "12345",
        "installation_id" => "67890"
      }
    )

    submit(custom_workspace_launch(
      "project" => "speedshop/agent-plane",
      "compartment" => "speedshop",
      "repository" => "speedshop/agent-plane",
      "policy_revision" => @rev,
      "command" => "echo hello",
      "lease_seconds" => 300
    ))
    assert_response :success

    sandbox_id = response.parsed_body.fetch("sandbox_id")
    token = @captured_leases.last.dig("git", "stand_in_token")
    attestation = @captured_leases.last.fetch("egress_attestation")

    SandboxLease.where(sandbox_id: sandbox_id).update_all(status: "expired")

    egress_token = SecureRandom.hex(32)
    @env["BROKER_EGRESS_TOKEN"] = egress_token
    configure
    post "/v1/stand_ins/proxy",
      headers: headers(egress_token).merge(
        "X-Agent-Plane-Stand-In-Token" => token,
        "X-Agent-Plane-Sandbox-Attestation" => attestation,
        "X-Agent-Plane-Target-Method" => "GET",
        "X-Agent-Plane-Target-Endpoint" => "api",
        "X-Agent-Plane-Target-Path" => "/repos/speedshop/agent-plane"
      )
    assert_error 401, "stand_in_revoked"
    assert StandIn.find_by!(sandbox_id: sandbox_id).revoked?
  end

  private

  def custom_workspace_launch(overrides = {})
    now = Time.now.to_i
    claims = {
      "aud" => @env.fetch("BROKER_ID"),
      "jti" => SecureRandom.hex(16),
      "project" => "speedshop/agent-plane",
      "compartment" => "speedshop",
      "policy_revision" => @rev,
      "iat" => now,
      "exp" => now + 60,
      "repository" => "speedshop/agent-plane",
      "cpus" => 1,
      "memory_mib" => 512,
      "lease_seconds" => 60
    }.merge(overrides)
    CompactJws.sign(claims, @operator)
  end

  def init_git_identity_catalog(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: github

      project_rules:
        - owner: speedshop
          compartment: speedshop
          inference_policy: unrestricted
          default_template: github
          git_author: Nate Berkopec <nate.berkopec@gmail.com>
        - owner: acme
          compartment: acme
          inference_policy: unrestricted
          default_template: github
          git_author: Acme Dev <dev@acme.example>
        - owner: unconfigured
          compartment: oss
          inference_policy: unrestricted
          default_template: github

      projects:
        - name: acme/web
          title: Acme Web
          compartment: acme
          inference_policy: unrestricted
          repositories:
            - url: https://github.com/acme/web.git
              path: /work/web
          default_template: github
    YAML

    File.write(File.join(dir, "templates", "github.yml"), <<~YAML)
      name: github
      scope: reusable
      description: General coding template
      inference_policy: unrestricted
      harness: claude
      default_model: claude-sonnet-4-6
      model_set:
        - claude-sonnet-4-6
        - gpt-5.3-codex
      grants:
        env:
          GH_TOKEN:
            connection: speedshop-github
    YAML

    git(dir, "init", "-q")
    git(dir, "config", "user.name", "Test")
    git(dir, "config", "user.email", "test@example.com")
    git(dir, "add", ".")
    git(dir, "commit", "-q", "-m", "initial")
    git(dir, "rev-parse", "HEAD").strip
  end

  def git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
