require_relative "../support/placements_test_case"
require "open3"

class CatalogRevisionTest < PlacementsTest
  setup do
    @catalog_dir = Dir.mktmpdir("ap-broker-catalog-")
    @rev1, @rev2 = init_two_revision_catalog(@catalog_dir)
    @provider.stop
    @provider = LoopbackProvisioner.new do |request|
      if request.method == "GET"
        ["200 OK", JSON.generate(sandbox_id: request.path.split("/").last, status: "running")]
      else
        claims = payload(request.body.fetch("lease"))
        ["200 OK", JSON.generate(sandbox_id: claims.fetch("sub"), status: "running")]
      end
    end
    @env["BROKER_PROVISIONER_URL"] = @provider.origin
    @env["BROKER_CATALOG_PATH"] = @catalog_dir
    @env["BROKER_POLICY_REVISION"] = @rev2
    @env["BROKER_MAX_CPUS"] = "4"
    @env["BROKER_MAX_MEMORY_MIB"] = "2048"
    configure
  end

  teardown do
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
  end

  test "broker independently authorizes declared projects, rule-derived repos, and scratch at current reviewed revision" do
    submit(launch({"project" => "acme/web", "compartment" => "acme",
      "repository" => "acme/web", "policy_revision" => @rev2}))
    assert_response :success
    sandbox_id = response.parsed_body.fetch("sandbox_id")
    get "/v1/sandboxes/#{sandbox_id}", headers: headers
    assert_response :success

    submit(launch({"project" => "speedshop/new-tool", "compartment" => "speedshop",
      "repository" => "speedshop/new-tool", "policy_revision" => @rev2}))
    assert_response :success

    submit(launch({"project" => "scratch", "compartment" => "personal",
      "repository" => "scratch", "policy_revision" => @rev2, "template" => "scratch"}))
    assert_response :success
  end

  test "broker refuses superseded catalog revision with 409 and unknown revision with 403" do
    submit(launch({"project" => "acme/web", "compartment" => "acme",
      "repository" => "acme/web", "policy_revision" => @rev1}))
    assert_error 409, "catalog_revision_superseded"

    submit(launch({"project" => "acme/web", "compartment" => "acme",
      "repository" => "acme/web", "policy_revision" => "a" * 40}))
    assert_error 403, "launch_not_authorized"
  end

  test "broker independently refuses tampered compartment, unmatched repo, and disallowed template" do
    submit(launch({"project" => "speedshop/new-tool", "compartment" => "personal",
      "repository" => "speedshop/new-tool", "policy_revision" => @rev2}))
    assert_error 403, "launch_not_authorized"

    submit(launch({"project" => "acme/web", "compartment" => "acme",
      "repository" => "speedshop/new-tool", "policy_revision" => @rev2}))
    assert_error 403, "launch_not_authorized"

    submit(launch({"project" => "unknown-org/private-repo", "compartment" => "oss",
      "repository" => "unknown-org/private-repo", "policy_revision" => @rev2}))
    assert_error 403, "launch_not_authorized"

    submit(launch({"project" => "speedshop/new-tool", "compartment" => "speedshop",
      "repository" => "speedshop/new-tool", "policy_revision" => @rev2, "template" => "scratch"}))
    assert_error 403, "launch_not_authorized"
  end

  test "broker refuses to boot when configured policy revision does not exist in catalog repo" do
    @env["BROKER_POLICY_REVISION"] = "f" * 40
    assert_raises(TemplateCatalog::UnknownRevision) { configure }
  end

  test "broker applies template granted sandbox cpu and memory to standalone command and workspace launches" do
    File.write(File.join(@catalog_dir, "templates/heavy.yml"), <<~YAML)
      name: heavy
      scope: project-pinned
      project: acme/heavy
      compartment: acme
      inference_policy: usa-no-train
      harness: pi
      model: claude-opus-5-5
      model_set: [claude-opus-5-5]
      model_route: claude-code
      grants:
        sandbox:
          granted:
            cpu: 4
            memory: 8GiB
            network: public
    YAML
    File.write(File.join(@catalog_dir, "projects.yml"), File.read(File.join(@catalog_dir, "projects.yml")) + <<~YAML.indent(2))
      - name: acme/heavy
        compartment: acme
        inference_policy: usa-no-train
        repositories:
          - url: https://github.com/acme/heavy.git
        default_template: heavy
    YAML
    git(@catalog_dir, "add", ".")
    git(@catalog_dir, "commit", "-m", "rev3 heavy template")
    rev3 = git(@catalog_dir, "rev-parse", "HEAD").strip

    @env["BROKER_POLICY_REVISION"] = rev3
    @env["BROKER_MAX_MEMORY_MIB"] = "16384"
    configure

    submit(launch({"project" => "acme/heavy", "compartment" => "acme",
      "repository" => "acme/heavy", "policy_revision" => rev3, "cpus" => 1, "memory_mib" => 512}))
    assert_response :success
    cmd_id = response.parsed_body.fetch("sandbox_id")
    cmd_lease = SandboxLease.find_by!(sandbox_id: cmd_id)
    assert_equal 4, cmd_lease.cpus
    assert_equal 8192, cmd_lease.memory_mib
    cmd_signed = CompactJws.verify(@provider.requests.pop(true).body.fetch("lease"), @runtime_key)
    assert_equal 4, cmd_signed.fetch("cpus")
    assert_equal 8192, cmd_signed.fetch("memory_mib")

    ws_claims = payload(launch({"project" => "acme/heavy", "compartment" => "acme",
      "repository" => "acme/heavy", "policy_revision" => rev3, "cpus" => 1, "memory_mib" => 512}))
      .except("command")
      .merge("workspace" => {"session_id" => SecureRandom.hex(16), "resume_from" => nil})
    submit(CompactJws.sign(ws_claims, @operator))
    assert_response :success
    ws_id = response.parsed_body.fetch("sandbox_id")
    ws_lease = SandboxLease.find_by!(sandbox_id: ws_id)
    assert_equal 4, ws_lease.cpus
    assert_equal 8192, ws_lease.memory_mib
    ws_signed = CompactJws.verify(@provider.requests.pop(true).body.fetch("lease"), @runtime_key)
    assert_equal 4, ws_signed.fetch("cpus")
    assert_equal 8192, ws_signed.fetch("memory_mib")
  end

  test "broker enforces catalog revision and template model policy on hosted harness launches" do
    host_key = Tempfile.create("broker-host-key")
    host_key.write(SecureRandom.hex(32))
    host_key.flush

    @provider.stop
    @provider = LoopbackProvisioner.new do |request|
      claims = payload(request.body.fetch("lease"))
      ["200 OK", JSON.generate(harness_id: claims.fetch("sub"), status: "running")]
    end

    @env.merge!(
      "BROKER_PROVISIONER_URL" => @provider.origin,
      "BROKER_MAX_MEMORY_MIB" => "2048",
      "BROKER_HOST_KEY_FILE" => host_key.path,
      "BROKER_PI_MODEL" => "claude-opus-5-5"
    )
    configure

    now = Time.now.to_i
    base_claims = {
      "aud" => "lab-broker", "jti" => SecureRandom.hex(16), "session_id" => SecureRandom.hex(16),
      "project" => "speedshop/app", "compartment" => "speedshop", "repository" => "speedshop/app",
      "policy_revision" => @rev2, "harness" => "pi", "interface" => "rpc",
      "model_id" => "claude-opus-5-5", "lease_seconds" => 300,
      "sandbox_id" => nil, "resume_from" => nil, "iat" => now, "exp" => now + 120
    }

    token = CompactJws.sign(base_claims, @operator, type: "ap-host+jwt")
    post "/v1/harnesses", params: JSON.generate(launch: token), headers: headers
    assert_response :success

    stale_token = CompactJws.sign(base_claims.merge("jti" => SecureRandom.hex(16), "policy_revision" => @rev1),
      @operator, type: "ap-host+jwt")
    post "/v1/harnesses", params: JSON.generate(launch: stale_token), headers: headers
    assert_error 409, "catalog_revision_superseded"

    bad_comp = CompactJws.sign(base_claims.merge("jti" => SecureRandom.hex(16), "compartment" => "personal"),
      @operator, type: "ap-host+jwt")
    post "/v1/harnesses", params: JSON.generate(launch: bad_comp), headers: headers
    assert_error 403, "launch_not_authorized"
  ensure
    host_key&.close
    File.unlink(host_key.path) if host_key && File.exist?(host_key.path)
  end

  private

  def init_two_revision_catalog(dir)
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
    File.write(File.join(dir, "templates/github.yml"), <<~YAML)
      name: github
      scope: reusable
      inference_policy: unrestricted
      harness: pi
      model: claude-opus-5-5
      model_set: [claude-opus-5-5]
      model_route: claude-code
    YAML
    File.write(File.join(dir, "templates/scratch.yml"), <<~YAML)
      name: scratch
      scope: project-pinned
      project: scratch
      compartment: personal
      inference_policy: unrestricted
      harness: pi
      model: claude-opus-5-5
      model_set: [claude-opus-5-5]
      model_route: claude-code
    YAML
    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: github
      project_rules:
        - owner: speedshop
          compartment: speedshop
          inference_policy: usa-no-train
          default_template: github
        - owner: "*"
          visibility: public
          compartment: oss
          inference_policy: unrestricted
          default_template: github
      projects:
        - name: acme/web
          compartment: acme
          inference_policy: usa-no-train
          repositories:
            - url: https://github.com/acme/web.git
          default_template: github
        - name: scratch
          compartment: personal
          inference_policy: unrestricted
          repositories: []
          default_template: scratch
    YAML

    git(dir, "init", "-b", "main")
    git(dir, "config", "user.name", "Test")
    git(dir, "config", "user.email", "test@example.com")
    git(dir, "add", ".")
    git(dir, "commit", "-m", "rev1")
    rev1 = git(dir, "rev-parse", "HEAD").strip

    File.write(File.join(dir, "templates/github.yml"), File.read(File.join(dir, "templates/github.yml")) + "description: Reviewed v2\n")
    git(dir, "add", ".")
    git(dir, "commit", "-m", "rev2")
    rev2 = git(dir, "rev-parse", "HEAD").strip

    [rev1, rev2]
  end

  def git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
