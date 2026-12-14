require_relative "../support/placements_test_case"
require "open3"

class CompartmentIsolationTest < PlacementsTest
  setup do
    StandIn.delete_all
    Connection.delete_all
    @catalog_dir = Dir.mktmpdir("ap-broker-compartment-")
    @rev1 = init_compartment_catalog(@catalog_dir)
    @host_key = Tempfile.create("broker-compartment-host-key")
    @host_key.write(SecureRandom.hex(32))
    @host_key.flush

    @provider.stop
    @provider = LoopbackProvisioner.new do |request|
      if request.method == "GET"
        id = request.path.split("/").last
        if request.path.include?("/harnesses/")
          ["200 OK", JSON.generate(harness_id: id, status: "running")]
        else
          ["200 OK", JSON.generate(sandbox_id: id, status: "running")]
        end
      elsif request.path.end_with?("/suspend")
        id = request.path.split("/")[-2]
        ["200 OK", JSON.generate(harness_id: id, status: "suspended")]
      elsif request.path.include?("/harnesses")
        claims = payload(request.body.fetch("lease"))
        ["200 OK", JSON.generate(harness_id: claims.fetch("sub"), status: "running")]
      else
        claims = payload(request.body.fetch("lease"))
        ["200 OK", JSON.generate(sandbox_id: claims.fetch("sub"), status: "running")]
      end
    end

    @env.merge!(
      "BROKER_PROVISIONER_URL" => @provider.origin,
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_POLICY_REVISION" => @rev1,
      "BROKER_COMPARTMENT" => "acme",
      "BROKER_PROJECT" => "acme",
      "BROKER_REPOSITORY" => "acme/backend",
      "BROKER_MAX_CPUS" => "4",
      "BROKER_MAX_MEMORY_MIB" => "4096",
      "BROKER_HOST_KEY_FILE" => @host_key.path,
      "BROKER_PI_MODEL" => "claude-opus-5-5"
    )
    configure
  end

  teardown do
    @host_key&.close
    File.unlink(@host_key.path) if @host_key && File.exist?(@host_key.path)
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
  end

  test "broker enforces per-client compartment allowlists on sandbox and harness launches" do
    # Valid Acme sandbox launch with Acme template succeeds
    submit(launch({
      "project" => "acme",
      "compartment" => "acme",
      "repository" => "acme/backend",
      "policy_revision" => @rev1,
      "template" => "acme"
    }))
    assert_response :success

    # Cross-compartment template: Globex requesting Acme's template is refused
    submit(launch({
      "project" => "globex/web",
      "compartment" => "globex",
      "repository" => "globex/web",
      "policy_revision" => @rev1,
      "template" => "acme"
    }))
    assert_error 403, "launch_not_authorized"

    # Cross-compartment template: Acme requesting Globex's template is refused
    submit(launch({
      "project" => "acme",
      "compartment" => "acme",
      "repository" => "acme/backend",
      "policy_revision" => @rev1,
      "template" => "globex"
    }))
    assert_error 403, "launch_not_authorized"

    # Tampered compartment on declared project is refused
    submit(launch({
      "project" => "acme",
      "compartment" => "globex",
      "repository" => "acme/backend",
      "policy_revision" => @rev1,
      "template" => "acme"
    }))
    assert_error 403, "launch_not_authorized"

    # Unmatched repository fails closed
    submit(launch({
      "project" => "stranger/private-repo",
      "compartment" => "oss",
      "repository" => "stranger/private-repo",
      "policy_revision" => @rev1
    }))
    assert_error 403, "launch_not_authorized"
  end

  test "broker refuses cross-compartment harness suspend, harness resume, and workspace resume" do
    session_id = SecureRandom.hex(16)
    now = Time.now.to_i

    # Launch Acme harness
    acme_harness_claims = {
      "aud" => "lab-broker",
      "jti" => SecureRandom.hex(16),
      "session_id" => session_id,
      "project" => "acme",
      "compartment" => "acme",
      "repository" => "acme/backend",
      "policy_revision" => @rev1,
      "template" => "acme",
      "harness" => "pi",
      "interface" => "rpc",
      "model_id" => "claude-opus-5-5",
      "lease_seconds" => 300,
      "sandbox_id" => nil,
      "resume_from" => nil,
      "iat" => now,
      "exp" => now + 120
    }
    post "/v1/harnesses",
      params: JSON.generate(launch: CompactJws.sign(acme_harness_claims, @operator, type: "ap-host+jwt")),
      headers: headers
    assert_response :success
    acme_harness_id = response.parsed_body.fetch("harness_id")

    # Cross-compartment suspend token (Globex claims targeting Acme harness) is refused
    globex_suspend = CompactJws.sign({
      "aud" => "lab-broker",
      "project" => "globex/web",
      "compartment" => "globex",
      "repository" => "globex/web",
      "policy_revision" => @rev1,
      "session_id" => session_id,
      "sub" => acme_harness_id,
      "iat" => now,
      "exp" => now + 30
    }, @operator, type: "ap-host-suspend+jwt")
    post "/v1/harnesses/#{acme_harness_id}/suspend",
      params: JSON.generate(launch: globex_suspend),
      headers: headers
    assert_error 403, "launch_not_authorized"

    # Valid Acme suspend succeeds
    acme_suspend = CompactJws.sign({
      "aud" => "lab-broker",
      "project" => "acme",
      "compartment" => "acme",
      "repository" => "acme/backend",
      "policy_revision" => @rev1,
      "session_id" => session_id,
      "sub" => acme_harness_id,
      "iat" => now,
      "exp" => now + 30
    }, @operator, type: "ap-host-suspend+jwt")
    post "/v1/harnesses/#{acme_harness_id}/suspend",
      params: JSON.generate(launch: acme_suspend),
      headers: headers
    assert_response :success
    HarnessLease.where(harness_id: acme_harness_id).update_all(expires_at: now - 1)

    # Cross-compartment harness resume (Globex trying to resume Acme's session_id) is refused
    globex_resume = acme_harness_claims.merge(
      "jti" => SecureRandom.hex(16),
      "project" => "globex/web",
      "compartment" => "globex",
      "repository" => "globex/web",
      "template" => "globex",
      "resume_from" => acme_harness_id
    )
    post "/v1/harnesses",
      params: JSON.generate(launch: CompactJws.sign(globex_resume, @operator, type: "ap-host+jwt")),
      headers: headers
    assert_error 403, "launch_not_authorized"

    # Cross-compartment workspace resume (Globex trying to resume Acme's workspace) is refused
    ws_session = SecureRandom.hex(16)
    acme_ws_claims = {
      "aud" => "lab-broker",
      "jti" => SecureRandom.hex(16),
      "project" => "acme",
      "compartment" => "acme",
      "repository" => "acme/backend",
      "policy_revision" => @rev1,
      "template" => "acme",
      "workspace" => {"session_id" => ws_session, "resume_from" => nil},
      "cpus" => 1,
      "memory_mib" => 512,
      "lease_seconds" => 300,
      "iat" => now,
      "exp" => now + 120
    }
    submit(CompactJws.sign(acme_ws_claims, @operator))
    assert_response :success
    acme_sandbox_id = response.parsed_body.fetch("sandbox_id")
    SandboxLease.where(sandbox_id: acme_sandbox_id).update_all(status: "suspended")

    globex_ws_claims = acme_ws_claims.merge(
      "jti" => SecureRandom.hex(16),
      "project" => "globex/web",
      "compartment" => "globex",
      "repository" => "globex/web",
      "template" => "globex",
      "workspace" => {"session_id" => ws_session, "resume_from" => acme_sandbox_id}
    )
    submit(CompactJws.sign(globex_ws_claims, @operator))
    assert_error 403, "launch_not_authorized"
  end

  test "broker isolates connections and stand-ins strictly to the configured compartment" do
    # Create connection in Acme compartment
    post "/v1/connections",
      params: JSON.generate(
        name: "acme-sentry",
        compartment: "acme",
        kind: "static_token",
        service: "sentry",
        secret: "sentry-acme-token-1234567890"
      ),
      headers: headers
    assert_response :created

    # Undeclared compartments are refused with 403
    post "/v1/connections",
      params: JSON.generate(
        name: "unlisted-sentry",
        compartment: "unlisted",
        kind: "static_token",
        service: "sentry",
        secret: "sentry-unlisted-token-1234567890"
      ),
      headers: headers
    assert_error 403, "compartment_not_authorized"

    get "/v1/connections?compartment=unlisted", headers: headers
    assert_error 403, "compartment_not_authorized"

    # Declared catalog compartment Globex can hold its own connections isolated from Acme
    post "/v1/connections",
      params: JSON.generate(
        name: "globex-sentry",
        compartment: "globex",
        kind: "static_token",
        service: "sentry",
        secret: "sentry-globex-token-1234567890"
      ),
      headers: headers
    assert_response :created

    get "/v1/connections?compartment=globex", headers: headers
    assert_response :success
    assert_equal ["globex-sentry"], JSON.parse(response.body).fetch("connections").map { |c| c["name"] }

    get "/v1/connections?compartment=acme", headers: headers
    assert_response :success
    assert_equal ["acme-sentry"], JSON.parse(response.body).fetch("connections").map { |c| c["name"] }

    # Attempting to issue a stand-in for Globex compartment is refused
    post "/v1/stand_ins",
      params: JSON.generate(
        sandbox_id: SecureRandom.hex(16),
        compartment: "globex",
        env_var: "SENTRY_AUTH_TOKEN",
        connection_name: "acme-sentry"
      ),
      headers: headers
    assert_error 403, "compartment_not_authorized"
  end

  private

  def init_compartment_catalog(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "routes.yml"), <<~YAML)
      claude-code:
        provider: claude-code
        inference_policies: [zero_data_retention, unrestricted]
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
    File.write(File.join(dir, "templates/acme.yml"), <<~YAML)
      name: acme
      scope: compartment-pinned
      project: acme
      compartment: acme
      inference_policy: zero_data_retention
      harness: pi
      model: claude-opus-5-5
      model_set: [claude-opus-5-5]
      model_route: claude-code
    YAML
    File.write(File.join(dir, "templates/globex.yml"), <<~YAML)
      name: globex
      project: globex/web
      compartment: globex
      inference_policy: zero_data_retention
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
          inference_policy: zero_data_retention
          default_template: github
        - owner: "*"
          visibility: public
          compartment: oss
          inference_policy: unrestricted
          default_template: github
      projects:
        - name: acme
          title: Acme Health
          compartment: acme
          inference_policy: zero_data_retention
          repositories:
            - url: https://github.com/acme/backend.git
            - url: https://github.com/acme/cloudwatch.git
          default_template: acme
        - name: globex/web
          title: Globex
          compartment: globex
          inference_policy: zero_data_retention
          repositories:
            - url: https://github.com/globex/web.git
          default_template: globex
    YAML

    git(dir, "init", "-b", "main")
    git(dir, "config", "user.name", "Test")
    git(dir, "config", "user.email", "test@example.com")
    git(dir, "add", ".")
    git(dir, "commit", "-m", "rev1")
    git(dir, "rev-parse", "HEAD").strip
  end

  def git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
