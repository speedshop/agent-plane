require "test_helper"
require "open3"

class CompartmentIsolationTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}", "Content-Type" => "application/json"}.freeze

  setup do
    [
      Project,
      SessionEvent,
      SessionInvocation,
      SessionState,
      SessionUsage,
      TranscriptEntry,
      HostedPlacement,
      SandboxOperation
    ].each(&:delete_all)
    @catalog_dir = Dir.mktmpdir("ap-disp-compartment-")
    @rev1, @rev2 = init_compartment_catalog(@catalog_dir)
  end

  teardown do
    [
      Project,
      SessionEvent,
      SessionInvocation,
      SessionState,
      SessionUsage,
      TranscriptEntry,
      HostedPlacement,
      SandboxOperation
    ].each(&:delete_all)
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
  end

  test "resolves repos to declared projects or rules with visibility and fails closed on unmatched or mismatched repos" do
    configure("http://127.0.0.1:4567",
      "DISPATCHER_CATALOG_PATH" => @catalog_dir,
      "DISPATCHER_POLICY_REVISION" => @rev1)

    post "/v1/projects/resolve",
      params: JSON.generate(repository: "https://github.com/acme/backend.git"),
      headers: AUTH
    assert_response :success
    body = response.parsed_body
    assert_equal "acme", body.dig("project", "name")
    assert_equal "acme", body.dig("project", "compartment")
    assert_equal "zero_data_retention", body.dig("project", "inference_policy")
    assert_equal "acme", body["template"]
    assert_equal @rev1, body["policy_revision"]

    post "/v1/projects/resolve",
      params: JSON.generate(repository: "acme/cloudwatch"),
      headers: AUTH
    assert_response :success
    assert_equal "acme", response.parsed_body.dig("project", "name")
    assert_equal "acme", response.parsed_body.dig("project", "compartment")

    post "/v1/projects/resolve",
      params: JSON.generate(repository: "rails/rails", visibility: "public"),
      headers: AUTH
    assert_response :success
    assert_equal "oss", response.parsed_body.dig("project", "compartment")

    [
      {repository: "stranger/private-repo", visibility: "private"},
      {repository: "stranger/private-repo"}
    ].each do |payload|
      post "/v1/projects/resolve", params: JSON.generate(payload), headers: AUTH
      assert_response :forbidden
      assert_equal({"error" => "repository_not_allowed"}, response.parsed_body)
    end

    get "/v1/models?repository=stranger/private-repo&harness=pi", headers: AUTH
    assert_response :forbidden
    assert_equal({"error" => "repository_not_allowed"}, response.parsed_body)

    post "/v1/projects/resolve",
      params: JSON.generate(project: "advisory_only", repository: "stranger/private-repo"),
      headers: AUTH
    assert_response :forbidden
    assert_equal({"error" => "repository_not_allowed"}, response.parsed_body)

    post "/v1/projects/resolve",
      params: JSON.generate(project: "acme", repository: "globex/web"),
      headers: AUTH
    assert_response :forbidden
    assert_equal({"error" => "repository_not_allowed"}, response.parsed_body)

    post "/v1/projects/resolve",
      params: JSON.generate(project: "unknown-client", repository: "speedshop/new-app"),
      headers: AUTH
    assert_response :forbidden
    assert_equal({"error" => "project_not_allowed"}, response.parsed_body)
  end

  test "enforces template compartment and project allowlists across resolve, models, and session launch" do
    with_broker do
      configure(broker_origin,
        "DISPATCHER_CATALOG_PATH" => @catalog_dir,
        "DISPATCHER_POLICY_REVISION" => @rev1)

      post "/v1/projects/resolve",
        params: JSON.generate(repository: "globex/web", template: "acme"),
        headers: AUTH
      assert_response :forbidden
      assert_equal({"error" => "template_not_allowed"}, response.parsed_body)

      post "/v1/projects/resolve",
        params: JSON.generate(repository: "acme/backend", template: "globex"),
        headers: AUTH
      assert_response :forbidden
      assert_equal({"error" => "template_not_allowed"}, response.parsed_body)

      post "/v1/projects/resolve",
        params: JSON.generate(repository: "acme/acme-secondary", template: "acme-pinned"),
        headers: AUTH
      assert_response :forbidden
      assert_equal({"error" => "template_not_allowed"}, response.parsed_body)

      get "/v1/models?repository=globex/web&template=acme&harness=pi", headers: AUTH
      assert_response :forbidden
      assert_equal({"error" => "template_not_allowed"}, response.parsed_body)

      post "/v1/models/validate",
        params: JSON.generate(repository: "globex/web", template: "acme", harness: "pi", model: "claude-opus-5-5"),
        headers: AUTH
      assert_response :forbidden
      assert_equal({"error" => "template_not_allowed"}, response.parsed_body)

      bad_launches = [
        catalog_hosted_claims(
          project: "globex/web",
          compartment: "globex",
          repository: "globex/web",
          template: "acme"
        ),
        catalog_hosted_claims(
          project: "acme",
          compartment: "globex",
          repository: "acme/backend",
          template: "acme"
        ),
        catalog_hosted_claims(
          project: "stranger/private-repo",
          compartment: "oss",
          repository: "stranger/private-repo"
        )
      ]

      bad_launches.each do |claims|
        post "/v1/sessions", params: JSON.generate(launch: sign_hosted(claims)), headers: AUTH
        assert_response :forbidden
        assert_equal({"error" => "launch_not_authorized"}, response.parsed_body)
      end

      assert_empty HostedPlacement.all
      assert @broker_requests.empty?
    end
  end

  test "isolates sessions and all session sub-resources across compartments and policy revisions" do
    with_broker do
      configure(broker_origin,
        "DISPATCHER_CATALOG_PATH" => @catalog_dir,
        "DISPATCHER_POLICY_REVISION" => @rev1)

      acme_session = "1" * 32
      acme_harness = "a" * 32
      globex_session = "2" * 32
      globex_harness = "b" * 32

      reply 200, {"harness_id" => acme_harness, "status" => "running"}
      post "/v1/sessions",
        params: JSON.generate(launch: sign_hosted(catalog_hosted_claims(
          session_id: acme_session,
          operation_id: "3" * 32,
          project: "acme",
          compartment: "acme",
          repository: "acme/backend",
          template: "acme"
        ))),
        headers: AUTH
      assert_response :ok
      @broker_requests.pop(true)

      reply 200, {"harness_id" => globex_harness, "status" => "running"}
      post "/v1/sessions",
        params: JSON.generate(launch: sign_hosted(catalog_hosted_claims(
          session_id: globex_session,
          operation_id: "4" * 32,
          project: "globex/web",
          compartment: "globex",
          repository: "globex/web",
          template: "globex"
        ))),
        headers: AUTH
      assert_response :ok
      @broker_requests.pop(true)

      post "/v1/sessions/#{acme_session}/state", params: JSON.generate(state: "running"), headers: AUTH
      assert_response :created
      post "/v1/sessions/#{acme_session}/transcript",
        params: JSON.generate(kind: "user_message", payload: {text: "acme-confidential"}),
        headers: AUTH
      assert_response :created
      post "/v1/sessions/#{acme_session}/usage", params: JSON.generate(input_tokens: 100), headers: AUTH
      assert_response :ok
      post "/v1/sessions/#{acme_session}/events",
        params: JSON.generate(type: "text_delta", payload: {delta: "acme-event"}),
        headers: AUTH
      assert_response :created
      post "/v1/sessions/#{acme_session}/invocations",
        params: JSON.generate(prompt: "Inspect Acme"),
        headers: AUTH
      assert_response :created

      get "/v1/sessions?compartment=acme", headers: AUTH
      assert_response :ok
      assert_equal [acme_session], response.parsed_body["sessions"].map { |s| s["session_id"] }

      get "/v1/sessions?compartment=globex", headers: AUTH
      assert_response :ok
      assert_equal [globex_session], response.parsed_body["sessions"].map { |s| s["session_id"] }

      get "/v1/sessions?project=acme", headers: AUTH
      assert_response :ok
      assert_equal [acme_session], response.parsed_body["sessions"].map { |s| s["session_id"] }

      get "/v1/sessions?unknown=1", headers: AUTH
      assert_response :bad_request

      now = Time.now.to_i
      cross_suspend = sign_hosted({
        "aud" => "test-broker",
        "project" => "globex/web",
        "compartment" => "globex",
        "policy_revision" => @rev1,
        "repository" => "globex/web",
        "session_id" => acme_session,
        "sub" => acme_harness,
        "iat" => now,
        "exp" => now + 30
      }, type: "ap-host-suspend+jwt")
      post "/v1/sessions/#{acme_session}/suspend", params: JSON.generate(launch: cross_suspend), headers: AUTH
      assert_response :forbidden
      assert_equal({"error" => "launch_not_authorized"}, response.parsed_body)
      assert @broker_requests.empty?

      configure(broker_origin,
        "DISPATCHER_CATALOG_PATH" => @catalog_dir,
        "DISPATCHER_POLICY_REVISION" => @rev2)

      get "/v1/sessions", headers: AUTH
      assert_response :ok
      assert_equal [], response.parsed_body["sessions"]

      [
        "/v1/sessions/#{acme_session}",
        "/v1/sessions/#{acme_session}/state",
        "/v1/sessions/#{acme_session}/transcript",
        "/v1/sessions/#{acme_session}/usage",
        "/v1/sessions/#{acme_session}/events",
        "/v1/sessions/#{acme_session}/invocations"
      ].each do |path|
        get path, headers: AUTH
        assert_response :not_found, "Expected 404 for #{path} under mismatched policy revision"
        assert_equal({"error" => "unknown_session"}, response.parsed_body)
      end

      post "/v1/sessions/#{acme_session}/attachments",
        params: JSON.generate(data_uri: "data:image/png;base64,iVBORw=="),
        headers: AUTH
      assert_response :not_found
      assert_equal({"error" => "unknown_session"}, response.parsed_body)
    end
  end

  private

  def broker_origin
    uri = Rails.application.config.x.dispatcher.broker_uri
    "#{uri.scheme}://#{uri.host}:#{uri.port}"
  end

  def sign_hosted(claims, type: "ap-host+jwt")
    sign(claims, header: {alg: "EdDSA", typ: type})
  end

  def catalog_hosted_claims(session_id: "a" * 32, operation_id: "b" * 32, project:, compartment:, repository:, template: nil)
    now = Time.now.to_i
    claims = {
      "aud" => "test-broker",
      "jti" => operation_id,
      "session_id" => session_id,
      "project" => project,
      "compartment" => compartment,
      "policy_revision" => @rev1,
      "repository" => repository,
      "harness" => "pi",
      "interface" => "rpc",
      "model_id" => "claude-opus-5-5",
      "lease_seconds" => 300,
      "sandbox_id" => nil,
      "resume_from" => nil,
      "iat" => now,
      "exp" => now + 120
    }
    claims["template"] = template if template
    claims
  end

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
    File.write(File.join(dir, "templates/acme-pinned.yml"), <<~YAML)
      name: acme-pinned
      scope: project-pinned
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
    File.write(File.join(dir, "templates/advisory_only.yml"), <<~YAML)
      name: advisory_only
      project: advisory_only
      compartment: advisory_only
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
        - name: acme-secondary
          title: Acme Secondary
          compartment: acme
          inference_policy: zero_data_retention
          repositories:
            - url: https://github.com/acme/acme-secondary.git
          default_template: acme
        - name: globex/web
          title: Globex
          compartment: globex
          inference_policy: zero_data_retention
          repositories:
            - url: https://github.com/globex/web.git
          default_template: globex
        - name: advisory_only
          title: E-J Electric
          compartment: advisory_only
          inference_policy: zero_data_retention
          repositories: []
          default_template: advisory_only
    YAML

    git(dir, "init", "-b", "main")
    git(dir, "config", "user.name", "Test")
    git(dir, "config", "user.email", "test@example.com")
    git(dir, "add", ".")
    git(dir, "commit", "-m", "rev1")
    rev1 = git(dir, "rev-parse", "HEAD").strip

    File.write(File.join(dir, "templates/github.yml"), File.read(File.join(dir, "templates/github.yml")) + "description: rev2\n")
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
