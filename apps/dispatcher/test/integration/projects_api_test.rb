require "test_helper"
require "open3"

class ProjectsApiTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  setup do
    Project.delete_all
    @catalog_dir = Dir.mktmpdir("ap-disp-catalog-")
    @rev1 = init_catalog_git_repo(@catalog_dir)
  end

  teardown do
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
  end

  test "rejects unauthenticated requests to projects endpoints" do
    configure("http://127.0.0.1:4567",
      "DISPATCHER_CATALOG_PATH" => @catalog_dir,
      "DISPATCHER_POLICY_REVISION" => @rev1)

    get "/v1/projects"
    assert_response :unauthorized
    assert_equal({"error" => "unauthorized"}, response.parsed_body)

    post "/v1/projects/resolve", params: JSON.generate(repository: "speedshop/app"),
      headers: {"Content-Type" => "application/json"}
    assert_response :unauthorized
  end

  test "lists declared projects including scratch and resolves declared projects by repository" do
    configure("http://127.0.0.1:4567",
      "DISPATCHER_CATALOG_PATH" => @catalog_dir,
      "DISPATCHER_POLICY_REVISION" => @rev1)

    get "/v1/projects", headers: auth_headers
    assert_response :success
    body = response.parsed_body
    assert_equal @rev1, body["policy_revision"]
    names = body["projects"].map { |p| p["name"] }
    assert_includes names, "scratch"
    assert_includes names, "globex/global-web"
    assert_includes names, "acme/web"

    scratch = body["projects"].find { |p| p["name"] == "scratch" }
    assert_equal "personal", scratch["compartment"]
    assert_equal "unrestricted", scratch["inference_policy"]
    assert_equal "scratch", scratch["default_template"]

    post "/v1/projects/resolve",
      params: JSON.generate(repository: "https://github.com/globex/engineering.git"),
      headers: auth_headers
    assert_response :success
    resolved = response.parsed_body
    assert_equal "globex/global-web", resolved["project"]["name"]
    assert_equal "globex", resolved["project"]["compartment"]
    assert_equal "usa-no-train", resolved["project"]["inference_policy"]
    assert_equal "github", resolved["template"]
    assert_equal "declared", resolved["project"]["source"]
    assert_equal ["globex/global-web", "globex/engineering"], resolved["project"]["repositories"]
    assert_equal "bundle install", resolved["project"]["setup_script"]
    assert_equal @rev1, resolved["policy_revision"]
  end

  test "resolves scratch project with explicit inference policy" do
    configure("http://127.0.0.1:4567",
      "DISPATCHER_CATALOG_PATH" => @catalog_dir,
      "DISPATCHER_POLICY_REVISION" => @rev1)

    post "/v1/projects/resolve", params: JSON.generate({}), headers: auth_headers
    assert_response :success
    body = response.parsed_body
    assert_equal "scratch", body["project"]["name"]
    assert_equal "personal", body["project"]["compartment"]
    assert_equal "unrestricted", body["project"]["inference_policy"]
    assert_equal "scratch", body["template"]
    assert_equal [], body["project"]["repositories"]
    assert_equal 1, Project.where(name: "scratch").count
  end

  test "resolves repository against first matching project rule, persists it, and includes it in project list" do
    configure("http://127.0.0.1:4567",
      "DISPATCHER_CATALOG_PATH" => @catalog_dir,
      "DISPATCHER_POLICY_REVISION" => @rev1)

    post "/v1/projects/resolve",
      params: JSON.generate(repository: "speedshop/new-service"),
      headers: auth_headers
    assert_response :success
    body = response.parsed_body
    assert_equal "speedshop/new-service", body["project"]["name"]
    assert_equal "speedshop", body["project"]["compartment"]
    assert_equal "usa-no-train", body["project"]["inference_policy"]
    assert_equal "github", body["project"]["default_template"]
    assert_equal "rule", body["project"]["source"]
    assert_equal ["speedshop/new-service"], body["project"]["repositories"]

    post "/v1/projects/resolve",
      params: JSON.generate(repository: "speedshop/new-service"),
      headers: auth_headers
    assert_response :success
    assert_equal 1, Project.where(name: "speedshop/new-service").count

    get "/v1/projects", headers: auth_headers
    assert_response :success
    names = response.parsed_body["projects"].map { |p| p["name"] }
    assert_includes names, "speedshop/new-service"
  end

  test "matches visibility-scoped wildcard rule only for public repos and refuses unmatched repos fail-closed" do
    configure("http://127.0.0.1:4567",
      "DISPATCHER_CATALOG_PATH" => @catalog_dir,
      "DISPATCHER_POLICY_REVISION" => @rev1)

    post "/v1/projects/resolve",
      params: JSON.generate(repository: "rails/rails", visibility: "public"),
      headers: auth_headers
    assert_response :success
    assert_equal "oss", response.parsed_body["project"]["compartment"]
    assert_equal "unrestricted", response.parsed_body["project"]["inference_policy"]

    post "/v1/projects/resolve",
      params: JSON.generate(repository: "stranger/secret-repo", visibility: "private"),
      headers: auth_headers
    assert_response :forbidden
    assert_equal({"error" => "repository_not_allowed"}, response.parsed_body)

    post "/v1/projects/resolve",
      params: JSON.generate(repository: "stranger/secret-repo"),
      headers: auth_headers
    assert_response :forbidden
    assert_equal({"error" => "repository_not_allowed"}, response.parsed_body)

    post "/v1/projects/resolve",
      params: JSON.generate(repository: "not a valid repo"),
      headers: auth_headers
    assert_response :unprocessable_entity
    assert_equal({"error" => "invalid_repository"}, response.parsed_body)

    assert_equal 0, Project.where(name: "stranger/secret-repo").count
  end

  test "refuses template pinned to another project or compartment" do
    configure("http://127.0.0.1:4567",
      "DISPATCHER_CATALOG_PATH" => @catalog_dir,
      "DISPATCHER_POLICY_REVISION" => @rev1)

    post "/v1/projects/resolve",
      params: JSON.generate(repository: "speedshop/new-service", template: "scratch"),
      headers: auth_headers
    assert_response :forbidden
    assert_equal({"error" => "template_not_allowed"}, response.parsed_body)
  end

  test "reads catalog strictly at pinned git revision ignoring later commits and working tree edits" do
    File.write(File.join(@catalog_dir, "projects.yml"), File.read(File.join(@catalog_dir, "projects.yml")) + <<~YAML)
      # added in rev2
    YAML
    git(@catalog_dir, "add", ".")
    git(@catalog_dir, "commit", "-m", "rev2")
    File.write(File.join(@catalog_dir, "projects.yml"), "corrupt: [")

    configure("http://127.0.0.1:4567",
      "DISPATCHER_CATALOG_PATH" => @catalog_dir,
      "DISPATCHER_POLICY_REVISION" => @rev1)

    get "/v1/projects", headers: auth_headers
    assert_response :success
    assert_equal @rev1, response.parsed_body["policy_revision"]
  end

  test "rejects invalid catalog configurations and unknown revisions" do
    assert_raises(TemplateCatalog::UnknownRevision) do
      configure("http://127.0.0.1:4567",
        "DISPATCHER_CATALOG_PATH" => @catalog_dir,
        "DISPATCHER_POLICY_REVISION" => "0" * 40)
    end

    bad_dir = Dir.mktmpdir("ap-bad-catalog-")
    FileUtils.mkdir_p(File.join(bad_dir, "templates"))
    File.write(File.join(bad_dir, "templates/broken.yml"), <<~YAML)
      name: broken
      model: claude-opus-5-5
      model_set: [gpt-6.3-astra]
    YAML
    File.write(File.join(bad_dir, "projects.yml"), <<~YAML)
      default_template: broken
      projects: []
      project_rules: []
    YAML
    assert_raises(TemplateCatalog::InvalidCatalog) do
      configure("http://127.0.0.1:4567",
        "DISPATCHER_CATALOG_PATH" => bad_dir,
        "DISPATCHER_POLICY_REVISION" => "rev-bad")
    end
  ensure
    FileUtils.rm_rf(bad_dir) if bad_dir
  end

  test "returns 503 when catalog is not configured" do
    configure("http://127.0.0.1:4567")

    post "/v1/projects/resolve",
      params: JSON.generate(repository: "speedshop/app"),
      headers: auth_headers
    assert_response :service_unavailable
    assert_equal({"error" => "catalog_not_configured"}, response.parsed_body)
  end

  private

  def auth_headers
    {"Authorization" => "Bearer #{OPERATOR_TOKEN}", "Content-Type" => "application/json"}
  end

  def init_catalog_git_repo(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "routes.yml"), <<~YAML)
      claude-code:
        provider: claude-code
        inference_policies: [usa-no-train, unrestricted]
        allowed_harnesses: [pi, claude]
      agy:
        provider: agy
        inference_policies: [unrestricted]
        allowed_harnesses: [agy]
    YAML
    File.write(File.join(dir, "models.yml"), <<~YAML)
      models:
        - id: claude-opus-5-5
          route: claude-code
          harnesses: [pi, claude]
        - id: gemini-4-neon
          route: agy
          harnesses: [agy]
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
          title: Acme
          compartment: acme
          inference_policy: usa-no-train
          repositories:
            - url: https://github.com/acme/web.git
              path: /work/web
          default_template: github
        - name: globex/global-web
          title: Globex
          compartment: globex
          inference_policy: usa-no-train
          repositories:
            - url: https://github.com/globex/global-web.git
              path: /work/global-web
            - url: https://github.com/globex/engineering.git
              path: /work/engineering
          default_template: github
          setup: bundle install
        - name: scratch
          title: Scratch
          compartment: personal
          inference_policy: unrestricted
          repositories: []
          default_template: scratch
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
