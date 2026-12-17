require_relative "../test_helper"
require "fileutils"
require "open3"

class HealthAndReloadTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  setup do
    @catalog_dir = Dir.mktmpdir("ap-dispatcher-reload-")
    @rev1, @rev2, @bad_rev = init_git_catalog(@catalog_dir)
    configure(
      "http://127.0.0.1:4060",
      "DISPATCHER_CATALOG_PATH" => @catalog_dir,
      "DISPATCHER_POLICY_REVISION" => @rev1
    )
  end

  teardown do
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
  end

  test "GET /health is unauthenticated and returns 200 ok after DB check" do
    get "/health"
    assert_response :ok
    assert_equal({"status" => "ok"}, response.parsed_body)
    assert_equal "no-store", response.headers["Cache-Control"]
  end

  test "POST /v1/admin/catalog/reload requires operator token" do
    post "/v1/admin/catalog/reload"
    assert_response :unauthorized
    assert_equal "Bearer", response.headers["WWW-Authenticate"]
  end

  test "POST /v1/admin/catalog/reload atomically reloads catalog to new revision and preserves previous catalog on invalid revision" do
    get "/v1/projects", headers: auth_headers
    assert_response :ok
    assert_equal @rev1, response.parsed_body.fetch("policy_revision")
    refute_includes response.parsed_body.fetch("projects").map { |p| p["name"] }, "client/new-app"

    post "/v1/admin/catalog/reload",
      params: JSON.generate(policy_revision: @rev2),
      headers: json_auth_headers
    assert_response :ok
    assert_equal({"reloaded" => true, "policy_revision" => @rev2}, response.parsed_body)

    get "/v1/projects", headers: auth_headers
    assert_response :ok
    assert_equal @rev2, response.parsed_body.fetch("policy_revision")
    assert_includes response.parsed_body.fetch("projects").map { |p| p["name"] }, "client/new-app"

    post "/v1/admin/catalog/reload",
      params: JSON.generate(policy_revision: @bad_rev),
      headers: json_auth_headers
    assert_response :unprocessable_entity
    assert_equal "invalid_catalog", response.parsed_body.fetch("error")

    get "/v1/projects", headers: auth_headers
    assert_response :ok
    assert_equal @rev2, response.parsed_body.fetch("policy_revision")
    assert_includes response.parsed_body.fetch("projects").map { |p| p["name"] }, "client/new-app"

    post "/v1/admin/catalog/reload",
      params: JSON.generate(policy_revision: "f" * 40),
      headers: json_auth_headers
    assert_response :unprocessable_entity
    assert_equal "invalid_catalog", response.parsed_body.fetch("error")

    git(@catalog_dir, "reset", "--hard", @rev2)
    post "/v1/admin/catalog/reload", headers: auth_headers
    assert_response :ok
    assert_equal({"reloaded" => true, "policy_revision" => @rev2}, response.parsed_body)
  end

  private

  def auth_headers
    {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}
  end

  def json_auth_headers
    auth_headers.merge("Content-Type" => "application/json")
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
      projects:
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

    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: github
      projects:
        - name: scratch
          compartment: personal
          inference_policy: unrestricted
          repositories: []
          default_template: scratch
        - name: client/new-app
          compartment: client
          inference_policy: usa-no-train
          repositories:
            - url: https://github.com/client/new-app.git
          default_template: github
    YAML
    git(dir, "add", ".")
    git(dir, "commit", "-m", "rev2")
    rev2 = git(dir, "rev-parse", "HEAD").strip

    File.write(File.join(dir, "projects.yml"), "not: [valid: yaml\n")
    git(dir, "add", ".")
    git(dir, "commit", "-m", "bad")
    bad_rev = git(dir, "rev-parse", "HEAD").strip

    [rev1, rev2, bad_rev]
  end

  def git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
