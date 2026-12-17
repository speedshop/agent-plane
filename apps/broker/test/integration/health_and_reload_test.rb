require_relative "../support/placements_test_case"
require "fileutils"
require "open3"

class HealthAndReloadTest < PlacementsTest
  setup do
    @catalog_dir = Dir.mktmpdir("ap-broker-reload-")
    @rev1, @rev2, @bad_rev = init_git_catalog(@catalog_dir)
    @provider.stop
    @provider = LoopbackProvisioner.new do |request|
      claims = payload(request.body.fetch("lease"))
      ["200 OK", JSON.generate(sandbox_id: claims.fetch("sub"), status: "running")]
    end
    @env["BROKER_PROVISIONER_URL"] = @provider.origin
    @env["BROKER_CATALOG_PATH"] = @catalog_dir
    @env["BROKER_POLICY_REVISION"] = @rev1
    @env["BROKER_MAX_CPUS"] = "4"
    @env["BROKER_MAX_MEMORY_MIB"] = "2048"
    configure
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

  test "POST /v1/admin/catalog/reload requires dispatcher bearer token" do
    post "/v1/admin/catalog/reload"
    assert_response :unauthorized
    assert_equal "Bearer", response.headers["WWW-Authenticate"]
  end

  test "POST /v1/admin/catalog/reload atomically reloads catalog and keeps previous valid catalog on error" do
    submit(launch({"project" => "client/new-app", "compartment" => "client",
      "repository" => "client/new-app", "policy_revision" => @rev1}))
    assert_error 403, "launch_not_authorized"

    post "/v1/admin/catalog/reload",
      params: JSON.generate(policy_revision: @rev2),
      headers: headers
    assert_response :ok
    assert_equal({"reloaded" => true, "policy_revision" => @rev2}, response.parsed_body)

    submit(launch({"project" => "client/new-app", "compartment" => "client",
      "repository" => "client/new-app", "policy_revision" => @rev2}))
    assert_response :success

    submit(launch({"project" => "scratch", "compartment" => "personal",
      "repository" => "scratch", "policy_revision" => @rev1, "template" => "scratch"}))
    assert_error 409, "catalog_revision_superseded"

    post "/v1/admin/catalog/reload",
      params: JSON.generate(policy_revision: @bad_rev),
      headers: headers
    assert_response :unprocessable_entity
    assert_equal "invalid_catalog", response.parsed_body.fetch("error")

    submit(launch({"project" => "client/new-app", "compartment" => "client",
      "repository" => "client/new-app", "policy_revision" => @rev2}))
    assert_response :success
  end

  private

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
