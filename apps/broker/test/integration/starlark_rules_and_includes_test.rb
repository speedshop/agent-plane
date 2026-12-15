require_relative "../support/placements_test_case"
require "fileutils"
require "open3"

class StarlarkRulesAndIncludesTest < PlacementsTest
  setup do
    CatalogProposal.delete_all
    @catalog_dir = Dir.mktmpdir("ap-broker-starlark-")
    @outside_dir = Dir.mktmpdir("ap-outside-secret-")
    File.write(File.join(@outside_dir, "secret.yml"), "network: public\n")
  end

  teardown do
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
    FileUtils.rm_rf(@outside_dir) if @outside_dir
  end

  test "YAML $include and extends compose blocks with deep merge and diamond reuse" do
    write_composed_catalog(@catalog_dir)

    catalog = TemplateCatalog.load(@catalog_dir, revision: "v1")
    tpl = catalog.templates.fetch("dev")

    assert_equal "dev", tpl.name
    assert_equal "usa-no-train", tpl.inference_policy
    assert_equal "claude-opus-5-5", tpl.default_model
    assert_equal %w[claude-code], tpl.allowed_routes
    # Sibling key overrode included cpu: 2 -> 4, while preserving included memory: 4GiB and network: none
    assert_equal 4, tpl.sandbox_cpus
    assert_equal 4096, tpl.sandbox_memory_mib
    assert_equal "none", tpl.sandbox_network_policy.fetch("mode")
    assert_equal ["list_issues"], tpl.grants.dig("mcp", "sentry", "granted")
    assert_equal true, tpl.propose_catalog_change_granted?
  end

  test "cycle detection raises IncludeCycleError for $include and extends cycles" do
    write_composed_catalog(@catalog_dir)

    File.write(File.join(@catalog_dir, "shared/cycle_a.yml"), "$include: ./cycle_b.yml\n")
    File.write(File.join(@catalog_dir, "shared/cycle_b.yml"), "$include: ./cycle_a.yml\n")
    File.write(File.join(@catalog_dir, "templates/cyclic.yml"), <<~YAML)
      name: cyclic
      extends: ../shared/base.yml
      grants:
        sandbox:
          $include: ../shared/cycle_a.yml
    YAML

    err = assert_raises(TemplateCatalog::IncludeCycleError) do
      TemplateCatalog.load(@catalog_dir, revision: "v1")
    end
    assert_match(/Include cycle detected/, err.message)
  end

  test "path confinement rejects parent traversal, absolute paths, and escaping symlinks" do
    # 1. Parent traversal (..)
    write_composed_catalog(@catalog_dir)
    File.write(File.join(@catalog_dir, "templates/escape.yml"), <<~YAML)
      name: escape
      extends: ../../../../etc/hosts
    YAML
    err = assert_raises(TemplateCatalog::InvalidCatalog) do
      TemplateCatalog.load(@catalog_dir, revision: "v1")
    end
    assert_match(/escapes catalog root/, err.message)

    # 2. Absolute path
    File.write(File.join(@catalog_dir, "templates/escape.yml"), <<~YAML)
      name: escape
      extends: /etc/hosts
    YAML
    err = assert_raises(TemplateCatalog::InvalidCatalog) do
      TemplateCatalog.load(@catalog_dir, revision: "v1")
    end
    assert_match(/must be relative/, err.message)

    # 3. Symlink escaping catalog root
    link_path = File.join(@catalog_dir, "shared/outside-link.yml")
    File.symlink(File.join(@outside_dir, "secret.yml"), link_path)
    File.write(File.join(@catalog_dir, "templates/escape.yml"), <<~YAML)
      name: escape
      extends: ../shared/base.yml
      grants:
        sandbox:
          $include: ../shared/outside-link.yml
    YAML
    err = assert_raises(TemplateCatalog::InvalidCatalog) do
      TemplateCatalog.load(@catalog_dir, revision: "v1")
    end
    assert_match(/escapes catalog root/, err.message)
  end

  test "check_template Starlark rules enforce guardrails on catalog load and fail closed" do
    write_composed_catalog(@catalog_dir)
    FileUtils.mkdir_p(File.join(@catalog_dir, "rules"))
    File.write(File.join(@catalog_dir, "rules/sandbox_guardrails.star"), <<~STAR)
      def check_template(template, routes):
          sandbox = template.get("grants", {}).get("sandbox", {}).get("granted", {})
          if sandbox.get("cpu", 0) > 2:
              fail("grants.sandbox.granted.cpu cannot exceed 2")
    STAR

    err = assert_raises(TemplateCatalog::PolicyViolation) do
      TemplateCatalog.load(@catalog_dir, revision: "v1")
    end
    assert_equal "sandbox_guardrails", err.rule
    assert_equal "dev", err.template
    assert_equal "grants.sandbox.granted.cpu", err.field
    assert_includes err.message, "sandbox_guardrails"
    assert_includes err.message, "grants.sandbox.granted.cpu cannot exceed 2"
  end

  test "propose_catalog_change dry-run rejects proposals violating Starlark check_template with 422 policy_violation" do
    write_composed_catalog(@catalog_dir)
    FileUtils.mkdir_p(File.join(@catalog_dir, "rules"))
    File.write(File.join(@catalog_dir, "rules/no_public_network.star"), <<~STAR)
      def check_template(template, routes):
          sandbox = template.get("grants", {}).get("sandbox", {}).get("granted", {})
          if sandbox.get("network") == "public":
              fail("grants.sandbox.granted.network cannot be public")
          if sandbox.get("cpu", 0) > 6:
              fail("grants.sandbox.granted.cpu exceeds ceiling 6")
    STAR

    rev = init_git_repo!(@catalog_dir)
    @env["BROKER_CATALOG_PATH"] = @catalog_dir
    @env["BROKER_POLICY_REVISION"] = rev
    @env["BROKER_PROJECT"] = "acme/web-app"
    @env["BROKER_COMPARTMENT"] = "acme"
    @env["BROKER_REPOSITORY"] = "acme/web-app"
    configure

    # Violating proposal (network: public) must be rejected with 422 policy_violation
    post "/v1/catalog/proposals",
      params: JSON.generate(
        session_id: "sess-star-1",
        compartment: "acme",
        project: "acme/web-app",
        template: "dev",
        target_kind: "template",
        changes: {sandbox: {network: "public"}},
        reason: "Try to open public network"
      ),
      headers: headers

    assert_response :unprocessable_entity
    body = response.parsed_body
    assert_equal "policy_violation", body.fetch("error")
    assert_equal "no_public_network", body.fetch("rule")
    assert_equal "dev", body.fetch("template")
    assert_equal "grants.sandbox.granted.network", body.fetch("field")
    assert_includes body.fetch("detail"), "cannot be public"
    assert_equal 0, CatalogProposal.count

    # Compliant proposal (cpu: 6) passes dry-run and is created
    post "/v1/catalog/proposals",
      params: JSON.generate(
        session_id: "sess-star-1",
        compartment: "acme",
        project: "acme/web-app",
        template: "dev",
        target_kind: "template",
        changes: {sandbox: {cpu: 6}},
        reason: "Bump cpu within guardrail ceiling"
      ),
      headers: headers

    assert_response :created
    assert_equal 1, CatalogProposal.count
  end

  test "session launch verify_binding! enforces check_template against active routes" do
    write_composed_catalog(@catalog_dir)
    FileUtils.mkdir_p(File.join(@catalog_dir, "rules"))
    File.write(File.join(@catalog_dir, "rules/require_usa_route_tag.star"), <<~STAR)
      def check_template(template, routes):
          inf = template.get("grants", {}).get("inference", {})
          for rname in inf.get("routes", []):
              route = routes.get(rname, {})
              if "usa-no-train" not in route.get("tags", []):
                  fail("grants.inference.routes entry " + rname + " lacks usa-no-train tag")
    STAR

    catalog = TemplateCatalog.load(@catalog_dir, revision: "v1")

    # Passes with compliant active routes
    resolved = catalog.verify_binding!(
      project: "acme/web-app",
      compartment: "acme",
      repository: "acme/web-app",
      template: "dev",
      harness: "pi",
      model_id: "claude-opus-5-5"
    )
    assert_equal "dev", resolved.template.name

    # Fails closed at launch if active route loses required tag
    err = assert_raises(TemplateCatalog::PolicyViolation) do
      catalog.verify_binding!(
        project: "acme/web-app",
        compartment: "acme",
        repository: "acme/web-app",
        template: "dev",
        harness: "pi",
        model_id: "claude-opus-5-5",
        active_routes: {
          "claude-code" => {
            "provider" => "claude-code",
            "allowed_harnesses" => %w[pi claude],
            "inference_policies" => %w[usa-no-train unrestricted],
            "tags" => ["unverified"]
          }
        }
      )
    end
    assert_equal "require_usa_route_tag", err.rule
    assert_includes err.message, "lacks usa-no-train tag"
  end

  test "sandboxed Starlark evaluator enforces zero-I/O and supports filter_models" do
    # Zero-I/O: open() and import are rejected and fail closed
    res_open = StarlarkPolicyEvaluator.check_template(
      rules: [{"name" => "evil_open", "source" => "def check_template(t, r):\n    open('/etc/passwd')\n"}],
      template: {"name" => "dev"},
      routes: {}
    )
    assert_equal false, res_open["ok"]
    assert_match(/forbidden in hermetic Starlark sandbox/, res_open["violations"].first["message"])

    res_import = StarlarkPolicyEvaluator.check_template(
      rules: [{"name" => "evil_import", "source" => "import os\ndef check_template(t, r):\n    pass\n"}],
      template: {"name" => "dev"},
      routes: {}
    )
    assert_equal false, res_import["ok"]
    assert_match(/forbidden in hermetic Starlark sandbox/, res_import["violations"].first["message"])

    # filter_models list comprehension + methods
    filtered = StarlarkPolicyEvaluator.filter_models(
      rules: [{
        "name" => "prefer_modern",
        "source" => "def filter_models(models, ctx):\n    return [m for m in models if 'deprecated' not in m.get('tags', []) and len(m.get('id', '')) > 3]\n"
      }],
      models: [
        {"id" => "claude-opus-5-5", "tags" => ["anthropic"]},
        {"id" => "old-model", "tags" => ["deprecated"]},
        {"id" => "gpt", "tags" => []}
      ],
      context: {"template" => "dev"}
    )
    assert_equal true, filtered["ok"]
    assert_equal ["claude-opus-5-5"], filtered["models"].map { |m| m["id"] }
  end

  private

  def write_composed_catalog(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    FileUtils.mkdir_p(File.join(dir, "shared"))

    File.write(File.join(dir, "routes.yml"), <<~YAML)
      claude-code:
        provider: claude-code
        inference_provider: anthropic
        billing: subscription
        tags: [subscription, usa-no-train]
        allowed_harnesses: [pi, claude]
        inference_policies: [usa-no-train, unrestricted]
    YAML

    File.write(File.join(dir, "models.yml"), <<~YAML)
      models:
        - id: claude-opus-5-5
          route: claude-code
          harnesses: [pi, claude]
          thinking_levels: [low, medium, high]
          tags: [anthropic, usa-no-train]
    YAML

    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: dev
      projects:
        - name: acme/web-app
          compartment: acme
          inference_policy: usa-no-train
          default_template: dev
          repositories:
            - acme/web-app
    YAML

    File.write(File.join(dir, "shared/sandbox-base.yml"), <<~YAML)
      granted:
        cpu: 2
        memory: 4GiB
        network: none
      requestable:
        cpu: 8
        memory: 16GiB
    YAML

    File.write(File.join(dir, "shared/mcp-sentry.yml"), <<~YAML)
      sentry:
        connection: acme-sentry
        granted: [list_issues]
        requestable: [resolve_issue]
    YAML

    File.write(File.join(dir, "shared/base.yml"), <<~YAML)
      scope: reusable
      harnesses: [pi, claude]
      grants:
        propose_catalog_change: true
        inference:
          routes: [claude-code]
          default:
            model: claude-opus-5-5
            thinking: medium
          models: [claude-opus-5-5]
          policy: usa-no-train
        sandbox:
          $include: ./sandbox-base.yml
        mcp:
          $include: ./mcp-sentry.yml
    YAML

    File.write(File.join(dir, "templates/dev.yml"), <<~YAML)
      name: dev
      extends: ../shared/base.yml
      grants:
        sandbox:
          $include: ../shared/sandbox-base.yml
          granted:
            cpu: 4
    YAML
  end

  def init_git_repo!(dir)
    run_git!(dir, "init")
    run_git!(dir, "config", "user.name", "Test Operator")
    run_git!(dir, "config", "user.email", "test@example.com")
    run_git!(dir, "add", "-A")
    run_git!(dir, "commit", "-m", "initial catalog")
    run_git!(dir, "rev-parse", "HEAD").strip
  end

  def run_git!(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
