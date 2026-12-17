require "test_helper"
require "open3"

class ModelsApiTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}", "Content-Type" => "application/json"}.freeze
  SESSION_ID = "a" * 32
  HARNESS_ID = "b" * 32

  setup do
    [HostedPlacement, SandboxOperation, Project].each(&:delete_all)
    @catalog_dir = Dir.mktmpdir("ap-disp-models-catalog-")
    @rev1 = init_models_catalog(@catalog_dir)
  end

  teardown do
    [HostedPlacement, SandboxOperation, Project].each(&:delete_all)
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
  end

  test "requires operator authentication and configured catalog on models endpoints" do
    configure("http://127.0.0.1:4567",
      "DISPATCHER_CATALOG_PATH" => @catalog_dir,
      "DISPATCHER_POLICY_REVISION" => @rev1)

    get "/v1/models"
    assert_response :unauthorized
    assert_equal "Bearer", response.headers["WWW-Authenticate"]
    assert_equal "no-store", response.headers["Cache-Control"]
    assert_equal({"error" => "unauthorized"}, response.parsed_body)

    post "/v1/models/validate",
      params: JSON.generate(project: "scratch", harness: "pi", model: "claude-opus-5-5"),
      headers: {"Content-Type" => "application/json"}
    assert_response :unauthorized

    configure("http://127.0.0.1:4567")
    get "/v1/models", headers: AUTH
    assert_response :service_unavailable
    assert_equal({"error" => "catalog_not_configured"}, response.parsed_body)

    post "/v1/models/validate",
      params: JSON.generate(project: "scratch", harness: "pi", model: "claude-opus-5-5"),
      headers: AUTH
    assert_response :service_unavailable
    assert_equal({"error" => "catalog_not_configured"}, response.parsed_body)
  end

  test "discovers models intersecting glob model_set, effective inference_policy, active routes, and allowed_harnesses" do
    configure("http://127.0.0.1:4567",
      "DISPATCHER_CATALOG_PATH" => @catalog_dir,
      "DISPATCHER_POLICY_REVISION" => @rev1)

    # Scratch project (unrestricted) + wildcard model_set ("*") + harness=pi:
    # Includes claude-code (priority 10), chatgpt (priority 15), universal (no policy list, priority 25), vercel (priority 30)
    # Excludes agy (allowed_harnesses: [agy]) and revoked-route (status: revoked)
    get "/v1/models?project=scratch&harness=pi", headers: AUTH
    assert_response :ok
    assert_equal "no-store", response.headers["Cache-Control"]
    body = response.parsed_body
    assert_equal "scratch", body["project"]
    assert_equal "personal", body["compartment"]
    assert_equal "scratch", body["template"]
    assert_equal "pi", body["harness"]
    assert_equal "unrestricted", body["inference_policy"]
    assert_equal @rev1, body["policy_revision"]
    assert_equal({"model" => "claude-opus-5-5", "thinking_level" => "medium"}, body["default"])

    models_by_id = body["models"].index_by { |m| m["id"] }
    assert_equal %w[claude-opus-5-5 claude-sonnet-5-5 gpt-6.3-astra open-universal open-unrestricted], models_by_id.keys.sort
    # Priority selection: claude-opus-5-5 picks claude-code (priority 10) over vercel (priority 30)
    assert_equal "claude-code", models_by_id["claude-opus-5-5"]["route"]
    assert_equal 10, models_by_id["claude-opus-5-5"]["priority"]
    assert_equal %w[low medium high xhigh max], models_by_id["claude-opus-5-5"]["thinking_levels"]
    # Default thinking levels when model omits thinking_levels
    assert_equal %w[low medium high xhigh], models_by_id["open-universal"]["thinking_levels"]
    # Revoked route excluded
    refute models_by_id.key?("revoked-model")
    # agy-only model excluded for pi
    refute models_by_id.key?("gemini-4-neon")

    # Harness=agy gets agy-route models + unrestricted routes without allowed_harnesses (vercel, universal),
    # and excludes claude-code-only (claude-sonnet-5-5) and chatgpt-only (gpt-6.3-astra) models.
    get "/v1/models?project=scratch&harness=agy", headers: AUTH
    assert_response :ok
    agy_body = response.parsed_body
    assert_equal %w[claude-opus-5-5 gemini-4-neon open-universal open-unrestricted], agy_body["models"].map { |m| m["id"] }.sort
    agy_opus = agy_body["models"].find { |m| m["id"] == "claude-opus-5-5" }
    assert_equal "vercel", agy_opus["route"]
    gemini = agy_body["models"].find { |m| m["id"] == "gemini-4-neon" }
    assert_equal %w[low medium high], gemini["thinking_levels"]

    # Harness=codex gets chatgpt + open routes, excludes agy-only and claude-code-only models
    get "/v1/models?project=scratch&harness=codex", headers: AUTH
    assert_response :ok
    assert_equal %w[claude-opus-5-5 gpt-6.3-astra open-universal open-unrestricted], response.parsed_body["models"].map { |m| m["id"] }.sort

    # Repository speedshop/app resolves project rule with inference_policy=usa-no-train (overrides template's unrestricted)
    get "/v1/models?repository=speedshop/app&harness=pi", headers: AUTH
    assert_response :ok
    ss_body = response.parsed_body
    assert_equal "speedshop/app", ss_body["project"]
    assert_equal "usa-no-train", ss_body["inference_policy"]
    # github template has model_set: ["claude-*", "open-*"], so gpt-6.3-astra is excluded by model_set,
    # and open-unrestricted is excluded by usa-no-train policy; open-universal has empty inference_policies (no restriction).
    assert_equal %w[claude-opus-5-5 claude-sonnet-5-5 open-universal], ss_body["models"].map { |m| m["id"] }.sort

    # Project unrestricted + template usa-no-train => effective policy is usa-no-train
    get "/v1/models?project=scratch&template=strict-review&harness=pi", headers: AUTH
    assert_response :ok
    strict_body = response.parsed_body
    assert_equal "usa-no-train", strict_body["inference_policy"]
    assert_equal %w[claude-opus-5-5 claude-sonnet-5-5 open-universal], strict_body["models"].map { |m| m["id"] }.sort
    assert_equal({"model" => "claude-opus-5-5", "thinking_level" => "high"}, strict_body["default"])
  end

  test "validates (harness, model, thinking_level) up front and rejects invalid combinations with 422" do
    configure("http://127.0.0.1:4567",
      "DISPATCHER_CATALOG_PATH" => @catalog_dir,
      "DISPATCHER_POLICY_REVISION" => @rev1)

    # Valid combination
    post "/v1/models/validate",
      params: JSON.generate(
        repository: "speedshop/app",
        harness: "pi",
        model: "claude-opus-5-5",
        thinking_level: "xhigh"
      ),
      headers: AUTH
    assert_response :ok
    body = response.parsed_body
    assert_equal true, body["valid"]
    assert_equal "speedshop/app", body["project"]
    assert_equal "usa-no-train", body["inference_policy"]
    assert_equal "claude-code", body["route"]
    assert_equal "claude-opus-5-5", body["model"]
    assert_equal "xhigh", body["thinking_level"]

    # Invalid thinking level for model (gemini-4-neon only supports low/medium/high)
    post "/v1/models/validate",
      params: JSON.generate(
        project: "scratch",
        harness: "agy",
        model: "gemini-4-neon",
        thinking_level: "max"
      ),
      headers: AUTH
    assert_response :unprocessable_entity
    assert_equal "invalid_thinking_level", response.parsed_body["error"]

    # Model outside template's model_set
    post "/v1/models/validate",
      params: JSON.generate(
        repository: "speedshop/app",
        harness: "pi",
        model: "gpt-6.3-astra"
      ),
      headers: AUTH
    assert_response :unprocessable_entity
    assert_equal "model_not_in_template", response.parsed_body["error"]

    # Model violates effective inference_policy (usa-no-train project rejects unrestricted-only vercel route)
    post "/v1/models/validate",
      params: JSON.generate(
        repository: "speedshop/app",
        harness: "pi",
        model: "open-unrestricted"
      ),
      headers: AUTH
    assert_response :unprocessable_entity
    assert_equal "route_not_allowed", response.parsed_body["error"]

    # Harness disallowed by allowed_harnesses (pi on agy-only model)
    post "/v1/models/validate",
      params: JSON.generate(
        project: "scratch",
        harness: "pi",
        model: "gemini-4-neon"
      ),
      headers: AUTH
    assert_response :unprocessable_entity
    assert_equal "route_not_allowed", response.parsed_body["error"]

    # Unsupported harness
    post "/v1/models/validate",
      params: JSON.generate(
        project: "scratch",
        harness: "bogus",
        model: "claude-opus-5-5"
      ),
      headers: AUTH
    assert_response :unprocessable_entity
    assert_equal "invalid_harness", response.parsed_body["error"]

    # Malformed / unknown query or body params rejected with 400
    get "/v1/models?unknown=1", headers: AUTH
    assert_response :bad_request

    post "/v1/models/validate",
      params: JSON.generate(project: "scratch", harness: "pi", model: "a", model_id: "b"),
      headers: AUTH
    assert_response :bad_request

    assert_empty HostedPlacement.all
  end

  test "enforces up-front model, route, policy, and thinking_level validation on session launch without creating stuck placements" do
    with_broker(unix: true) do
      socket = Rails.application.config.x.dispatcher.broker_socket
      configure("unix://#{socket}",
        "DISPATCHER_CATALOG_PATH" => @catalog_dir,
        "DISPATCHER_POLICY_REVISION" => @rev1)

      now = Time.now.to_i
      base = {
        "aud" => "test-broker",
        "jti" => SecureRandom.hex(16),
        "session_id" => SESSION_ID,
        "project" => "speedshop/app",
        "compartment" => "speedshop",
        "repository" => "speedshop/app",
        "policy_revision" => @rev1,
        "harness" => "pi",
        "interface" => "rpc",
        "model_id" => "claude-opus-5-5",
        "thinking_level" => "high",
        "lease_seconds" => 300,
        "sandbox_id" => nil,
        "resume_from" => nil,
        "iat" => now,
        "exp" => now + 120
      }

      # 1. Invalid thinking_level -> 422, no placement, no broker call
      bad_thinking = sign_hosted(base.merge("jti" => SecureRandom.hex(16), "thinking_level" => "turbo"))
      post "/v1/sessions", params: {launch: bad_thinking}, headers: AUTH, as: :json
      assert_response :unprocessable_entity
      assert_equal "invalid_thinking_level", response.parsed_body["error"]
      assert_empty HostedPlacement.all
      assert @broker_requests.empty?

      # 2. Model outside template's model_set -> 422, no placement, no broker call
      outside_set = sign_hosted(base.merge("jti" => SecureRandom.hex(16), "model_id" => "gpt-6.3-astra"))
      post "/v1/sessions", params: {launch: outside_set}, headers: AUTH, as: :json
      assert_response :unprocessable_entity
      assert_equal "model_not_in_template", response.parsed_body["error"]
      assert_empty HostedPlacement.all
      assert @broker_requests.empty?

      # 3. Model violates project's usa-no-train inference_policy -> 422, no placement, no broker call
      policy_violation = sign_hosted(base.merge("jti" => SecureRandom.hex(16), "model_id" => "open-unrestricted"))
      post "/v1/sessions", params: {launch: policy_violation}, headers: AUTH, as: :json
      assert_response :unprocessable_entity
      assert_equal "route_not_allowed", response.parsed_body["error"]
      assert_empty HostedPlacement.all
      assert @broker_requests.empty?

      # 4. Harness violates allowed_harnesses (pi on agy-only route in scratch project) -> 422
      harness_violation = sign_hosted(base.merge(
        "jti" => SecureRandom.hex(16),
        "project" => "scratch",
        "compartment" => "personal",
        "repository" => "scratch",
        "template" => "scratch",
        "harness" => "pi",
        "model_id" => "gemini-4-neon",
        "thinking_level" => "medium"
      ))
      post "/v1/sessions", params: {launch: harness_violation}, headers: AUTH, as: :json
      assert_response :unprocessable_entity
      assert_equal "route_not_allowed", response.parsed_body["error"]
      assert_empty HostedPlacement.all
      assert @broker_requests.empty?

      # 5. Project unrestricted + template usa-no-train -> 422 for unrestricted-only model
      template_policy_violation = sign_hosted(base.merge(
        "jti" => SecureRandom.hex(16),
        "project" => "scratch",
        "compartment" => "personal",
        "repository" => "scratch",
        "template" => "strict-review",
        "model_id" => "open-unrestricted",
        "thinking_level" => "medium"
      ))
      post "/v1/sessions", params: {launch: template_policy_violation}, headers: AUTH, as: :json
      assert_response :unprocessable_entity
      assert_equal "route_not_allowed", response.parsed_body["error"]
      assert_empty HostedPlacement.all
      assert @broker_requests.empty?

      # 6. Tampered compartment -> 403 launch_not_authorized
      bad_comp = sign_hosted(base.merge("jti" => SecureRandom.hex(16), "compartment" => "personal"))
      post "/v1/sessions", params: {launch: bad_comp}, headers: AUTH, as: :json
      assert_response :forbidden
      assert_equal({"error" => "launch_not_authorized"}, response.parsed_body)
      assert_empty HostedPlacement.all
      assert @broker_requests.empty?

      # 7. Valid launch succeeds and forwards to broker
      valid_token = sign_hosted(base)
      reply 200, {"harness_id" => HARNESS_ID, "status" => "running"}
      post "/v1/sessions", params: {launch: valid_token}, headers: AUTH, as: :json
      assert_response :ok
      assert_equal HARNESS_ID, response.parsed_body["harness_id"]
      assert_equal "claude-opus-5-5", response.parsed_body["model_id"]
      assert_equal 1, HostedPlacement.count
      assert_equal 1, @broker_requests.size
    end
  end

  test "supports canonical nested template format (harnesses, inference, grants)" do
    canonical_dir = Dir.mktmpdir("canonical-catalog")
    FileUtils.mkdir_p(File.join(canonical_dir, "templates"))
    File.write(File.join(canonical_dir, "routes.yml"), File.read(File.join(@catalog_dir, "routes.yml")))
    File.write(File.join(canonical_dir, "models.yml"), File.read(File.join(@catalog_dir, "models.yml")))
    File.write(File.join(canonical_dir, "templates", "canonical.yml"), <<~YAML)
      name: canonical
      scope: compartment-pinned
      project: acme/web-app
      compartment: acme
      repositories: [github.com/acme/web-app]

      harnesses: [pi, claude, codex]
      inference:
        routes: [claude-code, chatgpt]
        default: {model: claude-opus-5-5, thinking: medium}
        models: ["*"]
        policy: usa-no-train

      grants:
        sandbox:
          granted: {cpu: 2, memory: 4GiB, surfaces: [homelab]}
          requestable: {cpu: 16, memory: 32GiB, surfaces: [homelab]}
        env:
          GH_TOKEN:
            connection: acme-github
            repositories: [acme/web-app]
            permissions: {contents: write, pull_requests: write}
        mcp:
          sentry:
            connection: acme-sentry
            granted: [list_issues]
            requestable: [resolve_issue]
    YAML
    File.write(File.join(canonical_dir, "projects.yml"), <<~YAML)
      default_template: canonical
      projects:
        - name: acme/web-app
          compartment: acme
          inference_policy: usa-no-train
          repositories: [github.com/acme/web-app]
          default_template: canonical
    YAML
    git(canonical_dir, "init", "-b", "main")
    git(canonical_dir, "config", "user.name", "Test")
    git(canonical_dir, "config", "user.email", "test@example.com")
    git(canonical_dir, "add", ".")
    git(canonical_dir, "commit", "-m", "canonical catalog")
    rev = git(canonical_dir, "rev-parse", "HEAD").strip

    configure("http://127.0.0.1:9",
      "DISPATCHER_CATALOG_PATH" => canonical_dir,
      "DISPATCHER_POLICY_REVISION" => rev)

    get "/v1/models", params: {project: "acme/web-app", harness: "pi"}, headers: AUTH
    assert_response :success
    body = response.parsed_body
    assert_equal "usa-no-train", body["inference_policy"]
    assert_equal({"model" => "claude-opus-5-5", "thinking_level" => "medium"}, body["default"])
    ids = body["models"].map { |m| m["id"] }
    assert_includes ids, "claude-opus-5-5"
    assert_includes ids, "gpt-6.3-astra"
    refute_includes ids, "open-unrestricted"

    # agy is not in template's `harnesses: [pi, claude, codex]` -> rejected
    post "/v1/models/validate",
      params: {project: "acme/web-app", harness: "agy", model: "gemini-4-neon"},
      headers: AUTH, as: :json
    assert_response :unprocessable_entity
    assert_equal "harness_not_in_template", response.parsed_body["error"]
  ensure
    FileUtils.rm_rf(canonical_dir) if canonical_dir
  end

  test "SWARM4-014: GET /v1/models includes resolved template skills with name and description" do
    FileUtils.mkdir_p(File.join(@catalog_dir, "templates", "scratch", "skills", "grill-me"))
    File.write(File.join(@catalog_dir, "templates", "scratch", "skills", "grill-me", "SKILL.md"), <<~MD)
      ---
      name: grill-me
      description: A relentless interview to sharpen a plan or design.
      disable-model-invocation: true
      ---

      # Grill Me
      Interview the user relentlessly.
    MD
    FileUtils.mkdir_p(File.join(@catalog_dir, "templates", "scratch", "skills", "pr"))
    File.write(File.join(@catalog_dir, "templates", "scratch", "skills", "pr", "SKILL.md"), <<~MD)
      ---
      name: pr
      description: "Use when writing a PR body."
      ---

      # PR
      Write concise PR bodies.
    MD
    git(@catalog_dir, "add", ".")
    git(@catalog_dir, "commit", "-m", "add scratch skills")
    rev2 = git(@catalog_dir, "rev-parse", "HEAD").strip

    configure("http://127.0.0.1:4567",
      "DISPATCHER_CATALOG_PATH" => @catalog_dir,
      "DISPATCHER_POLICY_REVISION" => rev2)

    get "/v1/models?project=scratch&harness=pi", headers: AUTH
    assert_response :ok
    skills = response.parsed_body["skills"]
    assert_kind_of Array, skills
    assert_equal [
      {"name" => "grill-me", "description" => "A relentless interview to sharpen a plan or design."},
      {"name" => "pr", "description" => "Use when writing a PR body."}
    ], skills
  end

  private

  def sign_hosted(claims)
    sign(claims, header: {alg: "EdDSA", typ: "ap-host+jwt"}, key: SIGNING_KEY)
  end

  def init_models_catalog(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "routes.yml"), <<~YAML)
      claude-code:
        provider: claude-code
        billing: subscription
        priority: 10
        inference_policies: [usa-no-train, unrestricted]
        allowed_harnesses: [pi, claude]
      chatgpt:
        provider: openai
        billing: subscription
        priority: 15
        inference_policies: [usa-no-train, unrestricted]
        allowed_harnesses: [pi, codex]
      agy:
        provider: agy
        billing: subscription
        priority: 20
        inference_policies: [unrestricted]
        allowed_harnesses: [agy]
      universal:
        provider: internal
        billing: api_key
        priority: 25
      vercel:
        provider: vercel-ai-gateway
        billing: api_key
        priority: 30
        inference_policies: [unrestricted]
      revoked-route:
        provider: old-provider
        billing: api_key
        priority: 5
        status: revoked
    YAML
    File.write(File.join(dir, "models.yml"), <<~YAML)
      models:
        - id: claude-opus-5-5
          route: vercel
          thinking_levels: [low, medium, high, xhigh, max]
          tags: [anthropic, fallback]
        - id: claude-opus-5-5
          route: claude-code
          harnesses: [pi, claude]
          thinking_levels: [low, medium, high, xhigh, max]
          tags: [anthropic, usa-no-train]
        - id: claude-sonnet-5-5
          route: claude-code
          harnesses: [pi, claude]
          thinking_levels: [low, medium, high, xhigh]
          tags: [anthropic, usa-no-train]
        - id: gpt-6.3-astra
          route: chatgpt
          harnesses: [pi, codex]
          thinking_levels: [low, medium, high, xhigh]
          tags: [openai, usa-no-train]
        - id: gemini-4-neon
          route: agy
          harnesses: [agy]
          thinking_levels: [low, medium, high]
          tags: [google, agy]
        - id: open-universal
          route: universal
          tags: [internal]
        - id: open-unrestricted
          route: vercel
          thinking_levels: [low, medium, high]
          tags: [vercel]
        - id: revoked-model
          route: revoked-route
          thinking_levels: [low, medium]
    YAML
    File.write(File.join(dir, "templates/github.yml"), <<~YAML)
      name: github
      scope: reusable
      inference_policy: unrestricted
      harness: pi
      model: claude-opus-5-5
      model_set: ["claude-*", "open-*"]
    YAML
    File.write(File.join(dir, "templates/strict-review.yml"), <<~YAML)
      name: strict-review
      scope: reusable
      inference_policy: usa-no-train
      harness: pi
      model: claude-opus-5-5
      default_thinking_level: high
      model_set: ["claude-*", "open-*"]
    YAML
    File.write(File.join(dir, "templates/scratch.yml"), <<~YAML)
      name: scratch
      scope: project-pinned
      project: scratch
      compartment: personal
      inference_policy: unrestricted
      harness: pi
      model: claude-opus-5-5
      model_set: ["*"]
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
    git(dir, "commit", "-m", "initial models catalog")
    git(dir, "rev-parse", "HEAD").strip
  end

  def git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
