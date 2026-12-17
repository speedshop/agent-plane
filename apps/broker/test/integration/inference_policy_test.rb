require_relative "../support/placements_test_case"
require "open3"

class InferencePolicyTest < PlacementsTest
  setup do
    ModelRoute.delete_all
    @catalog_dir = Dir.mktmpdir("ap-broker-policy-catalog-")
    @rev = init_policy_catalog(@catalog_dir)

    @host_key_file = Tempfile.create("broker-policy-host-key")
    @host_key_file.write(SecureRandom.hex(32))
    @host_key_file.flush

    @gateway_token = SecureRandom.hex(32)

    @provider.stop
    @provider = LoopbackProvisioner.new do |request|
      claims = payload(request.body.fetch("lease"))
      ["200 OK", JSON.generate(harness_id: claims.fetch("sub"), status: "running")]
    end

    @env.merge!(
      "BROKER_PROVISIONER_URL" => @provider.origin,
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_POLICY_REVISION" => @rev,
      "BROKER_MAX_CPUS" => "4",
      "BROKER_MAX_MEMORY_MIB" => "2048",
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_PI_MODEL" => "claude-opus-5-5",
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_SESSION_REQUEST_LIMIT" => "10",
      "BROKER_PI_UPSTREAM_URL" => "https://127.0.0.1:4443/v1/chat/completions",
      "BROKER_PI_UPSTREAM_MODEL" => "claude-opus-5-5"
    )
    configure
  end

  teardown do
    ModelRoute.delete_all
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
    if @host_key_file
      @host_key_file.close
      File.unlink(@host_key_file.path) if File.exist?(@host_key_file.path)
    end
  end

  test "broker independently derives effective inference_policy and enforces model_set and allowed_harnesses on harness launch" do
    launch_harness(
      project: "speedshop/app",
      compartment: "speedshop",
      repository: "speedshop/app",
      harness: "pi",
      interface: "rpc",
      model_id: "claude-opus-5-5"
    )
    assert_response :ok

    HarnessLease.delete_all
    launch_harness(
      project: "speedshop/app",
      compartment: "speedshop",
      repository: "speedshop/app",
      harness: "pi",
      interface: "rpc",
      model_id: "open-universal"
    )
    assert_response :ok

    HarnessLease.delete_all
    before_count = HarnessLease.count
    launch_harness(
      project: "speedshop/app",
      compartment: "speedshop",
      repository: "speedshop/app",
      harness: "pi",
      interface: "rpc",
      model_id: "open-unrestricted"
    )
    assert_error 403, "launch_not_authorized"
    assert_equal before_count, HarnessLease.count

    launch_harness(
      project: "speedshop/app",
      compartment: "speedshop",
      repository: "speedshop/app",
      harness: "pi",
      interface: "rpc",
      model_id: "gpt-6.3-astra"
    )
    assert_error 403, "launch_not_authorized"
    assert_equal before_count, HarnessLease.count

    launch_harness(
      project: "scratch",
      compartment: "personal",
      repository: "scratch",
      template: "strict-review",
      harness: "pi",
      interface: "rpc",
      model_id: "open-unrestricted"
    )
    assert_error 403, "launch_not_authorized"
    assert_equal before_count, HarnessLease.count

    launch_harness(
      project: "scratch",
      compartment: "personal",
      repository: "scratch",
      template: "scratch",
      harness: "pi",
      interface: "rpc",
      model_id: "open-unrestricted"
    )
    assert_response :ok

    HarnessLease.delete_all
    launch_harness(
      project: "scratch",
      compartment: "personal",
      repository: "scratch",
      template: "scratch",
      harness: "agy",
      interface: "rpc",
      model_id: "gemini-4-neon",
      thinking_level: "high"
    )
    assert_response :ok

    HarnessLease.delete_all
    launch_harness(
      project: "scratch",
      compartment: "personal",
      repository: "scratch",
      template: "scratch",
      harness: "codex",
      interface: "rpc",
      model_id: "gpt-6.3-astra"
    )
    assert_response :ok

    after_valid_count = HarnessLease.count
    launch_harness(
      project: "scratch",
      compartment: "personal",
      repository: "scratch",
      template: "scratch",
      harness: "pi",
      interface: "rpc",
      model_id: "gemini-4-neon"
    )
    assert_error 403, "launch_not_authorized"

    launch_harness(
      project: "scratch",
      compartment: "personal",
      repository: "scratch",
      template: "scratch",
      harness: "claude",
      interface: "stream-json",
      model_id: "gpt-6.3-astra"
    )
    assert_error 403, "launch_not_authorized"

    launch_harness(
      project: "scratch",
      compartment: "personal",
      repository: "scratch",
      template: "scratch",
      harness: "agy",
      interface: "rpc",
      model_id: "gemini-4-neon",
      thinking_level: "max"
    )
    assert_error 403, "launch_not_authorized"
    assert_equal after_valid_count, HarnessLease.count
  end

  test "broker independently enforces active route policy and allowed_harnesses during inference exchange" do
    route = ModelRoute.create!(
      name: "claude-code",
      compartment: "speedshop",
      provider: "claude-code",
      billing: "subscription",
      priority: 10,
      inference_policies: %w[usa-no-train unrestricted],
      allowed_harnesses: %w[pi claude]
    )

    launch_harness(
      project: "speedshop/app",
      compartment: "speedshop",
      repository: "speedshop/app",
      harness: "pi",
      interface: "rpc",
      model_id: "claude-opus-5-5"
    )
    assert_response :ok
    lease = HarnessLease.order(:id).last

    post_inference_exchange(lease, route: "chat/completions", model: "claude-opus-5-5")
    assert_response :ok
    assert response.parsed_body["ticket"].present?

    route.update!(allowed_harnesses: %w[claude])
    post_inference_exchange(lease, route: "chat/completions", model: "claude-opus-5-5")
    assert_error 403, "inference_not_authorized"

    route.update!(allowed_harnesses: %w[pi claude], inference_policies: %w[unrestricted])
    post_inference_exchange(lease, route: "chat/completions", model: "claude-opus-5-5")
    assert_error 403, "inference_not_authorized"

    route.update!(inference_policies: %w[usa-no-train unrestricted])
    route.revoke!
    post_inference_exchange(lease, route: "chat/completions", model: "claude-opus-5-5")
    assert_error 403, "inference_not_authorized"
  end

  private

  def launch_harness(project:, compartment:, repository:, harness:, interface:, model_id:, template: nil, thinking_level: nil)
    now = Time.now.to_i
    claims = {
      "aud" => "lab-broker",
      "jti" => SecureRandom.hex(16),
      "session_id" => SecureRandom.hex(16),
      "project" => project,
      "compartment" => compartment,
      "repository" => repository,
      "policy_revision" => @rev,
      "harness" => harness,
      "interface" => interface,
      "model_id" => model_id,
      "lease_seconds" => 300,
      "sandbox_id" => nil,
      "resume_from" => nil,
      "iat" => now,
      "exp" => now + 120
    }
    claims["template"] = template if template
    claims["thinking_level"] = thinking_level if thinking_level

    token = CompactJws.sign(claims, @operator, type: "ap-host+jwt")
    post "/v1/harnesses", params: JSON.generate(launch: token), headers: headers
  end

  def post_inference_exchange(lease, route:, model:)
    now = Time.now.to_i
    nonce = SecureRandom.hex(16)
    message = ["ap-model-request-v1", lease.harness_id, route, model, now.to_s, nonce].join("\n")
    sig = OpenSSL::HMAC.hexdigest("SHA256", lease.token(BrokerSettings.current, "model"), message)
    proof = "v1.#{now}.#{nonce}.#{sig}"

    post "/v1/inference/exchange",
      params: JSON.generate(harness_id: lease.harness_id, route: route, model: model, proof: proof),
      headers: {"Authorization" => "Bearer #{@gateway_token}", "Content-Type" => "application/json"}
  end

  def init_policy_catalog(dir)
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
    YAML
    File.write(File.join(dir, "models.yml"), <<~YAML)
      models:
        - id: claude-opus-5-5
          route: claude-code
          harnesses: [pi, claude]
          thinking_levels: [low, medium, high, xhigh, max]
        - id: gpt-6.3-astra
          route: chatgpt
          harnesses: [pi, codex]
          thinking_levels: [low, medium, high, xhigh]
        - id: gemini-4-neon
          route: agy
          harnesses: [agy]
          thinking_levels: [low, medium, high]
        - id: open-universal
          route: universal
        - id: open-unrestricted
          route: vercel
          thinking_levels: [low, medium, high]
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
    git(dir, "commit", "-m", "initial policy catalog")
    git(dir, "rev-parse", "HEAD").strip
  end

  def git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
