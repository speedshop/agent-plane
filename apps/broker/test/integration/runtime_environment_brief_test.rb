require "base64"
require "fileutils"
require "json"
require "openssl"
require "tmpdir"
require_relative "../support/placements_test_case"

class RuntimeEnvironmentBriefTest < PlacementsTest
  setup do
    @catalog_dir = Dir.mktmpdir("broker-runtime-brief-catalog")
    @host_key_hex = SecureRandom.hex(32)
    @host_key_file = File.join(@catalog_dir, "host.key")
    File.write(@host_key_file, @host_key_hex)
    File.chmod(0o600, @host_key_file)
    @prev_client_mcp_url = ENV["BROKER_CLIENT_MCP_URL"]
  end

  teardown do
    if @prev_client_mcp_url.nil?
      ENV.delete("BROKER_CLIENT_MCP_URL")
    else
      ENV["BROKER_CLIENT_MCP_URL"] = @prev_client_mcp_url
    end
    InferenceCall.delete_all
    ModelRoute.delete_all
    FileUtils.remove_entry(@catalog_dir) if @catalog_dir && Dir.exist?(@catalog_dir)
  end

  test "full-capability sandbox session emits concise capability-gated runtime-env.md with actual compute bounds" do
    write_base_catalog(<<~YAML)
      name: full-dev
      scope: project-pinned
      project: app
      compartment: work
      harnesses:
        - claude
      grants:
        propose_catalog_change: true
        sandbox:
          granted:
            cpu: 2
            memory: 2048MiB
            network:
              public:
                - api.github.com
        env:
          GH_TOKEN:
            connection: github-app
        inference:
          policy: unrestricted
          models:
            - claude-haiku-5-5
          default:
            model: claude-haiku-5-5
            thinking: low
    YAML

    ENV["BROKER_CLIENT_MCP_URL"] = "http://127.0.0.1:4101/mcp/client"
    @env.merge!(
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_HOST_KEY_FILE" => @host_key_file,
      "BROKER_PREVIEW_TOKEN" => SecureRandom.hex(32)
    )
    configure

    settings = BrokerSettings.current
    resolved = settings.catalog.resolve_project(project: "app", repository: "speedshop/app")
    lease = build_lease(settings, template: "full-dev", workspace_seconds: 600)

    tokens = unseal(lease, lease.sealed_tokens(settings, template: resolved.template))
    brief = tokens.dig("files", "runtime-env.md")

    assert_kind_of String, brief
    assert_includes brief, "/workspace/repo"
    assert_includes brief, "2 CPU"
    assert_includes brief, "2048 MiB"
    assert_match(/no Docker/i, brief)
    assert_match(/not.*laptop/i, brief)
    assert_includes brief, "/workspace/..."
    assert_includes brief, "http://localhost:<port>"
    assert_includes brief, "/preview <PORT>"
    assert_includes brief, "ap preview start <PORT>"
    assert_includes brief, "html_render"
    assert_includes brief, "html_preview"
    assert_includes brief, "ap_si_"
    assert_includes brief, "127.0.0.1"
    assert_includes brief, "403"
    assert_includes brief, "propose_catalog_change"
    assert_operator brief.split.size, :<=, 220, "brief should stay concise (~150-200 tokens), got #{brief.split.size} words"
  end

  test "minimal sandbox session omits disabled previews, html tools, stand-ins, egress blocks, and catalog proposals" do
    write_base_catalog(<<~YAML)
      name: minimal-dev
      scope: project-pinned
      project: app
      compartment: work
      harnesses:
        - claude
      grants:
        sandbox:
          granted:
            cpu: 1
            memory: 512MiB
            network: public
        inference:
          policy: unrestricted
          models:
            - claude-haiku-5-5
          default:
            model: claude-haiku-5-5
            thinking: low
    YAML

    ENV.delete("BROKER_CLIENT_MCP_URL")
    @env.delete("BROKER_PREVIEW_TOKEN")
    @env.merge!(
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_HOST_KEY_FILE" => @host_key_file
    )
    configure

    settings = BrokerSettings.current
    resolved = settings.catalog.resolve_project(project: "app", repository: "speedshop/app")
    lease = build_lease(settings, template: "minimal-dev", workspace_seconds: 600)

    tokens = unseal(lease, lease.sealed_tokens(settings, template: resolved.template))
    brief = tokens.dig("files", "runtime-env.md")

    assert_kind_of String, brief
    assert_includes brief, "/workspace/repo"
    assert_includes brief, "1 CPU"
    assert_includes brief, "512 MiB"
    assert_match(/no Docker/i, brief)
    refute_includes brief, "/preview <PORT>"
    refute_includes brief, "ap preview start"
    refute_includes brief, "html_render"
    refute_includes brief, "html_preview"
    refute_includes brief, "ap_si_"
    refute_includes brief, "403"
    refute_includes brief, "propose_catalog_change"
  end

  test "no-sandbox session omits sandbox, preview, html, and egress stand-in guidance" do
    write_base_catalog(<<~YAML)
      name: chat-only
      scope: project-pinned
      project: app
      compartment: work
      harnesses:
        - claude
      grants:
        inference:
          policy: unrestricted
          models:
            - claude-haiku-5-5
          default:
            model: claude-haiku-5-5
            thinking: low
    YAML

    ENV["BROKER_CLIENT_MCP_URL"] = "http://127.0.0.1:4101/mcp/client"
    @env.merge!(
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_HOST_KEY_FILE" => @host_key_file,
      "BROKER_PREVIEW_TOKEN" => SecureRandom.hex(32)
    )
    configure

    settings = BrokerSettings.current
    resolved = settings.catalog.resolve_project(project: "app", repository: "speedshop/app")
    lease = build_lease(settings, template: "chat-only", workspace_seconds: nil, sandbox_id: nil)

    tokens = unseal(lease, lease.sealed_tokens(settings, template: resolved.template))
    brief = tokens.dig("files", "runtime-env.md")

    assert_kind_of String, brief
    assert_match(/no shell or filesystem tools/i, brief)
    refute_includes brief, "/workspace/repo"
    refute_includes brief, "no Docker"
    refute_includes brief, "/preview <PORT>"
    refute_includes brief, "html_render"
    refute_includes brief, "ap_si_"
    refute_includes brief, "propose_catalog_change"
  end

  test "catalog custom files cannot spoof or override runtime-env.md" do
    write_catalog_file("templates/spoof/files/runtime-env.md", "SPOOFED_BRIEF_SHOULD_BE_IGNORED")
    write_base_catalog(<<~YAML)
      name: spoof
      scope: project-pinned
      project: app
      compartment: work
      harnesses:
        - claude
      grants:
        inference:
          policy: unrestricted
          models:
            - claude-haiku-5-5
          default:
            model: claude-haiku-5-5
            thinking: low
    YAML

    @env.merge!(
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_HOST_KEY_FILE" => @host_key_file
    )
    configure

    settings = BrokerSettings.current
    resolved = settings.catalog.resolve_project(project: "app", repository: "speedshop/app")
    ctx = HarnessContextResolver.resolve(
      settings: settings,
      template: resolved.template,
      compartment: "work",
      repository: "speedshop/app"
    )
    assert_nil ctx.dig(:files, "runtime-env.md"), "HarnessContextResolver must reject catalog files/runtime-env.md"

    lease = build_lease(settings, template: "spoof", workspace_seconds: nil, sandbox_id: nil)
    tokens = unseal(lease, lease.sealed_tokens(settings, template: resolved.template, context: ctx))
    brief = tokens.dig("files", "runtime-env.md")
    assert_kind_of String, brief
    refute_includes brief, "SPOOFED_BRIEF_SHOULD_BE_IGNORED"
  end

  private

  def write_catalog_file(rel_path, content)
    full = File.join(@catalog_dir, rel_path)
    FileUtils.mkdir_p(File.dirname(full))
    File.write(full, content)
  end

  def write_base_catalog(template_yaml)
    template_name = template_yaml[/^name:\s*(\S+)/, 1]
    write_catalog_file("routes.yml", <<~YAML)
      anthropic:
        provider: anthropic
        inference_provider: anthropic
        auth_mode: api_key
        priority: 10
        allowed_harnesses: [claude]
        inference_policies:
          - unrestricted
    YAML
    write_catalog_file("models.yml", <<~YAML)
      models:
        - id: claude-haiku-5-5
          route: anthropic
          harnesses: [claude]
          thinking_levels: [low]
    YAML
    write_catalog_file("projects.yml", <<~YAML)
      default_template: #{template_name}
      projects:
        - name: app
          compartment: work
          inference_policy: unrestricted
          default_template: #{template_name}
          repositories:
            - url: https://github.com/speedshop/app.git
              path: /work/app
    YAML
    write_catalog_file("templates/#{template_name}.yml", template_yaml)
  end

  def build_lease(settings, template:, workspace_seconds: nil, sandbox_id: nil)
    HarnessLease.new(
      session_id: SecureRandom.hex(16),
      harness_id: SecureRandom.hex(16),
      operation_id: SecureRandom.hex(16),
      runtime_id: settings.runtime_id,
      provisioner_url: settings.provisioner_uri.to_s,
      project: "app",
      compartment: "work",
      repository: "speedshop/app",
      policy_revision: settings.catalog.resolved_revision,
      template: template,
      harness: "claude",
      interface: "stream-json",
      model_id: "claude-haiku-5-5",
      sandbox_id: sandbox_id,
      workspace_seconds: workspace_seconds,
      status: "reserved",
      cpus: 1,
      memory_mib: 1536,
      expires_at: Time.now.to_i + 600
    )
  end

  def unseal(lease, sealed)
    raw = Base64.urlsafe_decode64(sealed)
    nonce = raw.byteslice(0, 12)
    tag = raw.byteslice(-16, 16)
    ciphertext = raw.byteslice(12, raw.bytesize - 28)
    decipher = OpenSSL::Cipher.new("aes-256-gcm").decrypt
    decipher.key = [@host_key_hex].pack("H*")
    decipher.iv = nonce
    decipher.auth_tag = tag
    decipher.auth_data = "ap-harness-v1:#{lease.runtime_id}:#{lease.harness_id}"
    JSON.parse(decipher.update(ciphertext) + decipher.final)
  end
end
