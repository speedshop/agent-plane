require "base64"
require "fileutils"
require "json"
require "openssl"
require "tmpdir"
require_relative "../support/placements_test_case"

class HarnessContextAndMcpTest < PlacementsTest
  setup do
    @catalog_dir = Dir.mktmpdir("broker-context-catalog")
    @host_key_hex = SecureRandom.hex(32)
    @host_key_file = File.join(@catalog_dir, "host.key")
    File.write(@host_key_file, @host_key_hex)
    File.chmod(0o600, @host_key_file)
  end

  teardown do
    InferenceCall.delete_all
    ModelRoute.delete_all
    FileUtils.remove_entry(@catalog_dir) if @catalog_dir && Dir.exist?(@catalog_dir)
  end

  test "BUG-019: template.agents_md and skills with wildcard include: ['*'] are loaded into sealed harness tokens" do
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
      default_template: gtd
      projects:
        - name: gtd
          compartment: personal
          inference_policy: unrestricted
          default_template: gtd
          repositories:
            - url: https://github.com/nateberkopec/notes.git
              path: /work/notes
    YAML
    write_catalog_file("templates/gtd/AGENTS.md", <<~MD)
      # GTD Assistant Rules
      Always capture tasks in Todoist and keep inbox zero.
    MD
    write_catalog_file("templates/gtd/skills/daily-review/SKILL.md", <<~MD)
      # Daily Review Skill
      Walk through inbox, calendar, and next actions.
    MD
    write_catalog_file("templates/gtd/skills/weekly-review/SKILL.md", <<~MD)
      # Weekly Review Skill
      Review every active project.
    MD
    write_catalog_file("templates/gtd/skills/weekly-review/references/checklist.md", <<~MD)
      - Empty head
      - Review waiting-for
    MD
    write_catalog_file("templates/gtd.yml", <<~YAML)
      name: gtd
      scope: project-pinned
      project: gtd
      compartment: personal
      agents_md: templates/gtd/AGENTS.md
      skills:
        - path: templates/gtd/skills
          include:
            - "*"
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
    resolved = settings.catalog.resolve_project(project: "gtd", repository: "nateberkopec/notes")
    assert_equal "templates/gtd/AGENTS.md", resolved.template.agents_md

    lease = HarnessLease.new(
      session_id: SecureRandom.hex(16),
      harness_id: SecureRandom.hex(16),
      operation_id: SecureRandom.hex(16),
      runtime_id: settings.runtime_id,
      provisioner_url: settings.provisioner_uri.to_s,
      project: "gtd",
      compartment: "personal",
      repository: "nateberkopec/notes",
      policy_revision: settings.catalog.resolved_revision,
      template: "gtd",
      harness: "claude",
      interface: "stream-json",
      model_id: "claude-haiku-5-5",
      status: "reserved",
      cpus: 1,
      memory_mib: 1536,
      expires_at: Time.now.to_i + 600
    )

    sealed = lease.sealed_tokens(settings, template: resolved.template)
    tokens = unseal(lease, sealed)

    assert_includes tokens["agents_md"].to_s, "GTD Assistant Rules"
    assert_includes tokens.dig("skills", "daily-review").to_s, "Daily Review Skill"
    assert_includes tokens.dig("skills", "weekly-review").to_s, "Weekly Review Skill"
    assert_includes tokens.dig("skills", "weekly-review").to_s, "Review waiting-for"
  end

  test "BUG-018: missing MCP connection or upstream_url logs a clear warning instead of silently dropping grants.mcp" do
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
      default_template: gtd
      projects:
        - name: gtd
          compartment: personal
          inference_policy: unrestricted
          default_template: gtd
          repositories: []
    YAML
    write_catalog_file("templates/gtd.yml", <<~YAML)
      name: gtd
      scope: project-pinned
      project: gtd
      compartment: personal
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
        mcp:
          gtd:
            connection: personal-gtd
            granted:
              - "*"
    YAML

    @env.merge!(
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_HOST_KEY_FILE" => @host_key_file
    )
    configure

    settings = BrokerSettings.current
    resolved = settings.catalog.resolve_project(project: "gtd")
    lease = HarnessLease.new(
      session_id: SecureRandom.hex(16),
      harness_id: SecureRandom.hex(16),
      operation_id: SecureRandom.hex(16),
      runtime_id: settings.runtime_id,
      provisioner_url: settings.provisioner_uri.to_s,
      project: "gtd",
      compartment: "personal",
      repository: "gtd",
      policy_revision: settings.catalog.resolved_revision,
      template: "gtd",
      harness: "claude",
      interface: "stream-json",
      model_id: "claude-haiku-5-5",
      status: "reserved",
      cpus: 1,
      memory_mib: 1536,
      expires_at: Time.now.to_i + 600
    )

    log_io = StringIO.new
    original_logger = Rails.logger
    Rails.logger = ActiveSupport::Logger.new(log_io)
    begin
      lease.sealed_tokens(settings, template: resolved.template)
    ensure
      Rails.logger = original_logger
    end

    assert_includes log_io.string, "personal-gtd"
    assert_includes log_io.string, "gtd"
  end

  test "BUG-006 & BUG-022: Pi harness can use messages route for Anthropic models and switch models mid-session within policy" do
    write_catalog_file("routes.yml", <<~YAML)
      anthropic:
        provider: anthropic
        inference_provider: anthropic
        auth_mode: api_key
        priority: 10
        base_url: https://api.anthropic.com
        allowed_harnesses: [pi, claude]
        inference_policies:
          - unrestricted
      openai:
        provider: openai
        inference_provider: openai
        auth_mode: api_key
        priority: 10
        base_url: https://api.openai.com
        allowed_harnesses: [pi]
        inference_policies:
          - unrestricted
    YAML
    write_catalog_file("models.yml", <<~YAML)
      models:
        - id: claude-haiku-5-5
          route: anthropic
          harnesses: [pi, claude]
          thinking_levels: [low]
        - id: gpt-6.1-terra
          route: openai
          harnesses: [pi]
          thinking_levels: [low]
    YAML
    write_catalog_file("projects.yml", <<~YAML)
      default_template: scratch
      projects:
        - name: scratch
          compartment: personal
          inference_policy: unrestricted
          default_template: scratch
          repositories: []
    YAML
    write_catalog_file("templates/scratch.yml", <<~YAML)
      name: scratch
      scope: project-pinned
      project: scratch
      compartment: personal
      harnesses:
        - pi
        - claude
      grants:
        inference:
          policy: unrestricted
          models:
            - claude-haiku-5-5
            - gpt-6.1-terra
          default:
            model: gpt-6.1-terra
            thinking: low
    YAML

    @env.merge!(
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_HOST_KEY_FILE" => @host_key_file,
      "BROKER_GATEWAY_TOKEN" => SecureRandom.hex(32),
      "BROKER_SESSION_REQUEST_LIMIT" => "100",
      "BROKER_ROUTE_ANTHROPIC_API_KEY" => "test-anthropic-key-#{SecureRandom.hex(12)}"
    )
    configure

    settings = BrokerSettings.current
    lease = HarnessLease.create!(
      session_id: SecureRandom.hex(16),
      harness_id: SecureRandom.hex(16),
      operation_id: SecureRandom.hex(16),
      launch_digest: SecureRandom.hex(32),
      runtime_id: settings.runtime_id,
      provisioner_url: settings.provisioner_uri.to_s,
      project: "scratch",
      compartment: "personal",
      repository: "scratch",
      policy_revision: settings.catalog.resolved_revision,
      template: "scratch",
      harness: "pi",
      interface: "rpc",
      model_id: "gpt-6.1-terra",
      status: "running",
      request_limit: 100,
      cpus: 1,
      memory_mib: 1536,
      expires_at: Time.now.to_i + 600
    )

    # Pi launched on gpt-6.1-terra switches mid-session to claude-haiku-5-5 over Anthropic /v1/messages
    now = Time.now.to_i
    nonce = SecureRandom.hex(16)
    message = ["ap-model-request-v1", lease.harness_id, "messages", "claude-haiku-5-5", now.to_s, nonce].join("\n")
    sig = OpenSSL::HMAC.hexdigest("SHA256", lease.token(settings, "model"), message)
    result = InferenceCall.exchange!(settings, {
      "harness_id" => lease.harness_id,
      "route" => "messages",
      "model" => "claude-haiku-5-5",
      "proof" => "v1.#{now}.#{nonce}.#{sig}"
    })
    assert result[:ticket].present?

    # Disallowed model not in template is still rejected
    bad_nonce = SecureRandom.hex(16)
    bad_msg = ["ap-model-request-v1", lease.harness_id, "messages", "disallowed-model", now.to_s, bad_nonce].join("\n")
    bad_sig = OpenSSL::HMAC.hexdigest("SHA256", lease.token(settings, "model"), bad_msg)
    assert_raises(InferenceCall::Forbidden) do
      InferenceCall.exchange!(settings, {
        "harness_id" => lease.harness_id,
        "route" => "messages",
        "model" => "disallowed-model",
        "proof" => "v1.#{now}.#{bad_nonce}.#{bad_sig}"
      })
    end
  end

  private

  def write_catalog_file(rel_path, content)
    full = File.join(@catalog_dir, rel_path)
    FileUtils.mkdir_p(File.dirname(full))
    File.write(full, content)
  end

  def unseal(lease, sealed)
    raw = Base64.urlsafe_decode64(sealed)
    nonce = raw.byteslice(0, 12)
    tag = raw.byteslice(-16, 16)
    ciphertext = raw.byteslice(12, raw.bytesize - 28)
    cipher = OpenSSL::Cipher.new("aes-256-gcm").decrypt
    cipher.key = [@host_key_hex].pack("H*")
    cipher.iv = nonce
    cipher.auth_tag = tag
    cipher.auth_data = "ap-harness-v1:#{lease.runtime_id}:#{lease.harness_id}"
    JSON.parse(cipher.update(ciphertext) + cipher.final)
  end
end
