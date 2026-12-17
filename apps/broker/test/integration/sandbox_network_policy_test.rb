require_relative "../support/placements_test_case"
require "open3"

class SandboxNetworkPolicyTest < PlacementsTest
  setup do
    @catalog_dir = Dir.mktmpdir("ap-broker-net-policy-")
  end

  teardown do
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
  end

  test "TemplateCatalog parses omitted, none, public, host list, and structured hash network policies" do
    rev = build_catalog(@catalog_dir, templates: {
      "omitted.yml" => <<~YAML,
        name: omitted
        scope: reusable
        harness: claude
        default_model: claude-sonnet-4-6
      YAML
      "explicit_none.yml" => <<~YAML,
        name: explicit_none
        scope: reusable
        harness: claude
        default_model: claude-sonnet-4-6
        grants:
          sandbox:
            granted:
              cpu: 2
              network: none
      YAML
      "public_mode.yml" => <<~YAML,
        name: public_mode
        scope: reusable
        harness: claude
        default_model: claude-sonnet-4-6
        grants:
          sandbox:
            granted:
              network: public
      YAML
      "allowlist_array.yml" => <<~YAML,
        name: allowlist_array
        scope: reusable
        harness: claude
        default_model: claude-sonnet-4-6
        grants:
          sandbox:
            granted:
              network:
                - deb.debian.org
                - "*.rubygems.org"
      YAML
      "structured.yml" => <<~YAML,
        name: structured
        scope: reusable
        harness: claude
        default_model: claude-sonnet-4-6
        grants:
          sandbox:
            granted:
              network:
                public:
                  - deb.debian.org
                  - "*.rubygems.org"
                private:
                  - 100.69.122.10/32
                deny:
                  - 10.0.0.0/8
            requestable:
              network:
                public: true
                private:
                  - 100.69.122.0/24
      YAML
      "private_only.yml" => <<~YAML
        name: private_only
        scope: reusable
        harness: claude
        default_model: claude-sonnet-4-6
        grants:
          sandbox:
            granted:
              network:
                private:
                  - 100.69.122.10/32
      YAML
    }, default_template: "omitted")

    catalog = TemplateCatalog.load(@catalog_dir, revision: rev)

    expected_none = {
      "mode" => "none",
      "allow_hosts" => [],
      "allow_patterns" => [],
      "allow_private" => [],
      "deny_cidrs" => []
    }
    assert_equal expected_none, catalog.templates["omitted"].grants.dig("sandbox", "granted", "network")
    assert_equal expected_none, catalog.templates["omitted"].sandbox_network_policy
    assert_equal expected_none, catalog.templates["explicit_none"].grants.dig("sandbox", "granted", "network")

    assert_equal(
      {
        "mode" => "public",
        "allow_hosts" => [],
        "allow_patterns" => [],
        "allow_private" => [],
        "deny_cidrs" => []
      },
      catalog.templates["public_mode"].grants.dig("sandbox", "granted", "network")
    )

    assert_equal(
      {
        "mode" => "allowlist",
        "allow_hosts" => ["deb.debian.org"],
        "allow_patterns" => ["*.rubygems.org"],
        "allow_private" => [],
        "deny_cidrs" => []
      },
      catalog.templates["allowlist_array"].grants.dig("sandbox", "granted", "network")
    )

    assert_equal(
      {
        "mode" => "allowlist",
        "allow_hosts" => ["deb.debian.org"],
        "allow_patterns" => ["*.rubygems.org"],
        "allow_private" => ["100.69.122.10/32"],
        "deny_cidrs" => ["10.0.0.0/8"]
      },
      catalog.templates["structured"].grants.dig("sandbox", "granted", "network")
    )

    assert_equal(
      {
        "mode" => "public",
        "allow_hosts" => [],
        "allow_patterns" => [],
        "allow_private" => ["100.69.122.0/24"],
        "deny_cidrs" => []
      },
      catalog.templates["structured"].grants.dig("sandbox", "requestable", "network")
    )

    assert_equal(
      {
        "mode" => "allowlist",
        "allow_hosts" => [],
        "allow_patterns" => [],
        "allow_private" => ["100.69.122.10/32"],
        "deny_cidrs" => []
      },
      catalog.templates["private_only"].grants.dig("sandbox", "granted", "network")
    )
  end

  test "rejects loopback, cloud metadata, unspecified, invalid globs, missing prefixes, and unknown keys" do
    invalid_policies = [
      {"private" => ["127.0.0.1/32"]},
      {"private" => ["127.0.0.0/8"]},
      {"private" => ["::1/128"]},
      {"private" => ["169.254.169.254/32"]},
      {"private" => ["169.254.0.0/16"]},
      {"private" => ["fe80::1/128"]},
      {"private" => ["0.0.0.0/8"]},
      {"private" => ["0.0.0.0/0"]},
      {"private" => ["::/128"]},
      {"private" => ["::/0"]},
      {"private" => ["::ffff:127.0.0.1/128"]},
      {"private" => ["::ffff:169.254.169.254/128"]},
      {"private" => ["100.69.122.10"]},
      {"deny" => ["10.0.0.1"]},
      ["*"],
      ["*.org"],
      ["foo.*.org"],
      ["https://deb.debian.org"],
      ["deb.debian.org:443"],
      ["deb.debian.org/path"],
      ["127.0.0.1"],
      {"public" => true, "unknown_key" => []},
      "all"
    ]

    invalid_policies.each do |bad|
      assert_raises(ArgumentError, "expected #{bad.inspect} to be rejected") do
        SandboxNetworkPolicy.parse(bad)
      end
    end

    bad_dir = Dir.mktmpdir("ap-broker-bad-net-")
    begin
      rev = build_catalog(bad_dir, templates: {
        "bad.yml" => <<~YAML
          name: bad
          scope: reusable
          harness: claude
          default_model: claude-sonnet-4-6
          grants:
            sandbox:
              granted:
                network:
                  private:
                    - 169.254.169.254/32
        YAML
      }, default_template: "bad")

      assert_raises(TemplateCatalog::InvalidCatalog) do
        TemplateCatalog.load(bad_dir, revision: rev)
      end
    ensure
      FileUtils.rm_rf(bad_dir)
    end
  end

  test "WorkspaceDemand and SandboxLaunch sign resolved network policy into Ed25519 JWS lease" do
    rev = build_catalog(@catalog_dir, templates: {
      "net_allowlist.yml" => <<~YAML
        name: net_allowlist
        scope: reusable
        harness: claude
        default_model: claude-sonnet-4-6
        grants:
          sandbox:
            granted:
              network:
                public:
                  - deb.debian.org
                  - "*.rubygems.org"
                private:
                  - 100.69.122.10/32
                deny: []
      YAML
    }, default_template: "net_allowlist")

    captured_leases = []
    @provider.stop
    @provider = LoopbackProvisioner.new do |request|
      if request.method == "GET"
        ["200 OK", JSON.generate(sandbox_id: request.path.split("/").last, status: "running")]
      else
        claims = payload(request.body.fetch("lease"))
        captured_leases << claims
        ["200 OK", JSON.generate(sandbox_id: claims.fetch("sub"), status: "running")]
      end
    end

    @host_key_file = Tempfile.create("broker-host-key")
    @host_key_file.write(SecureRandom.hex(32))
    @host_key_file.flush

    @env["BROKER_PROVISIONER_URL"] = @provider.origin
    @env["BROKER_CATALOG_PATH"] = @catalog_dir
    @env["BROKER_POLICY_REVISION"] = rev
    @env["BROKER_MAX_CPUS"] = "4"
    @env["BROKER_MAX_MEMORY_MIB"] = "2048"
    @env["BROKER_HOST_KEY_FILE"] = @host_key_file.path
    configure

    expected_network = {
      "mode" => "allowlist",
      "allow_hosts" => ["deb.debian.org"],
      "allow_patterns" => ["*.rubygems.org"],
      "allow_private" => ["100.69.122.10/32"],
      "deny_cidrs" => []
    }

    session_id = SecureRandom.hex(16)
    now = Time.now.to_i
    launch_token = CompactJws.sign({
      "aud" => @env.fetch("BROKER_ID"),
      "jti" => SecureRandom.hex(16),
      "project" => "acme/web",
      "compartment" => "acme",
      "policy_revision" => rev,
      "iat" => now,
      "exp" => now + 60,
      "repository" => "acme/web",
      "cpus" => 1,
      "memory_mib" => 512,
      "lease_seconds" => 60,
      "workspace" => {"session_id" => session_id, "resume_from" => nil}
    }, @operator)
    submit(launch_token)
    assert_response :success
    assert_equal expected_network, captured_leases.last["network"]

    settings = BrokerSettings.current
    demand_session_id = SecureRandom.hex(16)
    harness = HarnessLease.create!(
      operation_id: SecureRandom.hex(16),
      harness_id: SecureRandom.hex(16),
      launch_digest: SecureRandom.hex(32),
      project: "acme/web",
      compartment: "acme",
      repository: "acme/web",
      policy_revision: rev,
      template: "net_allowlist",
      harness: "claude",
      interface: "stream-json",
      session_id: demand_session_id,
      model_id: "claude-sonnet-4-6",
      runtime_id: @env.fetch("BROKER_RUNTIME_ID"),
      provisioner_url: settings.provisioner_uri.to_s,
      cpus: 1,
      memory_mib: 1536,
      workspace_seconds: 60,
      status: "running",
      expires_at: now + 600
    )

    demand(harness, harness.token(settings, "demand"))
    assert_response :success
    assert_equal expected_network, captured_leases.last["network"]

    legacy_lease = SandboxLease.new(
      operation_id: SecureRandom.hex(16),
      sandbox_id: SecureRandom.hex(16),
      launch_digest: SecureRandom.hex(32),
      project: "acme/web",
      compartment: "acme",
      policy_revision: rev,
      repository: "acme/web",
      runtime_id: @env.fetch("BROKER_RUNTIME_ID"),
      provisioner_url: settings.provisioner_uri.to_s,
      cpus: 1,
      memory_mib: 512,
      status: "reserved",
      expires_at: now + 60
    )
    legacy_lease.sign!(settings, now, "echo hi")
    legacy_claims = CompactJws.verify(legacy_lease.signed_lease, @runtime_key)
    refute legacy_claims.key?("network")

    net_lease = SandboxLease.new(
      operation_id: SecureRandom.hex(16),
      sandbox_id: SecureRandom.hex(16),
      launch_digest: SecureRandom.hex(32),
      project: "acme/web",
      compartment: "acme",
      policy_revision: rev,
      repository: "acme/web",
      runtime_id: @env.fetch("BROKER_RUNTIME_ID"),
      provisioner_url: settings.provisioner_uri.to_s,
      cpus: 1,
      memory_mib: 512,
      status: "reserved",
      expires_at: now + 60
    )
    net_lease.sign!(settings, now, "echo hi", network: expected_network)
    net_claims = CompactJws.verify(net_lease.signed_lease, @runtime_key)
    assert_equal expected_network, net_claims["network"]
  ensure
    if @host_key_file
      @host_key_file.close
      File.unlink(@host_key_file.path) if File.exist?(@host_key_file.path)
    end
  end

  private

  def build_catalog(dir, templates:, default_template:)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: #{default_template}
      projects:
        - name: acme/web
          title: Acme Web
          compartment: acme
          inference_policy: unrestricted
          repositories:
            - acme/web
          default_template: #{default_template}
    YAML

    templates.each do |filename, content|
      File.write(File.join(dir, "templates", filename), content)
    end

    git(dir, "init", "-q")
    git(dir, "config", "user.name", "Test")
    git(dir, "config", "user.email", "test@example.com")
    git(dir, "add", ".")
    git(dir, "commit", "-q", "-m", "initial")
    git(dir, "rev-parse", "HEAD").strip
  end

  def git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
