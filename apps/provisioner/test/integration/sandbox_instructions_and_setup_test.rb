require "test_helper"

class SandboxInstructionsAndSetupTest < ActionDispatch::IntegrationTest
  include SignedLeaseFixture

  SECRET = "test-sandbox-capability-secret"

  setup do
    @prev_secret = ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"]
    ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"] = SECRET
    @configuration = configure("/tmp/unused.sock")
  end

  teardown do
    if @prev_secret.nil?
      ENV.delete("PROVISIONER_SANDBOX_CAPABILITY_SECRET")
    else
      ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"] = @prev_secret
    end
  end

  def issue_token(overrides = {})
    payload = {
      "session_id" => "sess-instr",
      "compartment" => "engineering",
      "project" => "demo",
      "repository" => "speedshop/demo",
      "max_cpus" => 2,
      "max_memory_mib" => 1024,
      "max_concurrent" => 3,
      "allowed_features" => %w[docker browser],
      "broker_id" => "broker-1",
      "exp" => Time.now.to_i + 300
    }.merge(overrides)
    SandboxCapabilityToken.sign(payload, secret: SECRET)
  end

  def initialize_mcp(token:)
    post "/mcp/sandbox",
      params: JSON.generate({"jsonrpc" => "2.0", "id" => 1, "method" => "initialize"}),
      headers: {"Content-Type" => "application/json", "Authorization" => "Bearer #{token}"}
    assert_response :success
    JSON.parse(response.body)
  end

  test "initialize returns instructions with active network, granted/requestable bounds, snapshot_status, and conditional propose_catalog_change" do
    # Full grant with allowlist network, requestable bounds, warm snapshot, and can_propose_catalog_change: true
    full_token = issue_token(
      "network" => {
        "mode" => "allowlist",
        "allow_hosts" => ["rubygems.org", "deb.debian.org"],
        "allow_patterns" => ["*.github.com"],
        "allow_private" => ["100.69.122.10/32"],
        "deny_cidrs" => ["10.0.0.0/8"]
      },
      "requestable" => {
        "cpu" => 4,
        "memory_mib" => 4096,
        "features" => ["gpu"],
        "network" => {"mode" => "public", "allow_hosts" => [], "allow_patterns" => [], "allow_private" => [], "deny_cidrs" => []}
      },
      "snapshot_status" => "warm",
      "can_propose_catalog_change" => true
    )

    full_res = initialize_mcp(token: full_token)
    instructions = full_res.dig("result", "instructions")
    assert_kind_of String, instructions
    assert_includes instructions, "allowlist"
    assert_includes instructions, "rubygems.org"
    assert_includes instructions, "deb.debian.org"
    assert_includes instructions, "*.github.com"
    assert_includes instructions, "100.69.122.10/32"
    assert_includes instructions, "10.0.0.0/8"
    assert_includes instructions, "cpu=2"
    assert_includes instructions, "memory_mib=1024"
    assert_includes instructions, "max_concurrent=3"
    assert_includes instructions, "docker"
    assert_includes instructions, "browser"
    assert_includes instructions, "cpu=4"
    assert_includes instructions, "memory_mib=4096"
    assert_includes instructions, "gpu"
    assert_includes instructions, "public"
    assert_includes instructions, "warm"
    assert_includes instructions, "create_sandbox"
    assert_includes instructions, "propose_catalog_change"

    # Restricted grant with no requestable bounds, base snapshot, network none, and can_propose_catalog_change: false
    restricted_token = issue_token(
      "max_cpus" => 1,
      "max_memory_mib" => 512,
      "max_concurrent" => 1,
      "allowed_features" => [],
      "network" => {"mode" => "none", "allow_hosts" => [], "allow_patterns" => [], "allow_private" => [], "deny_cidrs" => []},
      "snapshot_status" => "base",
      "can_propose_catalog_change" => false
    )

    restricted_res = initialize_mcp(token: restricted_token)
    restricted_instructions = restricted_res.dig("result", "instructions")
    assert_kind_of String, restricted_instructions
    assert_includes restricted_instructions, "Network policy: none"
    assert_includes restricted_instructions, "cpu=1"
    assert_includes restricted_instructions, "memory_mib=512"
    assert_includes restricted_instructions, "max_concurrent=1"
    assert_includes restricted_instructions, "allowed_features=none"
    assert_includes restricted_instructions, "base"
    refute_includes restricted_instructions, "Requestable compute bounds"
    refute_includes restricted_instructions, "propose_catalog_change"

    # Default token without can_propose_catalog_change also does not claim propose_catalog_change
    default_res = initialize_mcp(token: issue_token)
    default_instructions = default_res.dig("result", "instructions")
    assert_includes default_instructions, "base"
    refute_includes default_instructions, "propose_catalog_change"
  end

  test "SandboxLease.verify accepts valid setup_script and resume_script across all claim sets and rejects NUL or oversized scripts" do
    scope = {"project" => "owner/repo", "compartment" => "lab"}
    workspace = {
      "id" => SANDBOX_ID,
      "session_id" => "a" * 32,
      "token_sha256" => "e" * 64,
      "resume_from" => nil
    }.merge(scope)

    base_payloads = [
      claims, # COMMAND
      claims.merge("snapshot" => scope.merge("build" => false)), # SNAPSHOT_COMMAND
      claims.except("command").merge("snapshot" => scope.merge("build" => true)), # SNAPSHOT_BUILD
      claims.except("command").merge("workspace" => workspace) # WORKSPACE
    ]

    valid_scripts = {
      "setup_script" => "#!/usr/bin/env bash\nset -e\nbundle install\n",
      "resume_script" => "git fetch origin\n"
    }

    base_payloads.each do |payload|
      with_both = payload.merge(valid_scripts)
      verified = SandboxLease.verify(sign(with_both), @configuration)
      assert_equal valid_scripts["setup_script"], verified["setup_script"]
      assert_equal valid_scripts["resume_script"], verified["resume_script"]

      # Single optional script is also valid
      with_setup_only = payload.merge("setup_script" => "echo setup")
      assert_equal "echo setup", SandboxLease.verify(sign(with_setup_only), @configuration)["setup_script"]
    end

    # Maximum allowed size (65_536 bytes) is accepted
    max_script = "a" * 65_536
    assert_equal max_script, SandboxLease.verify(sign(claims.merge("setup_script" => max_script)), @configuration)["setup_script"]

    # Invalid scripts fail closed
    invalid_values = [
      nil,
      "",
      "   \n",
      123,
      ["echo hi"],
      "echo ok\0injected",
      "a" * 65_537
    ]

    %w[setup_script resume_script].each do |key|
      invalid_values.each do |bad|
        assert_raises(SandboxLease::Invalid, "expected #{key}=#{bad.inspect[0, 40]} to be rejected") do
          SandboxLease.verify(sign(claims.merge(key => bad)), @configuration)
        end
      end
    end

    # skip_setup optional boolean claim
    assert_equal true, SandboxLease.verify(sign(claims.merge("skip_setup" => true)), @configuration)["skip_setup"]
    assert_equal false, SandboxLease.verify(sign(claims.merge("skip_setup" => false)), @configuration)["skip_setup"]
    assert_raises(SandboxLease::Invalid) do
      SandboxLease.verify(sign(claims.merge("skip_setup" => "yes")), @configuration)
    end
  end

  test "create_sandbox with skip_setup: true bypasses a failing setup script and initialize instructions advertise it" do
    grant = {
      "session_id" => "sess-skip-setup",
      "compartment" => "acme",
      "project" => "acme/web",
      "repository" => "acme/web",
      "max_cpus" => 2,
      "max_memory_mib" => 2048,
      "max_concurrent" => 2,
      "setup_script" => "exit 42\n",
      "snapshot_commit" => "aaa111",
      "target_commit" => "bbb222"
    }
    instructions = SandboxMcpService.build_instructions(grant)
    assert_includes instructions, "skip_setup: true"

    service = SandboxMcpService.new(grant)
    created = service.call_tool("create_sandbox", {"mode" => "interactive", "skip_setup" => true})
    assert_equal "running", created["status"]
    assert_equal false, created["setup_rerun"]
  ensure
    SandboxMcpService.revoke_session!("sess-skip-setup")
  end
end
