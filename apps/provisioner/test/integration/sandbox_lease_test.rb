require "test_helper"

class SandboxLeaseTest < ActiveSupport::TestCase
  include SignedLeaseFixture

  setup do
    @configuration = configure("/tmp/unused.sock")
  end

  test "checks the signed payload against the pinned public key" do
    payload = claims
    assert_equal payload, verify(sign(payload))

    foreign_key = OpenSSL::PKey.generate_key("ED25519")
    header, _, signature = sign(payload).split(".")
    altered_payload = Base64.urlsafe_encode64(JSON.generate(payload.merge("command" => "printf altered")), padding: false)

    [sign(payload, key: foreign_key), "#{header}.#{altered_payload}.#{signature}", "a.b.c", "", []].each do |value|
      assert_raises(SandboxLease::Invalid) { verify(value) }
    end
  end

  test "rejects unsupported or duplicate JOSE fields and duplicate claims" do
    [
      sign(claims, header: {alg: "none", typ: "JWT"}),
      sign(claims, header: {alg: "EdDSA", typ: "JWT", crit: ["b64"], b64: false}),
      sign(claims, header: '{"alg":"none","alg":"EdDSA","typ":"JWT"}'),
      sign(JSON.generate(claims).sub("{", '{"command":"printf duplicate",'))
    ].each { |lease| assert_raises(SandboxLease::Invalid) { verify(lease) } }
  end

  test "checks exact claims, host, IDs, repository, command and resource bounds" do
    invalid = {
      "aud" => ["other-host", [RUNTIME_ID]], "jti" => ["A" * 32, "123"], "sub" => ["a" * 31, "../"],
      "repository" => ["https://github.com/owner/repo", "owner/..", "owner/repo/tree"],
      "command" => [1, "", "puts\0hi"], "cpus" => [0, 65, 1.0, "1"], "memory_mib" => [255, 131_073, 512.0]
    }
    invalid.each do |claim, values|
      values.each { |value| assert_raises(SandboxLease::Invalid) { verify(sign(claims.merge(claim => value))) } }
    end
    assert_raises(SandboxLease::Invalid) { verify(sign(claims.except("command"))) }
    assert_raises(SandboxLease::Invalid) { verify(sign(claims.merge("url" => "http://localhost"))) }

    assert_equal 256, verify(sign(claims.merge("memory_mib" => 256)))["memory_mib"]
    assert_equal 4096, verify(sign(claims.merge("memory_mib" => 4096)))["memory_mib"]
    assert_equal 131_072, verify(sign(claims.merge("memory_mib" => 131_072)))["memory_mib"]
    assert_equal 64, verify(sign(claims.merge("cpus" => 64)))["cpus"]
  end

  test "accepts legacy commands, scoped commands and scoped snapshot builds only" do
    command = claims
    scope = {"project" => "owner/repo", "compartment" => "lab"}
    build = command.except("command").merge("snapshot" => scope.merge("build" => true))
    scoped_command = command.merge("snapshot" => scope.merge("build" => false))
    [command, scoped_command, build].each { |payload| assert_equal payload, verify(sign(payload)) }

    snapshot = build.fetch("snapshot")
    bad_snapshots = [nil, "build", [], snapshot.except("build"), snapshot.except("project"),
      snapshot.except("compartment"), snapshot.merge("repository" => "owner/repo")]
    bad_snapshots += [false, nil, 1, "true"].map { |value| snapshot.merge("build" => value) }
    bad_snapshots += %w[project compartment].product([nil, " ", [], "x" * 257]).map do |key, value|
      snapshot.merge(key => value)
    end
    workspace = {"id" => SANDBOX_ID, "session_id" => "a" * 32, "token_sha256" => "e" * 64,
      "resume_from" => nil}.merge(scope)
    invalid = bad_snapshots.map { |value| build.merge("snapshot" => value) } + [
      build.except("snapshot"), build.merge("command" => "true"), build.merge("command" => nil),
      build.merge("workspace" => workspace), build.merge("workspace" => nil), scoped_command.merge("snapshot" => nil),
      scoped_command.merge("snapshot" => scope.merge("build" => "false")), scoped_command.merge("workspace" => workspace),
      build.merge("cpus" => 65), build.merge("repository" => "https://github.com/owner/repo"),
      build.merge("exp" => Time.now.to_i)
    ]
    invalid.each { |payload| assert_raises(SandboxLease::Invalid) { verify(sign(payload)) } }
  end

  test "enforces issuance, expiration and the maximum duration in whole seconds" do
    freeze_time
    now = Time.now.to_i
    assert_equal now + 3599, verify(sign(claims(now).merge("iat" => now - 1, "exp" => now + 3599)))["exp"]
    [
      {"exp" => now}, {"iat" => now + 30}, {"exp" => now + 3599}, {"iat" => (now - 2).to_f}, {"exp" => (now + 60).to_s}
    ].each { |changes| assert_raises(SandboxLease::Invalid) { verify(sign(claims(now).merge(changes))) } }
  end

  test "waits until issuance at the two second limit or across a fractional second" do
    now = Time.now.to_i
    [[Time.at(now), 2], [Time.at(now, 750_000), 1.25]].each do |received_at, expected_wait|
      travel_to(received_at, with_usec: true)
      payload = claims(now).merge("iat" => now + 2)
      waits = []

      assert_equal payload, verify_with_wait(sign(payload)) { |wait|
        waits << wait
        travel_to(Time.now + wait, with_usec: true)
      }
      assert_equal [expected_wait], waits
    end
  end

  test "does not wait for current, expired, invalid or too far ahead leases" do
    freeze_time
    now = Time.now.to_i
    current = claims(now).merge("iat" => now)
    future = claims(now).merge("iat" => now + 1)
    no_wait = ->(_) { flunk("unexpected wait") }

    assert_equal current, verify_with_wait(sign(current), &no_wait)
    [
      sign(claims(now).merge("exp" => now)),
      sign(future, key: OpenSSL::PKey.generate_key("ED25519")),
      sign(future.merge("cpus" => 65)),
      sign(future.merge("exp" => now + 3602)),
      sign(future.merge("iat" => now + 3))
    ].each do |lease|
      assert_raises(SandboxLease::Invalid) { verify_with_wait(lease, &no_wait) }
    end
  end

  test "rejects a lease if it is still early or has expired after waiting" do
    now = Time.now.to_i
    lease = sign(claims(now).merge("iat" => now + 1, "exp" => now + 2))
    [now, now + 2].each do |wake_at|
      travel_to(Time.at(now))
      assert_raises(SandboxLease::Invalid) do
        verify_with_wait(lease) { travel_to(Time.at(wake_at)) }
      end
    end
  end

  test "validates optional workspace git identity claims" do
    workspace = {
      "id" => SANDBOX_ID, "session_id" => "a" * 32, "project" => "speedshop/agent-plane",
      "compartment" => "speedshop", "token_sha256" => "e" * 64, "resume_from" => nil
    }
    valid_git = {
      "author" => {"name" => "Nate Berkopec", "email" => "nate.berkopec@gmail.com"},
      "committer" => {"name" => "agentplane-for-agentplane[bot]", "email" => "6205839+agentplane-for-agentplane[bot]@users.noreply.github.com"}
    }
    payload = claims.except("command").merge("workspace" => workspace.merge("git" => valid_git))
    assert_equal valid_git, verify(sign(payload)).dig("workspace", "git")

    [
      {},
      {"committer" => valid_git["committer"]},
      {"co_author" => {"name" => "claude-sonnet-4-6 (claude)", "email" => "noreply@anthropic.com"}},
      {"author" => {"name" => "Nate <bad>", "email" => "nate@example.com"}},
      {"author" => {"name" => "Nate", "email" => ""}},
      {"author" => valid_git["author"], "extra" => valid_git["author"]}
    ].each do |bad_git|
      bad_payload = claims.except("command").merge("workspace" => workspace.merge("git" => bad_git))
      assert_raises(SandboxLease::Invalid) { verify(sign(bad_payload)) }
    end
  end

  test "validates optional top-level git stand_in_token on command leases" do
    valid_git = {"stand_in_token" => "ap_si_#{"a" * 32}"}
    payload = claims.merge("git" => valid_git)
    assert_equal valid_git, verify(sign(payload)).fetch("git")

    [
      {},
      {"stand_in_token" => "not-a-stand-in-token"},
      {"stand_in_token" => "ap_si_short"},
      {"stand_in_token" => "ap_si_#{"a" * 32}", "extra" => "nope"}
    ].each do |bad_git|
      assert_raises(SandboxLease::Invalid) { verify(sign(claims.merge("git" => bad_git))) }
    end
  end

  private

  def verify(lease)
    SandboxLease.verify(lease, @configuration)
  end

  def verify_with_wait(lease, &wait)
    verifier = Class.new(SandboxLease)
    verifier.define_singleton_method(:sleep) { |duration| wait.call(duration) }
    verifier.verify(lease, @configuration)
  end
end
