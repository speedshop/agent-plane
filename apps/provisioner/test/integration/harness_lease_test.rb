require "test_helper"
require_relative "../support/harness_lease_fixture"

class HarnessLeaseTest < ActiveSupport::TestCase
  include SignedLeaseFixture
  include HarnessLeaseFixture

  setup do
    @configuration = configure("/tmp/unused.sock")
  end

  test "accepts the supported harness and interface combinations with or without a sandbox" do
    [["pi", "tui"], ["pi", "rpc"], ["claude", "tui"], ["claude", "stream-json"]].product([nil, SANDBOX_ID]).each do |(harness, interface), sandbox_id|
      payload = harness_claims.merge("harness" => harness, "interface" => interface, "sandbox_id" => sandbox_id)
      assert_equal payload, verify(sign_harness(payload))
    end
    payload = harness_claims.merge("model_id" => "!" * 200, "sealed" => "-_" * 1024, "project" => "\u00E9" * 128)
    assert_equal payload, verify(sign_harness(payload))
    payload = harness_claims.merge("model_id" => "~", "sealed" => "_" * 80)
    assert_equal payload, verify(sign_harness(payload))
  end

  test "requires exactly the placement claims and constrains each field" do
    valid = harness_claims
    valid.each_key { |key| assert_raises(HarnessLease::Invalid, key) { verify(sign_harness(valid.except(key))) } }
    assert_raises(HarnessLease::Invalid) { verify(sign_harness(valid.merge("url" => "http://localhost"))) }

    invalid = {
      "aud" => ["other-host", [RUNTIME_ID]], "jti" => ["A" * 32, 1], "sub" => ["1" * 31],
      "session_id" => [nil, "_" * 32], "sandbox_id" => [0, "B" * 32, "b" * 33],
      "project" => ["   ", "\u00E9" * 129], "compartment" => [nil, "\n", "a" * 257],
      "harness" => ["unknown", "claude"], "interface" => ["stream-json", "json", nil],
      "model_id" => ["", "a" * 201, "a b", "a\tb", "a\u00E9", "a\x7f", []],
      "cpus" => ["1", 1.0, 2], "memory_mib" => ["1536", 1536.0, 1535],
      "sealed" => [nil, "a" * 79, "a" * (HarnessLease::MAX_SEALED_BYTES + 1), "a" * 80 + "=", "a" * 80 + "+/", "a" * 80 + "\n"]
    }
    invalid.each do |claim, values|
      values.each { |value| assert_raises(HarnessLease::Invalid, claim) { verify(sign_harness(valid.merge(claim => value))) } }
    end
    malformed_utf8 = JSON.generate(valid).sub('"provider/model"', "\"\xFF\"")
    assert_raises(HarnessLease::Invalid) { verify(sign_harness(malformed_utf8)) }
  end

  test "rejects wrong keys, wrong grant types and non-exact JOSE or JSON" do
    [sign(harness_claims), sign_harness(harness_claims, type: "ap-harness-suspend+jwt"),
      sign_harness(key: OpenSSL::PKey.generate_key("ED25519")),
      sign(harness_claims, header: {alg: "EdDSA", typ: "ap-harness+jwt", kid: "unexpected"}),
      sign(harness_claims, header: '{"alg":"none","alg":"EdDSA","typ":"ap-harness+jwt"}'),
      sign_harness(JSON.generate(harness_claims).sub("{", '{"sub":"duplicate",'))].each do |lease|
      assert_raises(HarnessLease::Invalid) { verify(lease) }
    end
  end

  test "enforces integer issuance and expiry and the placement and suspend window limits" do
    freeze_time
    now = Time.now.to_i
    start = harness_claims(now).merge("iat" => now, "exp" => now + 3600)
    assert_equal start, verify(sign_harness(start))
    [{"exp" => now + 3601}, {"exp" => now}, {"iat" => now + 3}, {"iat" => now.to_f}, {"exp" => "#{now + 10}"}].each do |changes|
      assert_raises(HarnessLease::Invalid) { verify(sign_harness(harness_claims(now).merge(changes))) }
    end

    suspend = suspend_claims(now)
    assert_equal suspend, verify_suspend(suspend)
    [suspend.merge("exp" => now + 60), suspend.merge("exp" => now), suspend.merge("aud" => "other-host"),
      suspend.merge("sub" => SANDBOX_ID), suspend.merge("jti" => OPERATION_ID), suspend.except("iat")].each do |payload|
      assert_raises(HarnessLease::Invalid) { verify_suspend(payload) }
    end
    assert_raises(HarnessLease::Invalid) { verify_suspend(suspend, type: "ap-suspend+jwt") }
  end

  private

  def verify(lease)
    HarnessLease.verify(lease, @configuration)
  end

  def verify_suspend(payload, type: "ap-harness-suspend+jwt")
    HarnessLease.verify_suspend(sign_harness(payload, type: type), @configuration, HARNESS_ID)
  end
end
