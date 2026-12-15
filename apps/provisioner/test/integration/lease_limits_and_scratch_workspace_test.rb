require "test_helper"
require_relative "../support/harness_lease_fixture"

class LeaseLimitsAndScratchWorkspaceTest < ActiveSupport::TestCase
  include SignedLeaseFixture
  include HarnessLeaseFixture

  setup do
    @configuration = configure("/tmp/unused.sock")
  end

  test "BUG-005: SandboxLease accepts repo-less scratch workspace leases while still rejecting invalid repositories" do
    workspace_claims = claims.except("command").merge(
      "repository" => "scratch",
      "workspace" => {
        "compartment" => "personal",
        "id" => SANDBOX_ID,
        "project" => "scratch",
        "resume_from" => nil,
        "session_id" => SESSION_ID,
        "token_sha256" => "a" * 64
      }
    )

    verified = SandboxLease.verify(sign(workspace_claims), @configuration)
    assert_equal "scratch", verified["repository"]

    # Non-matching repo-less name or path traversal must still be rejected
    ["other-project", "..", ".", "scratch/../etc", "owner/.."].each do |bad_repo|
      assert_raises(SandboxLease::Invalid, "expected #{bad_repo.inspect} to fail") do
        SandboxLease.verify(sign(workspace_claims.merge("repository" => bad_repo)), @configuration)
      end
    end

    # Command leases (non-workspace) still require owner/repo
    assert_raises(SandboxLease::Invalid) do
      SandboxLease.verify(sign(claims.merge("repository" => "scratch")), @configuration)
    end
  end

  test "BUG-017: HarnessLease accepts sealed bootstrap payloads larger than 2048 bytes (with AGENTS.md, skills, and MCP tokens)" do
    large_sealed = "A" * 32_768
    payload = harness_claims.merge("sealed" => large_sealed)

    verified = HarnessLease.verify(sign_harness(payload), @configuration)
    assert_equal large_sealed, verified["sealed"]

    # Still rejects payloads exceeding the maximum sealed limit
    oversized = "A" * (HarnessLease::MAX_SEALED_BYTES + 1)
    assert_raises(HarnessLease::Invalid) do
      HarnessLease.verify(sign_harness(harness_claims.merge("sealed" => oversized)), @configuration)
    end
  end
end
