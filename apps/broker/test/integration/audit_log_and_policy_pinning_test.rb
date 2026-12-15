require_relative "../support/placements_test_case"
require "open3"

class AuditLogAndPolicyPinningTest < PlacementsTest
  setup do
    @catalog_dir = Dir.mktmpdir("ap-broker-audit-pin-")
    @rev1, @rev2 = init_two_revision_catalog(@catalog_dir)

    @host_key_file = Tempfile.create("broker-host-key")
    @host_key_hex = SecureRandom.hex(32)
    @host_key_file.write(@host_key_hex)
    @host_key_file.flush

    @gateway_token = SecureRandom.hex(32)
    @provider.stop
    @provider = LoopbackProvisioner.new do |request|
      if request.method == "GET"
        ["200 OK", JSON.generate(harness_id: request.path.split("/").last, status: "running")]
      elsif request.path.include?("/revoke")
        ["200 OK", JSON.generate(status: "revoked")]
      else
        claims = payload(request.body.fetch("lease"))
        if claims.key?("harness")
          ["200 OK", JSON.generate(harness_id: claims.fetch("sub"), status: "running")]
        else
          ["200 OK", JSON.generate(sandbox_id: claims.fetch("sub"), status: "running")]
        end
      end
    end

    @env.merge!(
      "BROKER_COMPARTMENT" => "acme",
      "BROKER_PROVISIONER_URL" => @provider.origin,
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_POLICY_REVISION" => @rev1,
      "BROKER_MAX_CPUS" => "4",
      "BROKER_MAX_MEMORY_MIB" => "2048",
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_SESSION_REQUEST_LIMIT" => "100",
      "BROKER_PI_MODEL" => "claude-opus-5-5"
    )
    configure

    Connection.delete_all
    McpToken.delete_all
    CatalogProposal.delete_all
  end

  teardown do
    @host_key_file&.close
    File.unlink(@host_key_file.path) if @host_key_file && File.exist?(@host_key_file.path)
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
  end

  test "SQLite triggers enforce append-only audit_entries and reject raw UPDATE and DELETE" do
    session_id = SecureRandom.hex(16)
    entry = AuditLog.record!(
      event_type: "request",
      session_id: session_id,
      actor: "dispatcher",
      capability: "session",
      action: "probe",
      outcome: "allowed",
      details: {ok: true}
    )
    assert entry.persisted?

    # ActiveRecord layer blocks update and destroy
    assert_raises(ActiveRecord::ReadOnlyRecord) { entry.update!(outcome: "refused") }
    assert_raises(ActiveRecord::ReadOnlyRecord) { entry.destroy! }

    # Raw SQL UPDATE is rejected by SQLite BEFORE UPDATE trigger
    update_err = assert_raises(ActiveRecord::StatementInvalid) do
      ActiveRecord::Base.connection.execute(
        "UPDATE audit_entries SET outcome = 'refused' WHERE sequence = #{entry.sequence}"
      )
    end
    assert_includes update_err.message, "audit_entries is append-only"

    # Raw SQL DELETE is rejected by SQLite BEFORE DELETE trigger
    delete_err = assert_raises(ActiveRecord::StatementInvalid) do
      ActiveRecord::Base.connection.execute(
        "DELETE FROM audit_entries WHERE sequence = #{entry.sequence}"
      )
    end
    assert_includes delete_err.message, "audit_entries is append-only"

    # Entry remains untouched and chain verifies cleanly
    assert_equal "allowed", AuditEntry.find(entry.id).outcome
    assert_equal true, AuditLog.verify_chain!.fetch(:valid)
  end

  test "hash chain verifies cleanly via API and detects tampering" do
    session_id = SecureRandom.hex(16)
    AuditLog.record!(event_type: "launch", session_id: session_id, actor: "dispatcher", capability: "harness", action: "create", outcome: "allowed")
    e2 = AuditLog.record!(event_type: "decision", session_id: session_id, actor: "gateway", capability: "mcp", action: "list_issues", outcome: "allowed")
    AuditLog.record!(event_type: "refusal", session_id: session_id, actor: "gateway", capability: "mcp", action: "delete_issue", outcome: "refused")

    get "/v1/audit/verify", headers: headers
    assert_response :ok
    assert_equal true, response.parsed_body.fetch("valid")
    assert_operator response.parsed_body.fetch("count"), :>=, 3
    assert_match(/\A[0-9a-f]{64}\z/, response.parsed_body.fetch("head_hash"))

    # Simulate out-of-band DB tampering inside a rolled-back transaction so triggers/DB stay intact
    tamper_result = nil
    ActiveRecord::Base.transaction do
      ActiveRecord::Base.connection.execute("DROP TRIGGER audit_entries_no_update")
      ActiveRecord::Base.connection.execute(
        "UPDATE audit_entries SET outcome = 'refused' WHERE sequence = #{e2.sequence}"
      )
      tamper_result = AuditLog.verify_chain!
      raise ActiveRecord::Rollback
    end

    assert_equal false, tamper_result.fetch(:valid)
    assert_equal e2.sequence, tamper_result.fetch(:broken_at_sequence)
    assert_equal "entry_hash_mismatch", tamper_result.fetch(:reason)

    # After rollback, chain and trigger are completely intact
    assert_equal true, AuditLog.verify_chain!.fetch(:valid)
    assert_raises(ActiveRecord::StatementInvalid) do
      ActiveRecord::Base.connection.execute(
        "UPDATE audit_entries SET outcome = 'refused' WHERE sequence = #{e2.sequence}"
      )
    end
  end

  test "audit log scrubs raw credentials before persistence and never leaks secrets" do
    session_id = SecureRandom.hex(16)
    fake_gh = "ghp_" + ("a" * 24)
    fake_sk = "sk-" + ("b" * 24)
    fake_bearer = "Bearer " + ("c" * 32)
    fake_pw = "super-secret-password-999"
    fake_pem = "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBg\n-----END PRIVATE KEY-----"

    AuditLog.record!(
      event_type: "request",
      session_id: session_id,
      actor: "gateway",
      capability: "mcp",
      action: "authorize",
      outcome: "allowed",
      details: {
        authorization: fake_bearer,
        api_key: fake_sk,
        nested: {
          password: fake_pw,
          token: fake_gh,
          note: "leaked #{fake_gh} and #{fake_sk} and #{fake_bearer}",
          pem_text: fake_pem
        },
        safe_field: "sentry/list_issues"
      }
    )

    get "/v1/audit?session_id=#{session_id}", headers: headers
    assert_response :ok
    raw_body = response.body
    [fake_gh, fake_sk, fake_pw, "c" * 32, "MIIBVQIBADANBg"].each do |secret|
      refute_includes raw_body, secret
    end

    entry = response.parsed_body.fetch("entries").last
    assert_equal "[REDACTED]", entry.dig("details", "authorization")
    assert_equal "[REDACTED]", entry.dig("details", "api_key")
    assert_equal "[REDACTED]", entry.dig("details", "nested", "password")
    assert_equal "[REDACTED]", entry.dig("details", "nested", "token")
    assert_equal "[REDACTED]", entry.dig("details", "nested", "pem_text")
    assert_includes entry.dig("details", "nested", "note"), "[REDACTED]"
    assert_equal "sentry/list_issues", entry.dig("details", "safe_field")
  end

  test "no session, gateway, or dispatcher can modify or delete audit log over HTTP" do
    session_id = SecureRandom.hex(16)
    conn = Connection.create!(
      name: "acme-sentry",
      compartment: "acme",
      kind: "static_token",
      service: "sentry",
      secret_value: "sentry-raw-secret-value",
      metadata_json: JSON.generate("upstream_url" => "https://sentry.example.com/mcp")
    )
    _mcp_record, session_mcp_token = McpToken.issue!(
      session_id: session_id,
      compartment: "acme",
      toolkit: "sentry",
      connection_name: conn.name,
      upstream_url: "https://sentry.example.com/mcp",
      allowed_tools: ["list_issues"],
      ttl_seconds: 300,
      max_ttl_seconds: 3600
    )

    # Gateway and session tokens cannot read audit log
    get "/v1/audit", headers: headers(@gateway_token)
    assert_error 401, "unauthorized"

    get "/v1/audit", headers: headers(session_mcp_token)
    assert_error 401, "unauthorized"

    # Neither dispatcher, gateway, nor session can POST/PUT/PATCH/DELETE audit entries
    [@env.fetch("BROKER_DISPATCHER_TOKEN"), @gateway_token, session_mcp_token].each do |tok|
      post "/v1/audit", params: JSON.generate(event_type: "fake"), headers: headers(tok)
      assert_error 403, "audit_log_immutable"

      put "/v1/audit/1", params: JSON.generate(outcome: "allowed"), headers: headers(tok)
      assert_error 403, "audit_log_immutable"

      patch "/v1/audit/1", params: JSON.generate(outcome: "allowed"), headers: headers(tok)
      assert_error 403, "audit_log_immutable"

      delete "/v1/audit/1", headers: headers(tok)
      assert_error 403, "audit_log_immutable"
    end

    # Refusal attempts themselves are logged and chain remains valid
    get "/v1/audit?capability=audit&outcome=refused", headers: headers
    assert_response :ok
    assert_operator response.parsed_body.fetch("count"), :>=, 14

    get "/v1/audit/verify", headers: headers
    assert_response :ok
    assert_equal true, response.parsed_body.fetch("valid")
  end

  test "broker records requests, refusals, access requests, and approvals attributed to session_id" do
    session_id = SecureRandom.hex(16)
    conn = Connection.create!(
      name: "acme-sentry",
      compartment: "acme",
      kind: "static_token",
      service: "sentry",
      secret_value: "sentry-top-secret-token-value",
      metadata_json: JSON.generate("upstream_url" => "https://sentry.example.com/mcp")
    )

    # 1. Launch harness at rev1
    launch_harness!(session_id: session_id, policy_revision: @rev1)
    assert_response :ok

    # 2. Issue and authorize MCP token (allowed + refused)
    post "/v1/mcp/tokens", params: JSON.generate(
      session_id: session_id,
      compartment: "acme",
      toolkit: "sentry",
      connection_name: conn.name,
      upstream_url: "https://sentry.example.com/mcp",
      allowed_tools: ["list_issues"],
      forbidden_tools: ["delete_issue"]
    ), headers: headers
    assert_response :created
    raw_mcp_token = response.parsed_body.fetch("token")

    post "/v1/mcp/authorize", params: JSON.generate(
      mcp_token: raw_mcp_token,
      toolkit: "sentry",
      method: "tools/call",
      tool_name: "list_issues"
    ), headers: headers(@gateway_token)
    assert_response :ok

    post "/v1/mcp/authorize", params: JSON.generate(
      mcp_token: raw_mcp_token,
      toolkit: "sentry",
      method: "tools/call",
      tool_name: "delete_issue"
    ), headers: headers(@gateway_token)
    assert_error 403, "tool_forbidden"

    # 3. Policy evaluation decision attributed to session_id
    post "/v1/policies/evaluate", params: JSON.generate(
      session_id: session_id,
      use: {capability: "mcp", toolkit: "sentry", tool: "resolve_issue"}
    ), headers: headers
    assert_response :ok
    assert_equal "requestable", response.parsed_body.fetch("classification")

    # 4. Spend approval attributed to session_id
    post "/v1/sessions/#{session_id}/approvals/spend", params: JSON.generate(
      approval_id: "appr-audit-1",
      metadata: {tool: "resolve_issue"}
    ), headers: headers
    assert_response :ok

    # 5. Revoke session
    post "/v1/sessions/#{session_id}/revoke", headers: headers
    assert_response :ok

    # Verify all events are recorded for session_id and raw secrets never appear
    get "/v1/audit?session_id=#{session_id}", headers: headers
    assert_response :ok
    refute_includes response.body, raw_mcp_token
    refute_includes response.body, "sentry-top-secret-token-value"

    entries = response.parsed_body.fetch("entries")
    event_types = entries.map { |e| e.fetch("event_type") }
    assert_includes event_types, "launch"
    assert_includes event_types, "request"
    assert_includes event_types, "decision"
    assert_includes event_types, "refusal"
    assert_includes event_types, "approval"
    assert_includes event_types, "revoke"
    assert entries.all? { |e| e.fetch("session_id") == session_id }

    get "/v1/audit/verify", headers: headers
    assert_response :ok
    assert_equal true, response.parsed_body.fetch("valid")
  end

  test "pins policy revision to session across wake and identity replacement, preserves spent approvals and reservations, narrows sandbox grants, and applies catalog edits to new launches only" do
    session_a = SecureRandom.hex(16)
    session_b = SecureRandom.hex(16)

    Connection.create!(
      name: "acme-sentry",
      compartment: "acme",
      kind: "static_token",
      service: "sentry",
      secret_value: "sentry-secret-for-pinning",
      metadata_json: JSON.generate("upstream_url" => "https://sentry.example.com/mcp")
    )

    # 1. Launch session A at rev1
    launch_harness!(session_id: session_a, policy_revision: @rev1, lease_seconds: 30)
    assert_response :ok
    first_harness_id = response.parsed_body.fetch("harness_id")

    get "/v1/sessions/#{session_a}/policy", headers: headers
    assert_response :ok
    policy_a = response.parsed_body
    assert_equal @rev1, policy_a.fetch("policy_revision")
    assert_equal "github", policy_a.fetch("template_name")
    assert_equal ["list_issues"], policy_a.dig("granted_scope", "mcp", "sentry")
    # Sandbox grants contain ONLY template sandbox grants (never requestable!)
    assert_equal 2, policy_a.dig("sandbox_grants", "sandbox", "granted", "max_cpus")
    assert_nil policy_a.dig("sandbox_grants", "sandbox", "requestable")
    assert_equal({"sandbox" => true, "connection" => "acme-gh", "repositories" => ["acme/web"]},
      policy_a.dig("sandbox_grants", "env", "GH_TOKEN"))
    assert_nil policy_a.dig("sandbox_grants", "mcp") # sentry is not marked sandbox: true

    # 2. Record spent approval and reservations on session A
    post "/v1/sessions/#{session_a}/approvals/spend", params: JSON.generate(
      approval_id: "appr-one-shot-1",
      metadata: {capability: "mcp", tool: "resolve_issue"}
    ), headers: headers
    assert_response :ok

    post "/v1/sessions/#{session_a}/reservations", params: JSON.generate(
      reservations: {cpu: 1, memory_mib: 512}
    ), headers: headers
    assert_response :ok

    # 3. Advance broker catalog to rev2 (widened grants: sentry adds resolve_issue & delete_issue, max_cpus: 4, network: unrestricted)
    post "/v1/admin/catalog/reload", params: JSON.generate(policy_revision: @rev2), headers: headers
    assert_response :ok
    assert_equal @rev2, response.parsed_body.fetch("policy_revision")

    # 4. Waking session A does NOT refresh policy, restore spent approvals, or reset reservations
    post "/v1/sessions/#{session_a}/wake", params: JSON.generate(
      sandbox_grants: {
        sandbox: {granted: {max_cpus: 1, network: {mode: "none"}}}
      }
    ), headers: headers
    assert_response :ok
    wake_body = response.parsed_body
    assert_equal @rev1, wake_body.fetch("policy_revision")
    assert_equal ["list_issues"], wake_body.dig("granted_scope", "mcp", "sentry")
    assert_equal 1, wake_body.dig("sandbox_grants", "sandbox", "granted", "max_cpus")
    assert_equal({"mode" => "none"}, wake_body.dig("sandbox_grants", "sandbox", "granted", "network"))
    assert_equal ["appr-one-shot-1"], wake_body.fetch("spent_approvals").map { |a| a.fetch("id") }
    assert_equal({"cpu" => 1, "memory_mib" => 512}, wake_body.fetch("reservations"))

    # Attempting to re-spend the already-spent approval after wake is refused
    post "/v1/sessions/#{session_a}/approvals/spend", params: JSON.generate(approval_id: "appr-one-shot-1"), headers: headers
    assert_error 409, "approval_already_spent"

    # Attempting to widen sandbox grants on wake (even to values allowed in rev2!) is refused
    post "/v1/sessions/#{session_a}/wake", params: JSON.generate(
      sandbox_grants: {
        sandbox: {granted: {max_cpus: 4, network: "public"}}
      }
    ), headers: headers
    assert_response 403
    assert_equal "sandbox_grant_escalation", response.parsed_body.fetch("error")

    # 5. Replacing session A identity does NOT refresh policy, restore spent approvals, or reset reservations
    post "/v1/sessions/#{session_a}/replace", headers: headers
    assert_response :ok
    replace_body = response.parsed_body
    assert_equal @rev1, replace_body.fetch("policy_revision")
    assert_equal ["list_issues"], replace_body.dig("granted_scope", "mcp", "sentry")
    assert_equal ["appr-one-shot-1"], replace_body.fetch("spent_approvals").map { |a| a.fetch("id") }
    assert_equal({"cpu" => 1, "memory_mib" => 512}, replace_body.fetch("reservations"))
    # Reissued MCP token for sentry still only allows rev1's ["list_issues"], NOT rev2's widened tools
    reissued_mcp = McpToken.active.find_by!(session_id: session_a, toolkit: "sentry")
    assert_equal ["list_issues"], reissued_mcp.allowed_tools

    # 6. Child sandbox for session A inherits pinned rev1 and enforces narrowed sandbox grants
    post "/v1/sandboxes/child", params: JSON.generate(
      session_id: session_a,
      compartment: "acme",
      cpus: 1,
      memory_mib: 512,
      sandbox_grants: {sandbox: {granted: {max_cpus: 1}}}
    ), headers: headers
    assert_response :created
    assert_equal @rev1, response.parsed_body.fetch("policy_revision")

    # Widening child sandbox grants beyond pinned rev1 is refused
    post "/v1/sandboxes/child", params: JSON.generate(
      session_id: session_a,
      compartment: "acme",
      cpus: 1,
      memory_mib: 512,
      sandbox_grants: {sandbox: {granted: {max_cpus: 4}}}
    ), headers: headers
    assert_error 403, "sandbox_grant_escalation"

    # 7. Resuming session A's harness lease after suspension still uses pinned rev1 (even though catalog is at rev2)
    HarnessLease.find_by!(harness_id: first_harness_id).update!(status: "suspended")
    launch_harness!(session_id: session_a, policy_revision: @rev2, resume_from: first_harness_id)
    assert_error 403, "launch_not_authorized"

    launch_harness!(session_id: session_a, policy_revision: @rev1, resume_from: first_harness_id)
    assert_response :ok

    # 8. Catalog edit affects NEW launches only: session B cannot launch at superseded rev1, and launches at rev2 with widened grants
    launch_harness!(session_id: session_b, policy_revision: @rev1)
    assert_error 409, "catalog_revision_superseded"

    launch_harness!(session_id: session_b, policy_revision: @rev2)
    assert_response :ok

    get "/v1/sessions/#{session_b}/policy", headers: headers
    assert_response :ok
    policy_b = response.parsed_body
    assert_equal @rev2, policy_b.fetch("policy_revision")
    assert_equal %w[list_issues resolve_issue delete_issue], policy_b.dig("granted_scope", "mcp", "sentry")
    assert_equal 4, policy_b.dig("sandbox_grants", "sandbox", "granted", "max_cpus")
  end

  private

  def launch_harness!(session_id:, policy_revision:, resume_from: nil, lease_seconds: 300)
    now = Time.now.to_i
    claims = {
      "aud" => "lab-broker",
      "jti" => SecureRandom.hex(16),
      "session_id" => session_id,
      "project" => "acme/web",
      "compartment" => "acme",
      "repository" => "acme/web",
      "policy_revision" => policy_revision,
      "harness" => "pi",
      "interface" => "rpc",
      "model_id" => "claude-opus-5-5",
      "lease_seconds" => lease_seconds,
      "sandbox_id" => nil,
      "resume_from" => resume_from,
      "iat" => now,
      "exp" => now + 120
    }
    token = CompactJws.sign(claims, @operator, type: "ap-host+jwt")
    post "/v1/harnesses", params: JSON.generate(launch: token), headers: headers
  end

  def init_two_revision_catalog(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "routes.yml"), <<~YAML)
      claude-code:
        provider: claude-code
        inference_policies: [usa-no-train, unrestricted]
        allowed_harnesses: [pi, claude]
    YAML
    File.write(File.join(dir, "models.yml"), <<~YAML)
      models:
        - id: claude-opus-5-5
          route: claude-code
          harnesses: [pi, claude]
    YAML
    File.write(File.join(dir, "templates/github.yml"), <<~YAML)
      name: github
      scope: reusable
      inference_policy: unrestricted
      harness: pi
      model: claude-opus-5-5
      model_set: [claude-opus-5-5]
      model_route: claude-code
      grants:
        sandbox:
          granted:
            max_cpus: 2
            max_memory_mib: 1024
            max_concurrent: 2
            network: [github.com]
          requestable:
            max_cpus: 4
            max_memory_mib: 2048
        env:
          GH_TOKEN:
            sandbox: true
            connection: acme-gh
            repositories: [acme/web]
        mcp:
          sentry:
            connection: acme-sentry
            granted: [list_issues]
            requestable: [resolve_issue]
    YAML
    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: github
      projects:
        - name: acme/web
          compartment: acme
          inference_policy: usa-no-train
          repositories:
            - url: https://github.com/acme/web.git
          default_template: github
    YAML

    git(dir, "init", "-b", "main")
    git(dir, "config", "user.name", "Test")
    git(dir, "config", "user.email", "test@example.com")
    git(dir, "add", ".")
    git(dir, "commit", "-m", "rev1")
    rev1 = git(dir, "rev-parse", "HEAD").strip

    # Commit rev2 with widened template grants
    File.write(File.join(dir, "templates/github.yml"), <<~YAML)
      name: github
      scope: reusable
      inference_policy: unrestricted
      harness: pi
      model: claude-opus-5-5
      model_set: [claude-opus-5-5]
      model_route: claude-code
      grants:
        sandbox:
          granted:
            max_cpus: 4
            max_memory_mib: 2048
            max_concurrent: 4
            network: public
        env:
          GH_TOKEN:
            sandbox: true
            connection: acme-gh
            repositories: [acme/web]
        mcp:
          sentry:
            connection: acme-sentry
            granted: [list_issues, resolve_issue, delete_issue]
    YAML
    git(dir, "add", ".")
    git(dir, "commit", "-m", "rev2")
    rev2 = git(dir, "rev-parse", "HEAD").strip

    [rev1, rev2]
  end

  def git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end
end
