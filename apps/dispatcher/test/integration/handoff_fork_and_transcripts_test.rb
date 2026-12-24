require "test_helper"
require "fileutils"

class HandoffForkAndTranscriptsTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  SOURCE_SESSION_ID = "a1" * 16
  OTHER_OWNER_SESSION_ID = "f2" * 16
  SOURCE_HARNESS_ID = "b1" * 16
  SOURCE_SANDBOX_ID = "c1" * 16
  SOURCE_SANDBOX_ENDPOINT_ID = "sbx-ep-preserved-01".freeze

  setup do
    cleanup_records!
  end

  teardown do
    cleanup_records!
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
  end

  test "encrypts durable transcripts with AES-256-GCM at rest, serves owner-scoped reads, and refuses other owners" do
    with_broker do
      placement = create_running_session(
        session_id: SOURCE_SESSION_ID,
        harness_id: SOURCE_HARNESS_ID,
        operation_id: "1" * 32,
        harness: "claude",
        sandbox_id: SOURCE_SANDBOX_ID,
        sandbox_endpoint_id: SOURCE_SANDBOX_ENDPOINT_ID
      )

      canary_prompt = "canary-confidential-prompt-88412"
      canary_reply = "canary-confidential-assistant-reply-99301"

      post "/v1/sessions/#{SOURCE_SESSION_ID}/invocations",
        params: {prompt: canary_prompt},
        headers: AUTH,
        as: :json
      assert_response :created
      invocation_id = response.parsed_body.fetch("invocation_id")

      SessionTranscript.append!(
        placement: placement,
        role: "assistant",
        content: canary_reply,
        invocation_id: invocation_id,
        harness: "claude"
      )

      raw_rows = ActiveRecord::Base.connection.select_all(
        "SELECT * FROM session_transcripts WHERE session_id = '#{SOURCE_SESSION_ID}'"
      ).to_a
      assert_equal 2, raw_rows.size
      raw_rows.each do |row|
        refute_includes row.fetch("ciphertext"), canary_prompt
        refute_includes row.fetch("ciphertext"), canary_reply
        refute_includes row.values.map(&:to_s).join(" "), canary_prompt
        refute_includes row.values.map(&:to_s).join(" "), canary_reply
        assert_equal 16, row.fetch("key_fingerprint").length
      end

      tampered = raw_rows.first.fetch("ciphertext").dup
      tampered[-2] = (tampered[-2] == "A" ? "B" : "A")
      assert_raises(TranscriptCipher::DecryptionError) { TranscriptCipher.decrypt(tampered) }

      record = SessionTranscript.where(session_id: SOURCE_SESSION_ID).first
      assert_raises(ActiveRecord::ReadOnlyRecord) { record.update!(role: "system") }
      assert_raises(ActiveRecord::ReadOnlyRecord) { record.destroy! }

      get "/v1/sessions/#{SOURCE_SESSION_ID}/transcript"
      assert_response :unauthorized

      get "/v1/sessions/#{SOURCE_SESSION_ID}/transcript", headers: AUTH
      assert_response :ok
      body = response.parsed_body
      assert_equal SOURCE_SESSION_ID, body["session_id"]
      assert_equal [1, 2], body["entries"].map { |e| e["sequence"] }
      assert_equal %w[user assistant], body["entries"].map { |e| e["role"] }
      assert_equal [canary_prompt, canary_reply], body["entries"].map { |e| e["content"] }
      assert_equal %w[claude claude], body["entries"].map { |e| e["harness"] }
      assert_equal [invocation_id, invocation_id], body["entries"].map { |e| e["invocation_id"] }

      other_placement = create_running_session(
        owner: "other-operator",
        session_id: OTHER_OWNER_SESSION_ID,
        harness_id: "d9" * 16,
        operation_id: "9" * 32,
        harness: "claude"
      )
      SessionTranscript.append!(
        placement: other_placement,
        role: "user",
        content: "other-owner-secret-data"
      )

      get "/v1/sessions/#{OTHER_OWNER_SESSION_ID}/transcript", headers: AUTH
      assert_response :not_found
      assert_equal({"error" => "unknown_session"}, response.parsed_body)
    end
  end

  test "hands off a session across harnesses in place while rotating harness_id, preserving sandbox endpoint and transcript, and rejecting disallowed harnesses" do
    with_broker do
      @catalog_dir = Dir.mktmpdir("ap-disp-handoff-catalog-")
      write_catalog(@catalog_dir, allowed_harnesses: %w[claude codex])
      configure(
        @broker_url,
        "DISPATCHER_CATALOG_PATH" => @catalog_dir,
        "DISPATCHER_POLICY_REVISION" => "rev-1"
      )

      placement = create_running_session(
        session_id: SOURCE_SESSION_ID,
        harness_id: SOURCE_HARNESS_ID,
        operation_id: "2" * 32,
        harness: "claude",
        model_id: "anthropic/claude-opus-4-6",
        policy_revision: "rev-1",
        sandbox_id: SOURCE_SANDBOX_ID,
        sandbox_endpoint_id: SOURCE_SANDBOX_ENDPOINT_ID
      )

      SessionTranscript.append!(placement: placement, role: "user", content: "Initial claude prompt")
      SessionTranscript.append!(placement: placement, role: "assistant", content: "Initial claude reply")

      post "/v1/sessions/#{SOURCE_SESSION_ID}/handoff",
        params: {target_harness: "not-a-harness"},
        headers: AUTH,
        as: :json
      assert_response :unprocessable_entity
      assert_equal "invalid_harness", response.parsed_body["error"]

      post "/v1/sessions/#{SOURCE_SESSION_ID}/handoff",
        params: {target_harness: "agy"},
        headers: AUTH,
        as: :json
      assert_response :unprocessable_entity
      assert_equal "harness_not_in_template", response.parsed_body["error"]

      reply 200, {"status" => "revoked"}
      post "/v1/sessions/#{SOURCE_SESSION_ID}/handoff",
        params: {target_harness: "codex", model: "openai/gpt-5.4"},
        headers: AUTH,
        as: :json
      assert_response :ok

      handoff = response.parsed_body
      assert_equal SOURCE_SESSION_ID, handoff["session_id"]
      assert_equal "codex", handoff["harness"]
      assert_equal "claude", handoff["previous_harness"]
      refute_equal SOURCE_HARNESS_ID, handoff["harness_id"]
      assert_match(/\A[0-9a-f]{32}\z/, handoff["harness_id"])
      assert_equal SOURCE_SANDBOX_ENDPOINT_ID, handoff["sandbox_endpoint_id"]
      assert_equal 3, handoff["transcript_entries"]

      previous = HostedPlacement.find(placement.id)
      assert_equal "exited", previous.status

      latest = HostedPlacement.where(session_id: SOURCE_SESSION_ID).order(:id).last
      assert_equal handoff["harness_id"], latest.harness_id
      assert_equal "codex", latest.harness
      assert_equal "claude", latest.handed_off_from_harness
      assert_equal SOURCE_SANDBOX_ID, latest.sandbox_id
      assert_equal SOURCE_SANDBOX_ENDPOINT_ID, latest.sandbox_endpoint_id
      assert_equal "running", latest.status

      get "/v1/sessions/#{SOURCE_SESSION_ID}/events", headers: AUTH.merge("Accept" => "application/json")
      assert_response :ok
      handoff_event = response.parsed_body["events"].find { |e| e["type"] == "state_change" && e.dig("payload", "state") == "handed_off" }
      assert_not_nil handoff_event
      assert_equal "claude", handoff_event.dig("payload", "from_harness")
      assert_equal "codex", handoff_event.dig("payload", "to_harness")
      assert_equal latest.harness_id, handoff_event.dig("payload", "harness_id")

      get "/v1/sessions/#{SOURCE_SESSION_ID}/transcript", headers: AUTH
      assert_response :ok
      entries = response.parsed_body["entries"]
      assert_equal %w[user assistant system], entries.map { |e| e["role"] }
      assert_equal "Initial claude prompt", entries[0]["content"]
      assert_equal "Initial claude reply", entries[1]["content"]
      assert_includes entries[2]["content"], "claude"
      assert_includes entries[2]["content"], "codex"
    end
  end

  test "hands off a hosted on-demand workspace session with signed launch token, launching new harness in broker while preserving workspace" do
    with_broker do
      @catalog_dir = Dir.mktmpdir("ap-disp-handoff-hosted-catalog-")
      write_catalog(@catalog_dir, allowed_harnesses: %w[claude codex])
      configure(
        @broker_url,
        "DISPATCHER_CATALOG_PATH" => @catalog_dir,
        "DISPATCHER_POLICY_REVISION" => "rev-1"
      )

      placement = HostedPlacement.create!(
        owner: "operator",
        broker_id: "test-broker",
        operation_id: "4" * 32,
        launch_digest: "0" * 64,
        project: "test-project",
        compartment: "test-compartment",
        policy_revision: "rev-1",
        repository: "owner/repo",
        template_name: "default",
        session_id: SOURCE_SESSION_ID,
        harness: "claude",
        interface: "stream-json",
        model_id: "anthropic/claude-opus-4-6",
        sandbox_id: nil,
        workspace_seconds: 3600,
        harness_id: SOURCE_HARNESS_ID,
        status: "running"
      )

      SandboxOperation.create!(
        owner: "operator",
        broker_id: "test-broker",
        operation_id: "5" * 32,
        launch_digest: "1" * 64,
        project: "test-project",
        compartment: "test-compartment",
        policy_revision: "rev-1",
        repository: "owner/repo",
        session_id: SOURCE_SESSION_ID,
        sandbox_id: SOURCE_SANDBOX_ID,
        status: "running"
      )

      now = Time.now.to_i
      launch_token = sign({
        "aud" => "test-broker",
        "compartment" => "test-compartment",
        "exp" => now + 300,
        "handoff" => true,
        "harness" => "codex",
        "iat" => now,
        "interface" => "rpc",
        "jti" => "6" * 32,
        "lease_seconds" => 3600,
        "model_id" => "openai/gpt-5.4",
        "policy_revision" => "rev-1",
        "project" => "test-project",
        "repository" => "owner/repo",
        "resume_from" => SOURCE_HARNESS_ID,
        "sandbox_id" => nil,
        "session_id" => SOURCE_SESSION_ID,
        "template" => "default",
        "workspace_seconds" => 3600
      }, header: {alg: "EdDSA", typ: "ap-host+jwt"})

      broker_harness_id = "e2" * 16
      reply 200, {"status" => "revoked"}
      reply 200, {"harness_id" => broker_harness_id, "status" => "running"}

      post "/v1/sessions/#{SOURCE_SESSION_ID}/handoff",
        params: {target_harness: "codex", model: "openai/gpt-5.4", launch: launch_token},
        headers: AUTH,
        as: :json
      assert_response :ok

      handoff = response.parsed_body
      assert_equal SOURCE_SESSION_ID, handoff["session_id"]
      assert_equal "codex", handoff["harness"]
      assert_equal broker_harness_id, handoff["harness_id"]
      assert_equal SOURCE_SANDBOX_ID, handoff["sandbox_id"]
      assert_equal "running", handoff["status"]

      broker_reqs = []
      broker_reqs << @broker_requests.pop(true) until @broker_requests.empty?
      assert_equal [["POST", "/v1/sessions/#{SOURCE_SESSION_ID}/revoke"], ["POST", "/v1/harnesses"]],
        broker_reqs.map { |r| r.first(2) }
      assert_equal({"launch" => launch_token}, JSON.parse(broker_reqs.last[3]))

      latest = HostedPlacement.where(session_id: SOURCE_SESSION_ID).order(:id).last
      assert_equal broker_harness_id, latest.harness_id
      assert_equal "codex", latest.harness
      assert_equal "claude", latest.handed_off_from_harness
      assert_nil latest.sandbox_id
      assert_equal 3600, latest.workspace_seconds
      assert_equal SOURCE_SANDBOX_ID, latest.effective_sandbox_id
      assert latest.workspace_demand_allowed?(latest.slice(*HostedPlacement::SCOPE_FIELDS))
      assert_equal "exited", placement.reload.status
    end
  end

  test "forks a session into a fresh isolated session with nil sandbox_endpoint_id and re-encrypted seeded transcript" do
    with_broker do
      source = create_running_session(
        session_id: SOURCE_SESSION_ID,
        harness_id: SOURCE_HARNESS_ID,
        operation_id: "3" * 32,
        harness: "claude",
        sandbox_id: SOURCE_SANDBOX_ID,
        sandbox_endpoint_id: SOURCE_SANDBOX_ENDPOINT_ID
      )

      canary = "fork-context-secret-55102"
      post "/v1/sessions/#{SOURCE_SESSION_ID}/invocations",
        params: {prompt: canary},
        headers: AUTH,
        as: :json
      assert_response :created
      SessionTranscript.append!(placement: source, role: "assistant", content: "Explored options A and B")

      post "/v1/sessions/#{SOURCE_SESSION_ID}/fork",
        params: {harness: "pi"},
        headers: AUTH,
        as: :json
      assert_response :created

      forked_body = response.parsed_body
      forked_session_id = forked_body["session_id"]
      refute_equal SOURCE_SESSION_ID, forked_session_id
      assert_match(/\A[0-9a-f]{32}\z/, forked_session_id)
      assert_equal SOURCE_SESSION_ID, forked_body["forked_from_session_id"]
      assert_equal "pi", forked_body["harness"]
      refute_equal SOURCE_HARNESS_ID, forked_body["harness_id"]
      assert_nil forked_body["sandbox_endpoint_id"]
      assert_equal 2, forked_body["seeded_entries"]

      forked = HostedPlacement.find_by!(session_id: forked_session_id)
      assert_equal source.compartment, forked.compartment
      assert_equal source.project, forked.project
      assert_equal SOURCE_SESSION_ID, forked.forked_from_session_id
      assert_nil forked.sandbox_id
      assert_nil forked.sandbox_endpoint_id
      assert_equal 0, SessionInvocation.where(session_id: forked_session_id).count

      source_ciphers = ActiveRecord::Base.connection.select_values(
        "SELECT ciphertext FROM session_transcripts WHERE session_id = '#{SOURCE_SESSION_ID}' ORDER BY sequence"
      )
      forked_ciphers = ActiveRecord::Base.connection.select_values(
        "SELECT ciphertext FROM session_transcripts WHERE session_id = '#{forked_session_id}' ORDER BY sequence"
      )
      assert_equal 2, forked_ciphers.size
      refute_equal source_ciphers, forked_ciphers
      forked_ciphers.each { |c| refute_includes c, canary }

      get "/v1/sessions/#{forked_session_id}/transcript", headers: AUTH
      assert_response :ok
      assert_equal [canary, "Explored options A and B"], response.parsed_body["entries"].map { |e| e["content"] }

      SessionTranscript.append!(placement: forked, role: "user", content: "Take branch B")
      assert_equal 2, SessionTranscript.where(session_id: SOURCE_SESSION_ID).count
      assert_equal 3, SessionTranscript.where(session_id: forked_session_id).count
    end
  end

  test "forks a session with a signed launch token by launching a real Broker harness (SWARM5-007)" do
    with_broker do
      source = create_running_session(
        session_id: SOURCE_SESSION_ID,
        harness_id: SOURCE_HARNESS_ID,
        operation_id: "4" * 32,
        harness: "pi",
        model_id: "anthropic/claude-haiku-5-5"
      )
      SessionTranscript.append!(placement: source, role: "user", content: "Parent question")

      forked_session_id = "f" * 32
      forked_harness_id = "e" * 32
      now = Time.now.to_i
      claims = launch_claims(now).except("command", "cpus", "memory_mib").merge(
        "session_id" => forked_session_id,
        "harness" => "pi",
        "interface" => "rpc",
        "model_id" => "anthropic/claude-haiku-5-5",
        "resume_from" => nil,
        "sandbox_id" => nil
      )
      launch_token = sign(claims, header: {alg: "EdDSA", typ: "ap-host+jwt"})
      reply 200, {"harness_id" => forked_harness_id, "status" => "running"}

      post "/v1/sessions/#{SOURCE_SESSION_ID}/fork",
        params: {harness: "pi", model: "anthropic/claude-haiku-5-5", launch: launch_token},
        headers: AUTH,
        as: :json
      assert_response :created

      body = response.parsed_body
      assert_equal forked_session_id, body["session_id"]
      assert_equal forked_harness_id, body["harness_id"]
      assert_equal "anthropic/claude-haiku-5-5", body["model_id"]
      assert_equal SOURCE_SESSION_ID, body["forked_from_session_id"]
      assert_equal 1, body["seeded_entries"]
    end
  end

  private

  def cleanup_records!
    [
      SessionTranscript,
      TranscriptEntry,
      SessionEvent,
      SessionInvocation,
      SessionState,
      SessionUsage,
      HostedPlacement,
      SandboxOperation
    ].each(&:delete_all)
  end

  def create_running_session(
    session_id:,
    harness_id:,
    operation_id:,
    owner: "operator",
    harness: "claude",
    model_id: "anthropic/claude-opus-4-6",
    policy_revision: "test-revision",
    sandbox_id: nil,
    sandbox_endpoint_id: nil
  )
    HostedPlacement.create!(
      owner: owner,
      broker_id: "test-broker",
      operation_id: operation_id,
      launch_digest: "0" * 64,
      project: "test-project",
      compartment: "test-compartment",
      policy_revision: policy_revision,
      repository: "owner/repo",
      session_id: session_id,
      harness: harness,
      interface: "stream-json",
      model_id: model_id,
      sandbox_id: sandbox_id,
      sandbox_endpoint_id: sandbox_endpoint_id,
      harness_id: harness_id,
      status: "running"
    )
  end

  def write_catalog(dir, allowed_harnesses:)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "routes.yml"), <<~YAML)
      anthropic_api:
        provider: anthropic
        billing: api
        priority: 10
        inference_policies: [unrestricted]
        allowed_harnesses: [claude, pi]
      openai_api:
        provider: openai
        billing: api
        priority: 10
        inference_policies: [unrestricted]
        allowed_harnesses: [codex, pi]
    YAML

    File.write(File.join(dir, "models.yml"), <<~YAML)
      models:
        - id: anthropic/claude-opus-4-6
          route: anthropic_api
          harnesses: [claude, pi]
        - id: openai/gpt-5.4
          route: openai_api
          harnesses: [codex, pi]
    YAML

    File.write(File.join(dir, "templates", "default.yml"), <<~YAML)
      name: default
      scope: reusable
      harnesses: [#{allowed_harnesses.join(", ")}]
      inference:
        policy: unrestricted
        default: anthropic/claude-opus-4-6
        models:
          - anthropic/claude-opus-4-6
          - openai/gpt-5.4
    YAML

    File.write(File.join(dir, "projects.yml"), <<~YAML)
      projects:
        - name: test-project
          compartment: test-compartment
          default_template: default
          repositories:
            - owner/repo
    YAML
  end
end
