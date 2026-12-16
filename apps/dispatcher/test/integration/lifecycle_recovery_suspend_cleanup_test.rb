require "test_helper"
require "fileutils"
require "socket"

class LifecycleRecoverySuspendCleanupTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  BROKER_ID = "test-broker".freeze
  PROJECT = "test-project".freeze
  COMPARTMENT = "test-compartment".freeze
  REPOSITORY = "owner/repo".freeze
  POLICY_REVISION = "test-revision".freeze
  SESSION_ID = "a8" * 16
  OTHER_SESSION_ID = "f8" * 16
  HARNESS_ID = "b8" * 16
  SANDBOX_ID = "c8" * 16
  SANDBOX_ENDPOINT_ID = "sbx-ep-orig-88".freeze

  ENV_KEYS = %w[
    SANDBOX_IDLE_SUSPEND_SECONDS
    HARNESS_IDLE_SUSPEND_SECONDS
    DISPATCHER_PROVISIONER_URL
    DISPATCHER_PROVISIONER_TOKEN
  ].freeze

  setup do
    @prev_env = ENV_KEYS.each_with_object({}) { |k, acc| acc[k] = ENV[k] }
    ENV_KEYS.each { |k| ENV.delete(k) }
    cleanup_records!
  end

  teardown do
    cleanup_records!
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
    @prev_env.each do |k, v|
      v.nil? ? ENV.delete(k) : ENV[k] = v
    end
  end

  # 1. LIFECYCLE-STARTUP-FAILURE-CLEANUP
  test "startup failure with eager sandbox closes opened identities and releases acquired sandbox resources" do
    with_mock_provisioner do |prov_requests|
      with_broker do
        # First create an eager workspace sandbox for SESSION_ID
        workspace = launch_claims.except("command").merge("workspace" => {"session_id" => SESSION_ID, "resume_from" => nil})
        reply 200, {"sandbox_id" => SANDBOX_ID, "status" => "running"}
        post "/v1/sandboxes", params: {launch: sign(workspace)}, headers: AUTH, as: :json
        assert_response :ok
        @broker_requests.pop(true)

        # Now attempt hosted harness launch referencing the eager sandbox, and fail harness placement
        hosted = launch_claims.except("command", "cpus", "memory_mib").merge(
          "session_id" => SESSION_ID,
          "harness" => "claude",
          "interface" => "stream-json",
          "model_id" => "claude-test",
          "resume_from" => nil,
          "sandbox_id" => SANDBOX_ID
        )
        token = sign(hosted, header: {alg: "EdDSA", typ: "ap-host+jwt"})

        # Broker rejects harness placement -> triggers rollback: revoke_session + revoke_sandbox_identity
        reply 502, {"error" => "provisioner_unconfirmed"}
        reply 200, {"session_id" => SESSION_ID, "status" => "revoked", "cancelled_sandbox_ids" => [SANDBOX_ID]}
        reply 200, {"sandbox_id" => SANDBOX_ID, "revoked" => 1}

        post "/v1/sessions", params: {launch: token}, headers: AUTH, as: :json
        assert_response :bad_gateway
        assert_equal({"error" => "provisioner_unconfirmed"}, response.parsed_body)

        # Verify broker received launch, session identity close, and sandbox identity close
        req1 = @broker_requests.pop(true)
        req2 = @broker_requests.pop(true)
        req3 = @broker_requests.pop(true)
        assert_equal ["POST", "/v1/harnesses"], req1.first(2)
        assert_equal ["POST", "/v1/sessions/#{SESSION_ID}/revoke"], req2.first(2)
        assert_equal ["POST", "/v1/stand_ins/#{SANDBOX_ID}/revoke"], req3.first(2)

        # Verify Dispatcher did not bypass Broker to post directly to Provisioner
        assert_empty prov_requests

        # Verify local state reflects released sandbox and closed identities
        assert_equal "archived", SandboxOperation.find_by!(sandbox_id: SANDBOX_ID).status
        placement = HostedPlacement.find_by!(session_id: SESSION_ID)
        assert_equal "released", placement.sandbox_state
        assert_equal "failed", placement.harness_state
        assert placement.identity_closed_at.present?
        assert placement.sandbox_identity_closed_at.present?
      end
    end
  end

  # 2. LIFECYCLE-ENCRYPTED-TRANSCRIPT-SAVE
  test "saves encrypted transcript at rest outside harness host after every invocation completion, failure, and cancellation" do
    with_broker do
      create_running_session

      canary_prompt = "prompt-secret-alpha-7001"
      canary_answer = "assistant-secret-beta-7002"

      # Invocation 1: completes with assistant output
      post "/v1/sessions/#{SESSION_ID}/invocations", params: {prompt: canary_prompt}, headers: AUTH, as: :json
      assert_response :created
      inv1_id = response.parsed_body.fetch("invocation_id")

      post "/v1/sessions/#{SESSION_ID}/events",
        params: {type: "invocation_complete", invocation_id: inv1_id, payload: {status: "finished", content: canary_answer}},
        headers: AUTH,
        as: :json
      assert_response :created

      # Invocation 2: fails
      post "/v1/sessions/#{SESSION_ID}/invocations", params: {prompt: "second prompt"}, headers: AUTH, as: :json
      assert_response :created
      inv2_id = response.parsed_body.fetch("invocation_id")

      post "/v1/sessions/#{SESSION_ID}/events",
        params: {type: "invocation_complete", invocation_id: inv2_id, payload: {status: "failed", reason: "tool_crash"}},
        headers: AUTH,
        as: :json
      assert_response :created

      # Invocation 3: cancelled
      post "/v1/sessions/#{SESSION_ID}/invocations", params: {prompt: "third prompt"}, headers: AUTH, as: :json
      assert_response :created
      inv3_id = response.parsed_body.fetch("invocation_id")

      post "/v1/sessions/#{SESSION_ID}/invocations/#{inv3_id}/cancel", headers: AUTH
      assert_response :ok

      # Raw SQLite ciphertext must never expose plaintext
      raw_rows = ActiveRecord::Base.connection.select_all(
        "SELECT ciphertext, role FROM session_transcripts WHERE session_id = '#{SESSION_ID}' ORDER BY sequence"
      ).to_a
      assert_equal 6, raw_rows.size
      raw_rows.each do |row|
        refute_includes row.fetch("ciphertext"), canary_prompt
        refute_includes row.fetch("ciphertext"), canary_answer
      end

      # Decrypted API transcript contains every invocation's prompt and outcome
      get "/v1/sessions/#{SESSION_ID}/transcript", headers: AUTH
      assert_response :ok
      entries = response.parsed_body.fetch("entries")
      assert_equal %w[user assistant user event user event], entries.map { |e| e["role"] }
      assert_equal canary_prompt, entries[0]["content"]
      assert_equal canary_answer, entries[1]["content"]
      assert_includes entries[3]["content"], "failed"
      assert_includes entries[3]["content"], "tool_crash"
      assert_includes entries[5]["content"], "cancelled"
    end
  end

  # 3. LIFECYCLE-SANDBOX-RECOVERY
  test "recovers from sandbox loss by waiting for closure confirmation, failing interrupted commands without retry, rejecting cross-session disks, and replacing endpoint while harness stays running" do
    with_broker do
      placement = create_running_session
      SandboxOperation.create!(
        owner: "operator",
        broker_id: BROKER_ID,
        operation_id: SecureRandom.hex(16),
        launch_digest: "orig",
        project: PROJECT,
        compartment: COMPARTMENT,
        policy_revision: POLICY_REVISION,
        repository: REPOSITORY,
        session_id: SESSION_ID,
        sandbox_id: SANDBOX_ID,
        status: "running"
      )

      # Submit an active invocation that will be interrupted by sandbox loss
      post "/v1/sessions/#{SESSION_ID}/invocations", params: {prompt: "run tests"}, headers: AUTH, as: :json
      assert_response :created
      inv_id = response.parsed_body.fetch("invocation_id")

      # 3a. Cross-session preserved disk is strictly forbidden
      post "/v1/sessions/#{SESSION_ID}/sandbox/recover",
        params: {preserved_disk_session_id: OTHER_SESSION_ID},
        headers: AUTH,
        as: :json
      assert_response :forbidden
      assert_equal "cross_session_disk_forbidden", response.parsed_body["error"]

      # 3b. Must wait for closure confirmation: if broker fails to confirm closure, fail closed with 502 and do NOT provision replacement
      reply 502, {"error" => "broker_error"}
      post "/v1/sessions/#{SESSION_ID}/sandbox/recover",
        params: {interrupted_command: "bundle exec rake test"},
        headers: AUTH,
        as: :json
      assert_response :bad_gateway
      assert_equal SANDBOX_ID, placement.reload.sandbox_id
      assert_equal SANDBOX_ENDPOINT_ID, placement.sandbox_endpoint_id
      @broker_requests.pop(true)

      # 3c. Once broker confirms sandbox identity closure, fail interrupted command (no retry) and provision replacement from newest snapshot
      reply 200, {"sandbox_id" => SANDBOX_ID, "revoked" => 1}
      post "/v1/sessions/#{SESSION_ID}/sandbox/recover",
        params: {interrupted_command: "bundle exec rake test", snapshot_id: "snap-20261215-latest"},
        headers: AUTH,
        as: :json
      assert_response :ok
      body = response.parsed_body

      assert_equal true, body["closure_confirmed"]
      assert_equal true, body["harness_kept_running"]
      assert_equal HARNESS_ID, body["harness_id"]
      assert_equal "running", body["harness_status"]
      assert_equal SANDBOX_ID, body["previous_sandbox_id"]
      assert_not_equal SANDBOX_ID, body["sandbox_id"]
      assert_not_equal SANDBOX_ENDPOINT_ID, body["sandbox_endpoint_id"]
      assert_equal "newest_snapshot", body["recovery_source"]
      assert_equal "snap-20261215-latest", body["snapshot_id"]
      assert_equal "bundle exec rake test", body["interrupted_command"]
      assert_equal [inv_id], body["failed_invocation_ids"]
      assert_equal false, body["retried"]
      assert_equal true, body["caller_notified"]

      # Interrupted invocation is marked failed and was never retried (count stays 1)
      assert_equal 1, SessionInvocation.where(session_id: SESSION_ID).count
      assert_equal "failed", SessionInvocation.find_by!(invocation_id: inv_id).status

      # Hosted harness kept running with same harness_id and replacement endpoint
      placement.reload
      assert_equal HARNESS_ID, placement.harness_id
      assert_equal "running", placement.status
      assert_equal body["sandbox_id"], placement.sandbox_id
      assert_equal body["sandbox_endpoint_id"], placement.sandbox_endpoint_id

      # Same-session preserved disk recovery is allowed
      reply 200, {"sandbox_id" => placement.sandbox_id, "revoked" => 1}
      post "/v1/sessions/#{SESSION_ID}/sandbox/recover",
        params: {preserved_disk_session_id: SESSION_ID},
        headers: AUTH,
        as: :json
      assert_response :ok
      assert_equal "preserved_disk", response.parsed_body["recovery_source"]
      assert_equal HARNESS_ID, response.parsed_body["harness_id"]
    end
  end

  # 4. LIFECYCLE-HARNESS-RECOVERY-AND-HANDOFF
  test "recovers and hands off hosted harness after waiting for session identity closure confirmation and validating policy" do
    @catalog_dir = Dir.mktmpdir("ap-disp-recover-catalog-")
    write_catalog(@catalog_dir, allowed_harnesses: %w[claude codex])

    with_broker do
      configure(
        "http://127.0.0.1:#{Rails.application.config.x.dispatcher.broker_uri.port}",
        "DISPATCHER_CATALOG_PATH" => @catalog_dir,
        "DISPATCHER_POLICY_REVISION" => POLICY_REVISION
      )

      placement = create_running_session(model_id: "anthropic/claude-opus-4-6")
      SessionTranscript.append!(placement: placement, role: "user", content: "context before harness crash")

      # Disallowed harness fails closed before closing identity
      post "/v1/sessions/#{SESSION_ID}/recover",
        params: {target_harness: "agy"},
        headers: AUTH,
        as: :json
      assert_response :unprocessable_entity
      assert_equal "harness_not_in_template", response.parsed_body["error"]
      assert @broker_requests.empty?

      # Wait for closure confirmation: if broker fails to confirm, fail closed without placing new harness
      reply 502, {"error" => "broker_down"}
      post "/v1/sessions/#{SESSION_ID}/recover",
        params: {target_harness: "codex", model: "openai/gpt-5.4", reason: "host_crash"},
        headers: AUTH,
        as: :json
      assert_response :bad_gateway
      assert_equal 1, HostedPlacement.where(session_id: SESSION_ID).count
      assert_equal ["POST", "/v1/sessions/#{SESSION_ID}/revoke"], @broker_requests.pop(true).first(2)

      # Once broker confirms closure, opens fresh session identity on same session resuming from transcript & existing sandbox endpoint
      reply 200, {"session_id" => SESSION_ID, "status" => "revoked"}
      post "/v1/sessions/#{SESSION_ID}/recover",
        params: {target_harness: "codex", model: "openai/gpt-5.4", reason: "host_crash"},
        headers: AUTH,
        as: :json
      assert_response :ok
      recovered = response.parsed_body

      assert_equal SESSION_ID, recovered["session_id"]
      assert_equal "codex", recovered["harness"]
      assert_equal "claude", recovered["previous_harness"]
      assert_equal HARNESS_ID, recovered["previous_harness_id"]
      assert_not_equal HARNESS_ID, recovered["harness_id"]
      assert_equal SANDBOX_ENDPOINT_ID, recovered["sandbox_endpoint_id"]
      assert_equal true, recovered["closure_confirmed"]
      assert_equal 2, recovered["transcript_entries"]

      old_placement = HostedPlacement.find(placement.id)
      assert_equal "exited", old_placement.status
      assert old_placement.identity_closed_at.present?
    end
  end

  # 5 & 6. LIFECYCLE-SANDBOX-SUSPEND-AND-WAKE and LIFECYCLE-HARNESS-SUSPEND-AND-WAKE
  test "suspends and wakes sandbox and hosted harness independently according to attachment state and thresholds" do
    with_mock_provisioner do |prov_requests|
      with_broker do
        ENV["SANDBOX_IDLE_SUSPEND_SECONDS"] = "60"
        ENV["HARNESS_IDLE_SUSPEND_SECONDS"] = "120"

        placement = create_running_session
        SessionTranscript.append!(placement: placement, role: "user", content: "durable conversation state")

        # Client pane attaches to the hosted harness
        post "/v1/sessions/#{SESSION_ID}/clients/attach", headers: AUTH
        assert_response :ok
        assert_equal 1, placement.reload.attached_clients_count

        # Make both sandbox and harness idle for 180s (past BOTH thresholds) while client pane is still attached
        stale_time = Time.current - 180.seconds
        placement.update!(last_sandbox_activity_at: stale_time, last_harness_activity_at: stale_time)

        # Direct harness suspend is refused while client pane is attached
        post "/v1/sessions/#{SESSION_ID}/harness/suspend", headers: AUTH
        assert_response :conflict
        assert_equal "client_attached", response.parsed_body["error"]

        # Sweep suspends ONLY the sandbox (even while client pane is attached); harness stays running!
        reply 200, {"sandbox_id" => SANDBOX_ID, "revoked" => 1}
        post "/v1/sessions/lifecycle/sweep",
          params: {confirm_broker_closure: true},
          headers: AUTH,
          as: :json
        assert_response :ok
        assert_equal [SESSION_ID], response.parsed_body["suspended_sandboxes"]
        assert_equal [], response.parsed_body["suspended_harnesses"]

        assert_equal ["POST", "/v1/stand_ins/#{SANDBOX_ID}/revoke"], @broker_requests.pop(true).first(2)
        assert_empty prov_requests

        placement.reload
        assert_equal "suspended", placement.sandbox_state
        assert_nil placement.sandbox_endpoint_id
        assert_equal "running", placement.status
        assert_equal 1, placement.attached_clients_count

        # Next invocation wakes the suspended sandbox while harness kept running
        post "/v1/sessions/#{SESSION_ID}/invocations", params: {prompt: "wake my sandbox"}, headers: AUTH, as: :json
        assert_response :created
        inv = response.parsed_body
        assert_equal true, inv["sandbox_woken"]
        assert inv["sandbox_endpoint_id"].present?
        assert_empty prov_requests

        # Complete the invocation so the session is idle again
        post "/v1/sessions/#{SESSION_ID}/events",
          params: {type: "invocation_complete", invocation_id: inv["invocation_id"], payload: {status: "finished", content: "done"}},
          headers: AUTH,
          as: :json
        assert_response :created

        # Detach client pane; now once idle past harness threshold, hosted harness suspends
        post "/v1/sessions/#{SESSION_ID}/clients/detach", headers: AUTH
        assert_response :ok
        assert_equal 0, placement.reload.attached_clients_count

        placement.update!(last_harness_activity_at: Time.current - 180.seconds, last_sandbox_activity_at: Time.current)
        reply 200, {"session_id" => SESSION_ID, "status" => "revoked"}
        post "/v1/sessions/lifecycle/sweep",
          params: {confirm_broker_closure: true},
          headers: AUTH,
          as: :json
        assert_response :ok
        assert_equal [], response.parsed_body["suspended_sandboxes"]
        assert_equal [SESSION_ID], response.parsed_body["suspended_harnesses"]
        assert_equal ["POST", "/v1/sessions/#{SESSION_ID}/revoke"], @broker_requests.pop(true).first(2)

        placement.reload
        assert_equal "suspended", placement.status
        assert_equal "suspended", placement.harness_state
        assert placement.identity_closed_at.present?

        # Next attach request wakes the suspended hosted harness with a fresh broker-issued session identity
        SandboxOperation.create!(
          owner: "operator",
          broker_id: BROKER_ID,
          project: PROJECT,
          compartment: COMPARTMENT,
          policy_revision: POLICY_REVISION,
          repository: REPOSITORY,
          session_id: SESSION_ID,
          sandbox_id: SANDBOX_ID,
          operation_id: SecureRandom.hex(16),
          launch_digest: "sbx-#{SecureRandom.hex(8)}",
          status: "running"
        )
        next_harness_id = "d8" * 16
        wake_token = sign(
          launch_claims.except("command", "cpus", "memory_mib").merge(
            "jti" => SecureRandom.hex(16),
            "session_id" => SESSION_ID,
            "harness" => placement.harness,
            "interface" => placement.interface,
            "model_id" => placement.model_id,
            "resume_from" => HARNESS_ID,
            "sandbox_id" => SANDBOX_ID
          ),
          header: {alg: "EdDSA", typ: "ap-host+jwt"}
        )
        reply 200, {"harness_id" => next_harness_id, "status" => "running"}
        post "/v1/sessions/#{SESSION_ID}/clients/attach", params: {resume_launch: wake_token}, headers: AUTH, as: :json
        assert_response :ok
        woken = response.parsed_body
        assert_equal true, woken["harness_woken"]
        assert_equal HARNESS_ID, woken["resumed_from"]
        assert_equal next_harness_id, woken["harness_id"]
        assert_equal "running", woken["status"]
        assert_equal 1, woken["attached_clients_count"]
        assert_operator woken["transcript_entries"], :>=, 3
      end
    end
  end

  # 7. LIFECYCLE-SESSION-END-CLEANUP
  test "ending a session by client or session closes all identities, notifies provisioner to release resources, preserves durable transcript, and refuses further invocations" do
    with_mock_provisioner do |prov_requests|
      with_broker do
        placement = create_running_session
        SessionTranscript.append!(placement: placement, role: "user", content: "important final work")

        # Client-initiated DELETE /v1/sessions/:id
        reply 200, {"session_id" => SESSION_ID, "status" => "revoked", "cancelled_sandbox_ids" => [SANDBOX_ID]}
        delete "/v1/sessions/#{SESSION_ID}", headers: AUTH
        assert_response :ok
        ended = response.parsed_body

        assert_equal true, ended["ended"]
        assert_equal "client", ended["ended_by"]
        assert_equal true, ended["closure_confirmed"]
        assert_equal [SANDBOX_ID], ended["closed_sandbox_ids"]
        assert_equal true, ended["transcript_preserved"]
        assert_equal 1, ended["transcript_entries"]
        assert_nil ended["sandbox_id"]
        assert_nil ended["sandbox_endpoint_id"]

        assert_equal ["POST", "/v1/sessions/#{SESSION_ID}/revoke"], @broker_requests.pop(true).first(2)
        assert_empty prov_requests

        # Durable encrypted transcript remains readable after session end
        get "/v1/sessions/#{SESSION_ID}/transcript", headers: AUTH
        assert_response :ok
        assert_equal ["important final work"], response.parsed_body.fetch("entries").map { |e| e["content"] }

        # Further invocations are refused with 409 session_ended
        post "/v1/sessions/#{SESSION_ID}/invocations", params: {prompt: "too late"}, headers: AUTH, as: :json
        assert_response :conflict
        assert_equal "session_ended", response.parsed_body["error"]

        # Session-initiated end via POST /v1/sessions/:id/end with ended_by: "session"
        create_running_session(session_id: OTHER_SESSION_ID, harness_id: "d8" * 16, sandbox_id: "e8" * 16)
        reply 200, {"session_id" => OTHER_SESSION_ID, "status" => "revoked"}
        post "/v1/sessions/#{OTHER_SESSION_ID}/end",
          params: {ended_by: "session", reason: "task_completed"},
          headers: AUTH,
          as: :json
        assert_response :ok
        assert_equal "session", response.parsed_body["ended_by"]
        assert_equal "task_completed", response.parsed_body["end_reason"]
      end
    end
  end

  test "end_session heals an ended placement whose status drifted to suspended and GET /v1/sessions/:id reports exited (SWARM-008)" do
    with_broker do
      placement = create_running_session
      placement.update_columns(
        status: "suspended",
        ended_at: Time.current,
        ended_by: "client",
        end_reason: "session_ended"
      )

      post "/v1/sessions/#{SESSION_ID}/end", params: {}, headers: AUTH, as: :json
      assert_response :ok
      assert_equal "exited", placement.reload.status

      get "/v1/sessions/#{SESSION_ID}", headers: AUTH
      assert_response :ok
      assert_equal "exited", response.parsed_body["status"]
    end
  end

  private

  def cleanup_records!
    [
      SessionEvent,
      SessionInvocation,
      SessionTranscript,
      TranscriptEntry,
      SessionState,
      SessionUsage,
      HostedPlacement,
      SandboxOperation
    ].each(&:delete_all)
  end

  def create_running_session(
    session_id: SESSION_ID,
    harness_id: HARNESS_ID,
    sandbox_id: SANDBOX_ID,
    sandbox_endpoint_id: SANDBOX_ENDPOINT_ID,
    model_id: "claude-sonnet-4-6"
  )
    HostedPlacement.create!(
      owner: "operator",
      broker_id: BROKER_ID,
      project: PROJECT,
      compartment: COMPARTMENT,
      policy_revision: POLICY_REVISION,
      repository: REPOSITORY,
      session_id: session_id,
      harness: "claude",
      interface: "stream-json",
      model_id: model_id,
      sandbox_id: sandbox_id,
      sandbox_endpoint_id: sandbox_endpoint_id,
      sandbox_state: sandbox_id ? "running" : nil,
      harness_state: "running",
      last_sandbox_activity_at: Time.current,
      last_harness_activity_at: Time.current,
      operation_id: SecureRandom.hex(16),
      launch_digest: "launch-#{SecureRandom.hex(8)}",
      harness_id: harness_id,
      status: "running"
    )
  end

  def with_mock_provisioner
    requests = []
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    thread = Thread.new do
      loop do
        client = server.accept
        begin
          request_line = client.gets
          next unless request_line

          headers = {}
          while (line = client.gets) && line != "\r\n"
            key, value = line.split(":", 2)
            headers[key.downcase] = value.strip if key && value
          end
          length = headers["content-length"].to_i
          raw_body = (length > 0) ? client.read(length) : ""
          requests << {request_line: request_line.strip, auth: headers["authorization"], body: raw_body}

          reply_body = if request_line.include?("/wake")
            JSON.generate({"status" => "running", "endpoint_url" => "sandbox://woken-#{SecureRandom.hex(4)}"})
          else
            JSON.generate({"status" => "ok"})
          end
          client.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{reply_body.bytesize}\r\nConnection: close\r\n\r\n#{reply_body}")
        ensure
          client.close
        end
      end
    rescue IOError, Errno::EBADF
      nil
    end

    ENV["DISPATCHER_PROVISIONER_URL"] = "http://127.0.0.1:#{port}"
    ENV["DISPATCHER_PROVISIONER_TOKEN"] = "prov-test-token-1234567890"
    yield requests
  ensure
    server&.close unless server&.closed?
    thread&.join(2)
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
        - name: #{PROJECT}
          compartment: #{COMPARTMENT}
          default_template: default
          repositories:
            - #{REPOSITORY}
    YAML
  end
end
