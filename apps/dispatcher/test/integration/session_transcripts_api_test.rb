require "test_helper"

class SessionTranscriptsApiTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false
  setup do
    [SessionUsage, SessionEvent, SessionTranscript, TranscriptEntry, HostedPlacement, SandboxOperation].each(&:delete_all)
  end
  teardown do
    [SessionUsage, SessionEvent, SessionTranscript, TranscriptEntry, HostedPlacement, SandboxOperation].each(&:delete_all)
  end

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  SESSION_ID = "a" * 32
  HARNESS_ID = "b" * 32

  test "appends encrypted transcript entries, proves raw SQLite has no plaintext, enforces append-only, and survives session archive" do
    with_broker(unix: true) do
      path = "/v1/sessions/#{SESSION_ID}/transcript"

      post path, params: {kind: "user_message", payload: {text: "hello"}}, as: :json
      assert_response :unauthorized

      get path, headers: AUTH
      assert_response :not_found
      assert_equal({"error" => "unknown_session"}, response.parsed_body)

      post path, params: {kind: "user_message", payload: {text: "hello"}}, headers: AUTH, as: :json
      assert_response :not_found

      create_running_session

      get path, headers: AUTH
      assert_response :ok
      assert_equal({"session_id" => SESSION_ID, "entries" => [], "next_after" => nil}, response.parsed_body)

      secret_phrase = "top-secret-transcript-phrase-9942"
      post path,
        params: {kind: "user_message", payload: {role: "user", text: secret_phrase}},
        headers: AUTH,
        as: :json
      assert_response :created
      first = response.parsed_body
      assert_equal 0, first["sequence"]
      assert_equal "user_message", first["kind"]
      assert_equal({"role" => "user", "text" => secret_phrase}, first["payload"])
      assert_equal "no-store", response.headers["Cache-Control"]

      post path,
        params: {sequence: 1, kind: "assistant_text", payload: {role: "assistant", text: "ack"}},
        headers: AUTH,
        as: :json
      assert_response :created
      assert_equal 1, response.parsed_body["sequence"]

      post path,
        params: {sequence: 1, kind: "assistant_text", payload: {text: "overwrite"}},
        headers: AUTH,
        as: :json
      assert_response :conflict
      assert_equal({"error" => "operation_conflict"}, response.parsed_body)

      raw_rows = ActiveRecord::Base.connection.select_all("SELECT * FROM transcript_entries").to_a
      assert_equal 2, raw_rows.size
      raw_rows.each do |row|
        refute_includes row.fetch("payload_ciphertext"), secret_phrase
        refute_includes row.fetch("payload_ciphertext"), "assistant"
        refute_includes row.values.map(&:to_s).join(" "), secret_phrase
      end

      entry = TranscriptEntry.order(:sequence).first
      assert_raises(ActiveRecord::ReadOnlyRecord) { entry.update!(kind: "tampered") }
      assert_raises(ActiveRecord::ReadOnlyRecord) { entry.destroy! }

      patch path, params: {kind: "tampered", payload: {text: "x"}}, headers: AUTH, as: :json
      assert_response :not_found
      delete path, headers: AUTH
      assert_response :not_found

      get "#{path}?after=0", headers: AUTH
      assert_response :ok
      assert_equal [1], response.parsed_body["entries"].map { |e| e["sequence"] }

      get "#{path}?view=messages", headers: AUTH
      assert_response :ok
      assert_equal [["user", secret_phrase], ["assistant", "ack"]], response.parsed_body["entries"].map { |e| e.values_at("role", "content") }

      HostedPlacement.where(session_id: SESSION_ID).update_all(status: "exited")
      get path, headers: AUTH
      assert_response :ok
      assert_equal 2, response.parsed_body["entries"].size
      assert_equal secret_phrase, response.parsed_body["entries"].first["payload"]["text"]

      HostedPlacement.where(session_id: SESSION_ID).delete_all
      get path, headers: AUTH
      assert_response :ok
      assert_equal 2, response.parsed_body["entries"].size
      assert_equal secret_phrase, response.parsed_body["entries"].first["payload"]["text"]
    end
  end

  test "uses DISPATCHER_TRANSCRIPT_KEY when configured and rejects invalid transcript payloads" do
    with_broker(unix: true) do
      create_running_session
      path = "/v1/sessions/#{SESSION_ID}/transcript"

      previous_key = ENV["DISPATCHER_TRANSCRIPT_KEY"]
      begin
        ENV["DISPATCHER_TRANSCRIPT_KEY"] = "custom-transcript-key-material-32-bytes-minimum"
        post path, params: {kind: "tool_result", payload: {output: "classified-output"}}, headers: AUTH, as: :json
        assert_response :created

        raw = ActiveRecord::Base.connection.select_value("SELECT payload_ciphertext FROM transcript_entries LIMIT 1")
        refute_includes raw, "classified-output"

        get path, headers: AUTH
        assert_response :ok
        assert_equal "classified-output", response.parsed_body["entries"].first["payload"]["output"]
      ensure
        ENV["DISPATCHER_TRANSCRIPT_KEY"] = previous_key
      end

      post path, params: {kind: "INVALID KIND!", payload: {text: "x"}}, headers: AUTH, as: :json
      assert_response :bad_request

      post path, params: {kind: "user_message"}, headers: AUTH, as: :json
      assert_response :bad_request

      post path, params: {kind: "user_message", payload: {text: "x"}, sequence: -1}, headers: AUTH, as: :json
      assert_response :bad_request

      post path, params: {kind: "user_message", payload: {text: "x"}, extra: true}, headers: AUTH, as: :json
      assert_response :bad_request

      get "#{path}?after=not-a-number", headers: AUTH
      assert_response :bad_request
    end
  end

  test "exports canonical agent-plane.transcript.v1 JSON with blocks, legacy event reconstruction, and post-archive readability" do
    with_broker(unix: true) do
      export_path = "/v1/sessions/#{SESSION_ID}/transcript/export"

      get export_path
      assert_response :unauthorized

      get export_path, headers: AUTH
      assert_response :not_found

      placement = create_running_session
      SessionUsage.record_delta!(
        owner: "operator",
        broker_id: "test-broker",
        session_id: SESSION_ID,
        deltas: {"input_tokens" => 120, "output_tokens" => 45, "cache_read_tokens" => 30, "cost_usd_micros" => 500, "request_count" => 2}
      )

      inv1 = "1" * 32
      TranscriptEntry.append!(
        owner: "operator",
        broker_id: "test-broker",
        session_id: SESSION_ID,
        kind: "user_prompt",
        payload: {"invocation_id" => inv1, "role" => "user", "prompt" => "Check git status", "model" => "anthropic/claude-sonnet-4-5"}
      )
      SessionEvent.append_batch!(
        placement: placement,
        entries: [
          {event_type: "thread_title", invocation_id: inv1, payload: {"title" => "Fix markdown 404"}},
          {event_type: "thinking_delta", invocation_id: inv1, payload: {"text" => "Let me inspect "}},
          {event_type: "thinking_delta", invocation_id: inv1, payload: {"text" => "the repo."}},
          {event_type: "text_delta", invocation_id: inv1, payload: {"text" => "Running "}},
          {event_type: "text_delta", invocation_id: inv1, payload: {"text" => "git status."}},
          {event_type: "tool_call", invocation_id: inv1, payload: {"call_id" => "call_1", "tool" => "bash", "args" => {"command" => "git status"}}},
          {event_type: "tool_result", invocation_id: inv1, payload: {"call_id" => "call_1", "tool" => "bash", "output" => "On branch main", "is_error" => false}},
          {event_type: "text_delta", invocation_id: inv1, payload: {"text" => "All clean."}},
          {event_type: "invocation_complete", invocation_id: inv1, payload: {"usage" => {"input_tokens" => 50, "output_tokens" => 20}}}
        ]
      )
      TranscriptEntry.append!(
        owner: "operator",
        broker_id: "test-broker",
        session_id: SESSION_ID,
        kind: "assistant_message",
        payload: {
          "invocation_id" => inv1,
          "role" => "assistant",
          "text" => "Running git status.All clean.",
          "tool_calls" => [{"call_id" => "call_1", "tool" => "bash", "args" => {"command" => "git status"}}]
        }
      )

      inv2 = "2" * 32
      TranscriptEntry.append!(
        owner: "operator",
        broker_id: "test-broker",
        session_id: SESSION_ID,
        kind: "user_prompt",
        payload: {"invocation_id" => inv2, "role" => "user", "prompt" => "Ship it"}
      )
      TranscriptEntry.append!(
        owner: "operator",
        broker_id: "test-broker",
        session_id: SESSION_ID,
        kind: "assistant_message",
        payload: {
          "invocation_id" => inv2,
          "role" => "assistant",
          "text" => "Done!",
          "blocks" => [
            {"type" => "tool_call", "call_id" => "call_2", "tool" => "edit", "args" => {"path" => "app.rb"}},
            {"type" => "tool_result", "call_id" => "call_2", "tool" => "edit", "output" => "updated app.rb", "is_error" => false},
            {"type" => "text", "text" => "Done!"}
          ],
          "usage" => {"input_tokens" => 70, "output_tokens" => 25}
        }
      )

      get export_path, headers: AUTH
      assert_response :ok
      assert_equal "no-store", response.headers["Cache-Control"]
      body = response.parsed_body

      assert_equal "agent-plane.transcript.v1", body["schema"]
      assert body["exported_at"].present?
      assert_equal SESSION_ID, body.dig("session", "id")
      assert_equal "Fix markdown 404", body.dig("session", "title")
      assert_equal "test-project", body.dig("session", "project")
      assert_equal "owner/repo", body.dig("session", "repository")
      assert_equal "pi", body.dig("session", "harness")
      assert_equal "anthropic/claude-sonnet-4-5", body.dig("session", "model")
      assert_equal 120, body.dig("session", "usage", "input_tokens")
      assert_equal 45, body.dig("session", "usage", "output_tokens")

      get "/v1/sessions/#{SESSION_ID}/transcript?view=messages&after=0", headers: AUTH
      assert_response :ok
      assert_equal ["Running git status.All clean.", "Ship it", "Done!"], response.parsed_body["entries"].pluck("content")
      refute_includes response.body, "tool_calls"

      entries = body["entries"]
      assert_equal 5, entries.size
      assert_equal %w[system_context user_prompt assistant_turn user_prompt assistant_turn], entries.map { |e| e["kind"] }
      assert_includes entries[0].dig("context", "harness_instructions").to_s, "Project: test-project"
      assert_includes entries[0].dig("context", "harness_instructions").to_s, "Repository: owner/repo"

      turn1_blocks = entries[2]["blocks"]
      assert_equal %w[thinking text tool_call tool_result text], turn1_blocks.map { |b| b["type"] }
      assert_equal "Let me inspect the repo.", turn1_blocks[0]["text"]
      assert_equal "Running git status.", turn1_blocks[1]["text"]
      assert_equal "bash", turn1_blocks[2]["tool"]
      assert_equal "On branch main", turn1_blocks[3]["output"]
      assert_equal "All clean.", turn1_blocks[4]["text"]
      assert_equal 50, entries[2].dig("usage", "input_tokens")

      turn2_blocks = entries[4]["blocks"]
      assert_equal %w[tool_call tool_result text], turn2_blocks.map { |b| b["type"] }
      assert_equal "updated app.rb", turn2_blocks[1]["output"]
      assert_equal "Done!", turn2_blocks[2]["text"]

      interrupted = "3" * 32
      TranscriptEntry.append!(
        owner: "operator", broker_id: "test-broker", session_id: SESSION_ID,
        kind: "user_prompt", payload: {"invocation_id" => interrupted, "prompt" => "Check CI"}
      )
      SessionEvent.append_batch!(
        placement: placement,
        entries: [
          {event_type: "tool_call", invocation_id: interrupted, payload: {"tool" => "bash", "args" => {"command" => "gh run list"}}},
          {event_type: "error", invocation_id: interrupted, payload: {"message" => "Dispatcher restarted"}},
          {event_type: "state_change", invocation_id: interrupted, payload: {"state" => "failed"}}
        ]
      )

      HostedPlacement.where(session_id: SESSION_ID).delete_all
      get export_path, headers: AUTH
      assert_response :ok
      archived = response.parsed_body.fetch("entries")
      assert_equal 6, archived.size
      assert_equal interrupted, archived.last["invocation_id"]
      assert_equal %w[tool_call error], archived.last.fetch("blocks").pluck("type")
      assert_equal "Dispatcher restarted", archived.last.dig("blocks", 1, "message")
    end
  end

  private

  def create_running_session
    HostedPlacement.create!(
      owner: "operator",
      broker_id: "test-broker",
      operation_id: OPERATION_ID,
      launch_digest: "0" * 64,
      project: "test-project",
      compartment: "test-compartment",
      policy_revision: "test-revision",
      repository: "owner/repo",
      session_id: SESSION_ID,
      harness: "pi",
      interface: "gui",
      model_id: "anthropic/claude-sonnet-4-5",
      harness_id: HARNESS_ID,
      status: "running"
    )
  end
end
