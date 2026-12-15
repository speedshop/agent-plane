require "test_helper"

class SessionTranscriptsApiTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false
  setup do
    [SessionTranscript, TranscriptEntry, HostedPlacement, SandboxOperation].each(&:delete_all)
  end
  teardown do
    [SessionTranscript, TranscriptEntry, HostedPlacement, SandboxOperation].each(&:delete_all)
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

      # Duplicate sequence is rejected (append-only)
      post path,
        params: {sequence: 1, kind: "assistant_text", payload: {text: "overwrite"}},
        headers: AUTH,
        as: :json
      assert_response :conflict
      assert_equal({"error" => "operation_conflict"}, response.parsed_body)

      # Raw SQLite rows must NOT contain plaintext transcript content
      raw_rows = ActiveRecord::Base.connection.select_all("SELECT * FROM transcript_entries").to_a
      assert_equal 2, raw_rows.size
      raw_rows.each do |row|
        refute_includes row.fetch("payload_ciphertext"), secret_phrase
        refute_includes row.fetch("payload_ciphertext"), "assistant"
        refute_includes row.values.map(&:to_s).join(" "), secret_phrase
      end

      # Model-level update and delete are forbidden
      entry = TranscriptEntry.order(:sequence).first
      assert_raises(ActiveRecord::ReadOnlyRecord) { entry.update!(kind: "tampered") }
      assert_raises(ActiveRecord::ReadOnlyRecord) { entry.destroy! }

      # HTTP mutation verbs are not routed
      patch path, params: {kind: "tampered", payload: {text: "x"}}, headers: AUTH, as: :json
      assert_response :not_found
      delete path, headers: AUTH
      assert_response :not_found

      # Pagination via ?after=
      get "#{path}?after=0", headers: AUTH
      assert_response :ok
      assert_equal [1], response.parsed_body["entries"].map { |e| e["sequence"] }

      # Transcript remains readable after session is suspended and even after compute placement is removed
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
