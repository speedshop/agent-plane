require "test_helper"

class GuiSessionsApiTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false
  setup { [SessionTranscript, SessionEvent, SessionInvocation, HostedPlacement, SandboxOperation].each(&:delete_all) }
  teardown { [SessionTranscript, SessionEvent, SessionInvocation, HostedPlacement, SandboxOperation].each(&:delete_all) }

  PATH = "/v1/sessions"
  BROKER_PATH = "/v1/harnesses"
  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  SESSION_ID = "a" * 32
  OTHER_SESSION_ID = "e" * 32
  HARNESS_ID = "b" * 32
  NEXT_HARNESS_ID = "c" * 32
  NEXT_OPERATION_ID = "d" * 32

  test "supports client-neutral GUI launch, invocation, and normalized events across all four harnesses" do
    with_broker do
      [
        ["pi", "rpc", "openai/gpt-5.4"],
        ["claude", "stream-json", "anthropic/claude-opus-4-6"],
        ["codex", "stream-json", "openai/gpt-5.4"],
        ["agy", "stream-json", "google/gemini-3-pro"]
      ].each_with_index do |(harness, interface, model_id), idx|
        session_id = "%032x" % (idx + 10)
        harness_id = "%032x" % (idx + 100)
        operation_id = "%032x" % (idx + 200)

        claims = hosted_claims(
          session_id: session_id,
          operation_id: operation_id,
          harness: harness,
          interface: interface,
          model_id: model_id
        )
        reply 200, {"harness_id" => harness_id, "status" => "running"}
        post PATH, params: {launch: sign_hosted(claims)}, headers: AUTH, as: :json
        assert_response :ok
        assert_equal harness, response.parsed_body["harness"]
        assert_equal interface, response.parsed_body["interface"]

        post "#{PATH}/#{session_id}/invocations",
          params: {
            prompt: "Summarize README for #{harness}",
            model: model_id,
            thinking_level: "medium",
            attachments: [{"type" => "image", "media_type" => "image/png", "name" => "ui.png"}]
          },
          headers: AUTH,
          as: :json
        assert_response :created
        inv = response.parsed_body
        assert_equal "running", inv["status"]
        assert_equal harness, inv["harness"]
        assert_equal model_id, inv["model"]
        assert_equal "medium", inv["thinking_level"]
        assert_equal 1, inv["attachments"].size
        assert_match(/\A[0-9a-f]{32}\z/, inv["invocation_id"])

        post "#{PATH}/#{session_id}/events",
          params: {
            type: "text_delta",
            invocation_id: inv["invocation_id"],
            payload: {"delta" => "Hello from #{harness}"}
          },
          headers: AUTH,
          as: :json
        assert_response :created
        assert_equal 1, response.parsed_body["sequence"]
        assert_equal harness, response.parsed_body["harness"]
        assert_equal "text_delta", response.parsed_body["type"]

        get "#{PATH}/#{session_id}/events", headers: AUTH.merge("Accept" => "application/json")
        assert_response :ok
        assert_equal 1, response.parsed_body["events"].size
        assert_equal "Hello from #{harness}", response.parsed_body["events"].first.dig("payload", "delta")
      end
    end
  end

  test "ingests all normalized event types with monotonic sequence and supports JSON polling and SSE reconnect without duplicates" do
    with_broker do
      launch_session!(session_id: SESSION_ID, harness_id: HARNESS_ID, harness: "codex", interface: "stream-json")
      launch_session!(session_id: OTHER_SESSION_ID, harness_id: NEXT_HARNESS_ID, operation_id: NEXT_OPERATION_ID, harness: "agy", interface: "rpc")

      post "#{PATH}/#{SESSION_ID}/invocations",
        params: {prompt: "Run tests and fix failures"},
        headers: AUTH,
        as: :json
      assert_response :created
      invocation_id = response.parsed_body.fetch("invocation_id")

      # Single event ingest
      post "#{PATH}/#{SESSION_ID}/events",
        params: {type: "thread_title", invocation_id: invocation_id, payload: {"title" => "Fix test suite"}},
        headers: AUTH,
        as: :json
      assert_response :created
      assert_equal 1, response.parsed_body["sequence"]

      # Batch ingest of remaining normalized event types
      batch = [
        {type: "text_delta", invocation_id: invocation_id, payload: {"delta" => "Checking tests..."}},
        {type: "tool_call", invocation_id: invocation_id, payload: {"id" => "call_1", "name" => "bash", "arguments" => {"command" => "mise run test"}}},
        {type: "tool_result", invocation_id: invocation_id, payload: {"id" => "call_1", "name" => "bash", "output" => "ok"}},
        {type: "state_change", invocation_id: invocation_id, payload: {"state" => "needs_input"}},
        {type: "error", invocation_id: invocation_id, payload: {"code" => "tool_timeout", "message" => "retrying"}},
        {type: "invocation_complete", invocation_id: invocation_id, payload: {"status" => "finished"}}
      ]
      post "#{PATH}/#{SESSION_ID}/events", params: {events: batch}, headers: AUTH, as: :json
      assert_response :created
      assert_equal 7, response.parsed_body["last_sequence"]
      assert_equal [2, 3, 4, 5, 6, 7], response.parsed_body["events"].map { |e| e["sequence"] }

      # Invocation status automatically synced to finished via invocation_complete
      get "#{PATH}/#{SESSION_ID}/invocations", headers: AUTH
      assert_response :ok
      assert_equal "finished", response.parsed_body["invocations"].sole["status"]
      assert_not_nil response.parsed_body["invocations"].sole["completed_at"]

      # Separate session has its own independent sequence starting at 1
      post "#{PATH}/#{OTHER_SESSION_ID}/events",
        params: {type: "text_delta", payload: {"delta" => "isolated"}},
        headers: AUTH,
        as: :json
      assert_response :created
      assert_equal 1, response.parsed_body["sequence"]

      # JSON polling with pagination and ?after=
      get "#{PATH}/#{SESSION_ID}/events?after=0&limit=3", headers: AUTH.merge("Accept" => "application/json")
      assert_response :ok
      assert_equal [1, 2, 3], response.parsed_body["events"].map { |e| e["sequence"] }
      assert_equal 3, response.parsed_body["last_sequence"]
      assert_equal true, response.parsed_body["has_more"]

      get "#{PATH}/#{SESSION_ID}/events?after=3&limit=10", headers: AUTH.merge("Accept" => "application/json")
      assert_response :ok
      assert_equal [4, 5, 6, 7], response.parsed_body["events"].map { |e| e["sequence"] }
      assert_equal 7, response.parsed_body["last_sequence"]
      assert_equal false, response.parsed_body["has_more"]

      # SSE streaming from start
      get "#{PATH}/#{SESSION_ID}/events", headers: AUTH.merge("Accept" => "text/event-stream")
      assert_response :ok
      assert_includes response.content_type, "text/event-stream"
      assert_equal "no-store", response.headers["Cache-Control"]
      frames = parse_sse(response.body)
      assert_equal 7, frames.size
      assert_equal %w[thread_title text_delta tool_call tool_result state_change error invocation_complete],
        frames.map { |f| f[:event] }
      assert_equal %w[1 2 3 4 5 6 7], frames.map { |f| f[:id] }

      # SSE reconnect using Last-Event-ID returns only newer events with zero duplicates
      post "#{PATH}/#{SESSION_ID}/events",
        params: {type: "text_delta", payload: {"delta" => "after reconnect"}},
        headers: AUTH,
        as: :json
      assert_response :created
      assert_equal 8, response.parsed_body["sequence"]

      get "#{PATH}/#{SESSION_ID}/events",
        headers: AUTH.merge("Accept" => "text/event-stream", "Last-Event-ID" => "7")
      assert_response :ok
      reconnected = parse_sse(response.body)
      assert_equal 1, reconnected.size
      assert_equal "8", reconnected.first[:id]
      assert_equal "text_delta", reconnected.first[:event]
      assert_equal "after reconnect", reconnected.first[:data].dig("payload", "delta")

      # Caught-up SSE reconnect returns empty stream (no duplicates)
      get "#{PATH}/#{SESSION_ID}/events",
        headers: AUTH.merge("Accept" => "text/event-stream", "Last-Event-ID" => "8")
      assert_response :ok
      assert_equal [], parse_sse(response.body)

      # ?after= also works for SSE
      get "#{PATH}/#{SESSION_ID}/events?after=6",
        headers: AUTH.merge("Accept" => "text/event-stream")
      assert_response :ok
      assert_equal %w[7 8], parse_sse(response.body).map { |f| f[:id] }
    end
  end

  test "cancels an in-flight invocation cleanly without breaking the session so subsequent invocations succeed" do
    with_broker do
      launch_session!(session_id: SESSION_ID, harness_id: HARNESS_ID, harness: "claude", interface: "stream-json")

      post "#{PATH}/#{SESSION_ID}/invocations",
        params: {prompt: "Long running refactor"},
        headers: AUTH,
        as: :json
      assert_response :created
      first_id = response.parsed_body.fetch("invocation_id")
      assert_equal "running", response.parsed_body["status"]

      # Cancel in-flight invocation
      post "#{PATH}/#{SESSION_ID}/invocations/#{first_id}/cancel", headers: AUTH
      assert_response :ok
      assert_equal first_id, response.parsed_body["invocation_id"]
      assert_equal "cancelled", response.parsed_body["status"]
      assert_not_nil response.parsed_body["cancelled_at"]

      # Cancelling again is idempotent and does not emit a duplicate state_change event
      post "#{PATH}/#{SESSION_ID}/invocations/#{first_id}/cancel", headers: AUTH
      assert_response :ok
      assert_equal "cancelled", response.parsed_body["status"]

      get "#{PATH}/#{SESSION_ID}/events", headers: AUTH.merge("Accept" => "application/json")
      assert_response :ok
      assert_equal 1, response.parsed_body["events"].size
      assert_equal "state_change", response.parsed_body["events"].first["type"]
      assert_equal "cancelled", response.parsed_body["events"].first.dig("payload", "state")

      # Session remains healthy and accepts subsequent invocations
      post "#{PATH}/#{SESSION_ID}/invocations",
        params: {prompt: "Now do the small fix instead", thinking_level: "high"},
        headers: AUTH,
        as: :json
      assert_response :created
      second_id = response.parsed_body.fetch("invocation_id")
      refute_equal first_id, second_id
      assert_equal "running", response.parsed_body["status"]

      # Complete second invocation, then verify cancelling a finished invocation returns 409
      post "#{PATH}/#{SESSION_ID}/events",
        params: {type: "invocation_complete", invocation_id: second_id, payload: {"status" => "finished"}},
        headers: AUTH,
        as: :json
      assert_response :created

      post "#{PATH}/#{SESSION_ID}/invocations/#{second_id}/cancel", headers: AUTH
      assert_response :conflict

      get "#{PATH}/#{SESSION_ID}/invocations", headers: AUTH
      assert_response :ok
      assert_equal [first_id, second_id], response.parsed_body["invocations"].map { |i| i["invocation_id"] }
      assert_equal %w[cancelled finished], response.parsed_body["invocations"].map { |i| i["status"] }
    end
  end

  test "wakes a suspended session cleanly via broker resume_launch or transparently on follow-up invocation" do
    with_broker do
      launch_session!(session_id: SESSION_ID, harness_id: HARNESS_ID, harness: "pi", interface: "rpc")

      post "#{PATH}/#{SESSION_ID}/events",
        params: {type: "text_delta", payload: {"delta" => "before suspend"}},
        headers: AUTH,
        as: :json
      assert_response :created
      assert_equal 1, response.parsed_body["sequence"]

      # Suspend the session
      suspend_token = sign_suspend(harness_id: HARNESS_ID)
      reply 200, {"harness_id" => HARNESS_ID, "status" => "suspended"}
      post "#{PATH}/#{SESSION_ID}/suspend", params: {launch: suspend_token}, headers: AUTH, as: :json
      assert_response :ok
      assert_equal "suspended", response.parsed_body["status"]
      @broker_requests.pop(true)

      # Case 1: Wake via signed resume_launch token forwarded to broker for fresh identity
      wake_claims = hosted_claims(
        session_id: SESSION_ID,
        operation_id: NEXT_OPERATION_ID,
        harness: "pi",
        interface: "rpc"
      ).merge("resume_from" => HARNESS_ID)
      wake_token = sign_hosted(wake_claims)
      reply 200, {"harness_id" => NEXT_HARNESS_ID, "status" => "running"}

      post "#{PATH}/#{SESSION_ID}/invocations",
        params: {prompt: "Resume with fresh broker identity", resume_launch: wake_token},
        headers: AUTH,
        as: :json
      assert_response :created
      resumed = response.parsed_body
      assert_equal "running", resumed["status"]
      assert_equal NEXT_HARNESS_ID, resumed["harness_id"]
      assert_equal HARNESS_ID, resumed["resumed_from"]

      actual_method, actual_path, _headers, body = @broker_requests.pop(true)
      assert_equal ["POST", BROKER_PATH], [actual_method, actual_path]
      assert_equal({"launch" => wake_token}, JSON.parse(body))

      # Suspend again, then Case 2: Transparent wake without resume_launch
      suspend_token_2 = sign_suspend(harness_id: NEXT_HARNESS_ID)
      reply 200, {"harness_id" => NEXT_HARNESS_ID, "status" => "suspended"}
      post "#{PATH}/#{SESSION_ID}/suspend", params: {launch: suspend_token_2}, headers: AUTH, as: :json
      assert_response :ok
      @broker_requests.pop(true)

      post "#{PATH}/#{SESSION_ID}/invocations",
        params: {prompt: "Follow-up after second suspend"},
        headers: AUTH,
        as: :json
      assert_response :created
      transparent = response.parsed_body
      assert_equal "running", transparent["status"]
      assert_equal NEXT_HARNESS_ID, transparent["resumed_from"]
      refute_equal NEXT_HARNESS_ID, transparent["harness_id"]

      # SSE reconnect after sequence 1 delivers the wake state_change events cleanly with monotonic sequences
      get "#{PATH}/#{SESSION_ID}/events",
        headers: AUTH.merge("Accept" => "text/event-stream", "Last-Event-ID" => "1")
      assert_response :ok
      frames = parse_sse(response.body)
      assert_equal 2, frames.size
      assert_equal %w[2 3], frames.map { |f| f[:id] }
      assert_equal [true, true], frames.map { |f| f[:data].dig("payload", "resumed") }
    end
  end

  test "enforces authentication, session scoping, and strict input validation" do
    with_broker do
      launch_session!(session_id: SESSION_ID, harness_id: HARNESS_ID, harness: "agy", interface: "stream-json")

      # Unauthenticated requests rejected
      post "#{PATH}/#{SESSION_ID}/invocations", params: {prompt: "hi"}, as: :json
      assert_response :unauthorized
      get "#{PATH}/#{SESSION_ID}/invocations"
      assert_response :unauthorized
      post "#{PATH}/#{SESSION_ID}/events", params: {type: "text_delta", payload: {}}, as: :json
      assert_response :unauthorized
      get "#{PATH}/#{SESSION_ID}/events"
      assert_response :unauthorized

      # Unknown session returns 404
      post "#{PATH}/#{OTHER_SESSION_ID}/invocations", params: {prompt: "hi"}, headers: AUTH, as: :json
      assert_response :not_found
      get "#{PATH}/#{OTHER_SESSION_ID}/events", headers: AUTH
      assert_response :not_found

      # Invalid invocation payloads return 400
      [
        {prompt: ""},
        {prompt: "   "},
        {prompt: 123},
        {prompt: "ok", extra_key: "nope"},
        {prompt: "ok", attachments: "not-an-array"},
        {prompt: "ok", model: "bad model with spaces"},
        {prompt: "ok", thinking_level: "INVALID!"}
      ].each do |bad|
        post "#{PATH}/#{SESSION_ID}/invocations", params: bad, headers: AUTH, as: :json
        assert_response :bad_request
      end

      # Invalid event payloads and cursors return 400
      [
        {type: "unknown_type", payload: {}},
        {type: "text_delta", payload: "not-a-hash"},
        {type: "text_delta", invocation_id: "not-a-hex-id"},
        {events: []}
      ].each do |bad|
        post "#{PATH}/#{SESSION_ID}/events", params: bad, headers: AUTH, as: :json
        assert_response :bad_request
      end

      get "#{PATH}/#{SESSION_ID}/events?after=-1", headers: AUTH
      assert_response :bad_request
      get "#{PATH}/#{SESSION_ID}/events?limit=0", headers: AUTH
      assert_response :bad_request
      get "#{PATH}/#{SESSION_ID}/events", headers: AUTH.merge("Accept" => "text/event-stream", "Last-Event-ID" => "abc")
      assert_response :bad_request

      # Unknown invocation cancel returns 404
      post "#{PATH}/#{SESSION_ID}/invocations/#{"f" * 32}/cancel", headers: AUTH
      assert_response :not_found
    end
  end

  private

  def launch_session!(session_id:, harness_id:, operation_id: OPERATION_ID, harness: "pi", interface: "rpc", model_id: "local/model")
    claims = hosted_claims(
      session_id: session_id,
      operation_id: operation_id,
      harness: harness,
      interface: interface,
      model_id: model_id
    )
    reply 200, {"harness_id" => harness_id, "status" => "running"}
    post PATH, params: {launch: sign_hosted(claims)}, headers: AUTH, as: :json
    assert_response :ok
    @broker_requests.pop(true)
  end

  def hosted_claims(session_id: SESSION_ID, operation_id: OPERATION_ID, harness: "pi", interface: "rpc", model_id: "local/model", now: Time.now.to_i)
    launch_claims(now).except("command", "cpus", "memory_mib").merge(
      "jti" => operation_id,
      "session_id" => session_id,
      "harness" => harness,
      "interface" => interface,
      "model_id" => model_id,
      "resume_from" => nil,
      "sandbox_id" => nil
    )
  end

  def sign_hosted(claims = hosted_claims, key: SIGNING_KEY)
    sign(claims, header: {alg: "EdDSA", typ: "ap-host+jwt"}, key: key)
  end

  def sign_suspend(harness_id:, session_id: SESSION_ID, now: Time.now.to_i)
    claims = hosted_claims(session_id: session_id, now: now)
      .slice("aud", "compartment", "policy_revision", "project", "repository", "session_id")
      .merge("sub" => harness_id, "iat" => now - 1, "exp" => now + 59)
    sign(claims, header: {alg: "EdDSA", typ: "ap-host-suspend+jwt"})
  end

  def parse_sse(body)
    body.split("\n\n").reject(&:empty?).map do |chunk|
      frame = {}
      chunk.each_line do |line|
        key, value = line.chomp.split(": ", 2)
        case key
        when "id" then frame[:id] = value
        when "event" then frame[:event] = value
        when "data" then frame[:data] = JSON.parse(value)
        end
      end
      frame
    end
  end
end
