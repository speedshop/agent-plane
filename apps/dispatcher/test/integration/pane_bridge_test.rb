require "test_helper"
require "base64"
require "timeout"

class PaneBridgeTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  PANE_BRIDGE_BIN = File.expand_path("../../bin/ap-pane-bridge", __dir__).freeze
  PANE_TOKEN = Base64.urlsafe_encode64(SecureRandom.random_bytes(64), padding: false)

  setup do
    [SessionEvent, SessionInvocation, SessionState, SessionUsage, TranscriptEntry, HostedPlacement, SandboxOperation].each(&:delete_all)
  end

  teardown do
    InvocationBridge.wait_all(timeout: 5.0)
    [SessionEvent, SessionInvocation, SessionState, SessionUsage, TranscriptEntry, HostedPlacement, SandboxOperation].each(&:delete_all)
  end

  test "validates DISPATCHER_PANE_URL and proxies session pane exchanges over HTTP" do
    assert_raises(ArgumentError) do
      configure("http://127.0.0.1:1", "DISPATCHER_PANE_URL" => "http://provisioner.example.com:4060")
    end
    assert_raises(ArgumentError) do
      configure("http://127.0.0.1:1", "DISPATCHER_PANE_URL" => "https://provisioner.example.com:4060/v1")
    end
    assert_raises(ArgumentError) do
      configure("http://127.0.0.1:1", "DISPATCHER_PANE_URL" => "https://user:pass@provisioner.example.com:4060")
    end

    configure("http://127.0.0.1:1", "DISPATCHER_PANE_URL" => "https://provisioner.internal:4060/")
    assert_equal "https://provisioner.internal:4060", Rails.application.config.x.dispatcher.pane_url
    assert Rails.application.config.x.dispatcher.pane_configured?

    session_id = "a" * 32
    harness_id = "b" * 32

    with_broker do
      with_pane_server(unix: false) do |pane_target, pane_requests, pane_replies|
        broker_url = Rails.application.config.x.dispatcher.broker_uri.to_s.sub(%r{/v1/sandboxes\z}, "")
        configure(broker_url, "DISPATCHER_PANE_URL" => pane_target)

        create_running_session(
          session_id: session_id,
          harness_id: harness_id,
          operation_id: "c" * 32,
          harness: "pi",
          interface: "rpc",
          model_id: "openai/gpt-5.4"
        )

        reply 200, {"harness_id" => harness_id, "status" => "running", "pane_token" => PANE_TOKEN}
        frame = {"offset" => 6, "data" => Base64.urlsafe_encode64("hi", padding: false), "closed" => false}
        pane_replies << [200, frame]

        post "/v1/sessions/#{session_id}/pane",
          params: {harness_id: harness_id, input: Base64.urlsafe_encode64("ok", padding: false), offset: 4, eof: false},
          headers: AUTH,
          as: :json

        assert_response :ok
        assert_equal frame, response.parsed_body

        req = pane_requests.pop(true)
        assert_equal "POST", req[:method]
        assert_equal "/v1/harnesses/#{harness_id}/pane", req[:path]
        assert_equal "Bearer #{PANE_TOKEN}", req[:headers]["authorization"]
        assert_equal({"input" => Base64.urlsafe_encode64("ok", padding: false), "offset" => 4, "eof" => false}, JSON.parse(req[:body]))
      end
    end
  end

  test "delivers prompts end-to-end via ap-pane-bridge and ap-adapter.mjs over DISPATCHER_PANE_URL for pi, claude, codex, and agy" do
    specs = [
      {
        harness: "pi",
        interface: "rpc",
        model: "openai/gpt-5.4",
        expected_eof: false,
        expected_input: ->(prompt, inv_id) { "#{JSON.generate(type: "prompt", message: prompt, ap_invocation_id: inv_id)}\n" },
        chunks: [
          "#{JSON.generate(type: "agent_start")}\n",
          "#{JSON.generate(type: "message_update", assistantMessageEvent: {type: "text_delta", delta: "Hello from pi!"})}\n",
          "#{JSON.generate(type: "agent_end", usage: {input_tokens: 10, output_tokens: 5})}\n"
        ],
        close_on_last: false
      },
      {
        harness: "claude",
        interface: "stream-json",
        model: "anthropic/claude-opus-4-6",
        expected_eof: false,
        expected_input: ->(prompt, inv_id) { "#{JSON.generate(type: "user", message: {role: "user", content: prompt}, ap_invocation_id: inv_id)}\n" },
        chunks: [
          "#{JSON.generate(type: "system", subtype: "init")}\n",
          "#{JSON.generate(type: "stream_event", event: {type: "content_block_delta", delta: {type: "text_delta", text: "Hello from claude!"}})}\n",
          "#{JSON.generate(type: "result", is_error: false, usage: {input_tokens: 20, output_tokens: 8})}\n"
        ],
        close_on_last: false
      },
      {
        harness: "codex",
        interface: "stream-json",
        model: "openai/gpt-5.4",
        expected_eof: false,
        expected_input: ->(prompt, inv_id) { "#{JSON.generate(type: "prompt", message: prompt, ap_invocation_id: inv_id)}\n" },
        chunks: [
          "#{JSON.generate(type: "turn.started")}\n",
          "#{JSON.generate(type: "item.delta", item_id: "m1", delta: "Hello from codex!")}\n",
          "#{JSON.generate(type: "turn.completed", usage: {input_tokens: 30, output_tokens: 12})}\n"
        ],
        close_on_last: false
      },
      {
        harness: "agy",
        interface: "rpc",
        model: "google/gemini-3-pro",
        expected_eof: false,
        expected_input: ->(prompt, inv_id) { "#{JSON.generate(type: "user", message: {role: "user", content: prompt}, ap_invocation_id: inv_id)}\n" },
        chunks: [
          "#{JSON.generate(type: "turn_start")}\n",
          "#{JSON.generate(type: "text_delta", text: "Hello from agy!")}\n",
          "#{JSON.generate(type: "invocation_complete", usage: {input_tokens: 15, output_tokens: 6})}\n"
        ],
        close_on_last: false
      }
    ]

    with_broker do
      with_pane_server(unix: false) do |pane_url, pane_requests, pane_replies|
        broker_url = Rails.application.config.x.dispatcher.broker_uri.to_s.sub(%r{/v1/sandboxes\z}, "")
        configure(
          broker_url,
          "DISPATCHER_PANE_URL" => pane_url,
          "DISPATCHER_HARNESS_BRIDGE_CMD" => PANE_BRIDGE_BIN
        )

        specs.each_with_index do |spec, idx|
          session_id = "%032x" % (idx + 500)
          harness_id = "%032x" % (idx + 600)
          operation_id = "%032x" % (idx + 700)
          create_running_session(
            session_id: session_id,
            harness_id: harness_id,
            operation_id: operation_id,
            harness: spec[:harness],
            interface: spec[:interface],
            model_id: spec[:model]
          )

          reply 200, {"harness_id" => harness_id, "status" => "running", "pane_token" => PANE_TOKEN}

          offset = 0
          pane_replies << [200, {"offset" => 0, "data" => "", "closed" => false}]
          spec[:chunks].each_with_index do |chunk, chunk_idx|
            offset += chunk.bytesize
            closed = spec[:close_on_last] && chunk_idx == spec[:chunks].size - 1
            pane_replies << [200, {"offset" => offset, "data" => Base64.urlsafe_encode64(chunk, padding: false), "closed" => closed}]
          end

          prompt = "Live prompt for #{spec[:harness]}"
          post "/v1/sessions/#{session_id}/invocations",
            params: {prompt: prompt, model: spec[:model]},
            headers: AUTH,
            as: :json
          assert_response :created
          inv_id = response.parsed_body["invocation_id"]

          wait_until(timeout: 20.0, context: -> { "harness=#{spec[:harness]} pane_requests=#{pane_requests.size} events=#{SessionEvent.where(session_id: session_id).pluck(:event_type).inspect}" }) do
            get "/v1/sessions/#{session_id}/state", headers: AUTH
            response.parsed_body.dig("current", "state") == "finished"
          end
          InvocationBridge.wait_all(timeout: 5.0)

          requests = []
          requests << pane_requests.pop(true) until pane_requests.empty?
          assert_equal spec[:chunks].size + 1, requests.size

          first = requests.first
          assert_equal "/v1/harnesses/#{harness_id}/pane", first[:path]
          assert_equal "Bearer #{PANE_TOKEN}", first[:headers]["authorization"]
          first_body = JSON.parse(first[:body])
          assert_nil first_body["offset"]
          assert_equal spec[:expected_eof], first_body["eof"]
          assert_equal spec[:expected_input].call(prompt, inv_id), Base64.urlsafe_decode64(first_body["input"])

          expected_offset = 0
          requests[1..].each_with_index do |poll, poll_idx|
            poll_body = JSON.parse(poll[:body])
            assert_equal expected_offset, poll_body["offset"]
            assert_equal "", poll_body["input"]
            assert_equal false, poll_body["eof"]
            expected_offset += spec[:chunks][poll_idx].bytesize
          end

          get "/v1/sessions/#{session_id}/transcript", headers: AUTH
          assert_response :ok
          entries = response.parsed_body["entries"]
          assert_equal %w[user_prompt assistant_message], entries.map { |e| e["kind"] }
          assert_equal "Hello from #{spec[:harness]}!", entries[1].dig("payload", "text")
        end
      end
    end
  end

  test "delivers prompts over DISPATCHER_PANE_SOCKET and records failure when pane returns 410" do
    with_broker do
      with_pane_server(unix: true) do |pane_socket, pane_requests, pane_replies|
        broker_url = Rails.application.config.x.dispatcher.broker_uri.to_s.sub(%r{/v1/sandboxes\z}, "")
        configure(
          broker_url,
          "DISPATCHER_PANE_SOCKET" => pane_socket,
          "DISPATCHER_HARNESS_BRIDGE_CMD" => PANE_BRIDGE_BIN
        )

        session_id = "1" * 32
        harness_id = "2" * 32
        create_running_session(
          session_id: session_id,
          harness_id: harness_id,
          operation_id: "3" * 32,
          harness: "pi",
          interface: "rpc",
          model_id: "openai/gpt-5.4"
        )
        history = [
          {type: "message_end", ap_invocation_id: "a" * 32, message: {role: "user", content: "Already recorded"}},
          {type: "message_end", message: {role: "user", content: [{type: "text", text: "First prompt"}]}},
          {type: "message_update", assistantMessageEvent: {type: "text_delta", delta: "First reply"}},
          {type: "message_end", message: {role: "assistant", content: [{type: "text", text: "First reply"}]}},
          {type: "agent_end"}
        ].map { |event| "#{JSON.generate(event)}\n" }.join
        split = history.rindex("First reply") + 3
        [[0, split], [split, history.bytesize], [0, history.bytesize]].each do |start, finish|
          reply 200, {"harness_id" => harness_id, "status" => "running", "pane_token" => PANE_TOKEN}
          data = Base64.urlsafe_encode64(history.byteslice(start...finish), padding: false)
          pane_replies << [200, {"offset" => finish, "data" => data, "closed" => false}]
          post "/v1/sessions/#{session_id}/pane",
            params: {harness_id: harness_id, input: "", offset: start, eof: false}, headers: AUTH, as: :json
          assert_response :ok
          pane_requests.pop(true)
        end

        pane_replies << [200, {"offset" => history.bytesize, "data" => Base64.urlsafe_encode64(history, padding: false), "closed" => false}]
        reply 200, {"harness_id" => harness_id, "status" => "running", "pane_token" => PANE_TOKEN}
        out = "#{JSON.generate(type: "message_update", assistantMessageEvent: {type: "text_delta", delta: "Unix ok"})}\n#{JSON.generate(type: "agent_end")}\n"
        pane_replies << [200, {"offset" => history.bytesize + out.bytesize, "data" => Base64.urlsafe_encode64(out, padding: false), "closed" => false}]

        post "/v1/sessions/#{session_id}/invocations",
          params: {prompt: "Over unix socket"},
          headers: AUTH,
          as: :json
        assert_response :created

        wait_until(timeout: 10.0) do
          get "/v1/sessions/#{session_id}/state", headers: AUTH
          response.parsed_body.dig("current", "state") == "finished"
        end
        get "/v1/sessions/#{session_id}/transcript", headers: AUTH
        assert_response :ok
        assert_equal ["First prompt", "First reply", "Over unix socket", "Unix ok"],
          response.parsed_body["entries"].map { |entry| entry["payload"]["prompt"] || entry["payload"]["text"] }
        assert_equal 2, pane_requests.size
        assert_empty JSON.parse(pane_requests.pop(true)[:body])["input"]
        assert_equal history.bytesize, JSON.parse(pane_requests.pop(true)[:body])["offset"]

        fail_session_id = "4" * 32
        fail_harness_id = "5" * 32
        create_running_session(
          session_id: fail_session_id,
          harness_id: fail_harness_id,
          operation_id: "6" * 32,
          harness: "pi",
          interface: "rpc",
          model_id: "openai/gpt-5.4"
        )
        reply 200, {"harness_id" => fail_harness_id, "status" => "running", "pane_token" => PANE_TOKEN}
        pane_replies << [410, {"error" => "gone"}]

        post "/v1/sessions/#{fail_session_id}/invocations",
          params: {prompt: "Expect failure"},
          headers: AUTH,
          as: :json
        assert_response :created

        wait_until(timeout: 10.0) do
          get "/v1/sessions/#{fail_session_id}/state", headers: AUTH
          response.parsed_body.dig("current", "state") == "failed"
        end
      end
    end
  end

  test "polls pane_token while harness is starting, fails immediately when exited, and fails on startup timeout" do
    InvocationBridge.pane_ready_poll_interval_seconds = 0.05
    InvocationBridge.pane_ready_timeout_seconds = 0.3

    with_broker do
      with_pane_server(unix: false) do |pane_url, pane_requests, pane_replies|
        broker_url = Rails.application.config.x.dispatcher.broker_uri.to_s.sub(%r{/v1/sandboxes\z}, "")
        configure(
          broker_url,
          "DISPATCHER_PANE_URL" => pane_url,
          "DISPATCHER_HARNESS_BRIDGE_CMD" => PANE_BRIDGE_BIN
        )

        session_id = "7" * 32
        harness_id = "8" * 32
        create_running_session(
          session_id: session_id,
          harness_id: harness_id,
          operation_id: "9" * 32,
          harness: "pi",
          interface: "rpc",
          model_id: "openai/gpt-5.4",
          status: "starting"
        )

        reply 200, {"harness_id" => harness_id, "status" => "starting"}
        reply 200, {"harness_id" => harness_id, "status" => "starting"}
        reply 200, {"harness_id" => harness_id, "status" => "running", "pane_token" => PANE_TOKEN}

        pi_err_out = [
          JSON.generate(type: "agent_start"),
          JSON.generate(type: "message_end", message: {role: "assistant", stopReason: "error", errorMessage: "502 Bad Gateway"}),
          JSON.generate(type: "agent_end", messages: [{role: "assistant", stopReason: "error", errorMessage: "502 Bad Gateway"}])
        ].join("\n") + "\n"
        pane_replies << [200, {"offset" => pi_err_out.bytesize, "data" => Base64.urlsafe_encode64(pi_err_out, padding: false), "closed" => false}]

        post "/v1/sessions/#{session_id}/invocations",
          params: {prompt: "Cold start prompt"},
          headers: AUTH,
          as: :json
        assert_response :created

        wait_until(timeout: 10.0) do
          get "/v1/sessions/#{session_id}/state", headers: AUTH
          response.parsed_body.dig("current", "state") == "finished"
        end

        assert_equal 1, pane_requests.size
        pane_requests.pop(true)

        events = SessionEvent.where(session_id: session_id).order(:sequence).to_a
        starting_events = events.select { |e| e.event_type == "state_change" && e.payload["state"] == "starting" }
        assert_equal 1, starting_events.size
        error_events = events.select { |e| e.event_type == "error" }
        assert_equal ["502 Bad Gateway"], error_events.map { |e| e.payload["message"] }

        exited_session_id = "a" * 31 + "1"
        exited_harness_id = "b" * 31 + "1"
        create_running_session(
          session_id: exited_session_id,
          harness_id: exited_harness_id,
          operation_id: "c" * 31 + "1",
          harness: "pi",
          interface: "rpc",
          model_id: "openai/gpt-5.4",
          status: "starting"
        )
        reply 200, {"harness_id" => exited_harness_id, "status" => "exited"}

        post "/v1/sessions/#{exited_session_id}/invocations",
          params: {prompt: "Dead harness prompt"},
          headers: AUTH,
          as: :json
        assert_response :created

        wait_until(timeout: 5.0) do
          get "/v1/sessions/#{exited_session_id}/state", headers: AUTH
          response.parsed_body.dig("current", "state") == "failed"
        end
        exited_errors = SessionEvent.where(session_id: exited_session_id, event_type: "error").order(:sequence).to_a
        assert_match(/exited/, exited_errors.last.payload["message"])

        timeout_session_id = "d" * 31 + "1"
        timeout_harness_id = "e" * 31 + "1"
        create_running_session(
          session_id: timeout_session_id,
          harness_id: timeout_harness_id,
          operation_id: "f" * 31 + "1",
          harness: "pi",
          interface: "rpc",
          model_id: "openai/gpt-5.4",
          status: "starting"
        )
        20.times { reply 200, {"harness_id" => timeout_harness_id, "status" => "starting"} }

        post "/v1/sessions/#{timeout_session_id}/invocations",
          params: {prompt: "Timeout prompt"},
          headers: AUTH,
          as: :json
        assert_response :created

        wait_until(timeout: 5.0) do
          get "/v1/sessions/#{timeout_session_id}/state", headers: AUTH
          response.parsed_body.dig("current", "state") == "failed"
        end
        timeout_errors = SessionEvent.where(session_id: timeout_session_id, event_type: "error").order(:sequence).to_a
        assert_match(/Timed out waiting for harness/, timeout_errors.last.payload["message"])
      end
    end
  ensure
    InvocationBridge.pane_ready_poll_interval_seconds = nil
    InvocationBridge.pane_ready_timeout_seconds = nil
  end

  test "ap-pane-bridge retries transient 502, 503, and dropped connections mid-turn without losing output or offset" do
    with_broker do
      with_pane_server(unix: false) do |pane_url, pane_requests, pane_replies|
        broker_url = Rails.application.config.x.dispatcher.broker_uri.to_s.sub(%r{/v1/sandboxes\z}, "")
        configure(
          broker_url,
          "DISPATCHER_PANE_URL" => pane_url,
          "DISPATCHER_HARNESS_BRIDGE_CMD" => PANE_BRIDGE_BIN
        )

        session_id = "8" * 32
        harness_id = "9" * 32
        create_running_session(
          session_id: session_id,
          harness_id: harness_id,
          operation_id: "0" * 32,
          harness: "pi",
          interface: "rpc",
          model_id: "openai/gpt-5.4"
        )

        reply 200, {"harness_id" => harness_id, "status" => "running", "pane_token" => PANE_TOKEN}

        chunk1 = "#{JSON.generate(type: "agent_start")}\n#{JSON.generate(type: "message_update", assistantMessageEvent: {type: "text_delta", delta: "Before restart, "})}\n"
        chunk2 = "#{JSON.generate(type: "message_update", assistantMessageEvent: {type: "text_delta", delta: "after restart!"})}\n"
        chunk3 = "#{JSON.generate(type: "agent_end", usage: {input_tokens: 12, output_tokens: 6})}\n"

        pane_replies << [200, {"offset" => 0, "data" => "", "closed" => false}]
        pane_replies << [200, {"offset" => chunk1.bytesize, "data" => Base64.urlsafe_encode64(chunk1, padding: false), "closed" => false}]
        pane_replies << [502, {"error" => "bad_gateway"}]
        pane_replies << [503, {"error" => "service_unavailable"}]
        pane_replies << [:drop, nil]
        pane_replies << [200, {"offset" => chunk1.bytesize + chunk2.bytesize, "data" => Base64.urlsafe_encode64(chunk2, padding: false), "closed" => false}]
        pane_replies << [200, {"offset" => chunk1.bytesize + chunk2.bytesize + chunk3.bytesize, "data" => Base64.urlsafe_encode64(chunk3, padding: false), "closed" => false}]

        post "/v1/sessions/#{session_id}/invocations",
          params: {prompt: "Ride through provisioner restart", model: "openai/gpt-5.4"},
          headers: AUTH,
          as: :json
        assert_response :created

        wait_until(timeout: 20.0, context: -> { "pane_requests=#{pane_requests.size} events=#{SessionEvent.where(session_id: session_id).pluck(:event_type).inspect}" }) do
          get "/v1/sessions/#{session_id}/state", headers: AUTH
          response.parsed_body.dig("current", "state") == "finished"
        end
        InvocationBridge.wait_all(timeout: 5.0)

        requests = []
        requests << pane_requests.pop(true) until pane_requests.empty?
        assert_equal 7, requests.size

        retried_offsets = requests[2..5].map { |req| JSON.parse(req[:body])["offset"] }
        assert_equal [chunk1.bytesize] * 4, retried_offsets

        assert_equal chunk1.bytesize + chunk2.bytesize, JSON.parse(requests[6][:body])["offset"]

        get "/v1/sessions/#{session_id}/transcript", headers: AUTH
        assert_response :ok
        entries = response.parsed_body["entries"]
        assert_equal %w[user_prompt assistant_message], entries.map { |e| e["kind"] }
        assert_equal "Before restart, after restart!", entries[1].dig("payload", "text")
      end
    end
  end

  test "forwards model switch to harness on Turn 1 when invocation model differs from boot model (SWARM5-007, SWARM6-001)" do
    with_broker do
      with_pane_server(unix: false) do |pane_url, pane_requests, pane_replies|
        broker_url = Rails.application.config.x.dispatcher.broker_uri.to_s.sub(%r{/v1/sandboxes\z}, "")
        configure(
          broker_url,
          "DISPATCHER_PANE_URL" => pane_url,
          "DISPATCHER_HARNESS_BRIDGE_CMD" => PANE_BRIDGE_BIN
        )

        cases = [
          {
            harness: "pi",
            session_id: "a" * 31 + "1",
            harness_id: "b" * 31 + "1",
            operation_id: "c" * 31 + "1",
            boot_model: "gemini-4-neon",
            target_model: "claude-sonnet-5-5",
            reply_chunk: "#{JSON.generate(type: "agent_start")}\n#{JSON.generate(type: "message_update", assistantMessageEvent: {type: "text_delta", delta: "72"})}\n#{JSON.generate(type: "agent_end", usage: {input_tokens: 10, output_tokens: 2})}\n"
          },
          {
            harness: "codex",
            session_id: "a" * 31 + "2",
            harness_id: "b" * 31 + "2",
            operation_id: "c" * 31 + "2",
            boot_model: "gpt-6.3-astra",
            target_model: "gpt-6.1-terra",
            reply_chunk: "#{JSON.generate(type: "thread.started", thread_id: "thread_1")}\n#{JSON.generate(type: "item.completed", item: {type: "agent_message", text: "54"})}\n#{JSON.generate(type: "turn.completed", usage: {input_tokens: 10, output_tokens: 2})}\n"
          }
        ]

        cases.each do |tc|
          create_running_session(
            session_id: tc[:session_id],
            harness_id: tc[:harness_id],
            operation_id: tc[:operation_id],
            harness: tc[:harness],
            interface: "rpc",
            model_id: tc[:boot_model]
          )

          reply 200, {"harness_id" => tc[:harness_id], "model_id" => tc[:target_model]}
          reply 200, {"harness_id" => tc[:harness_id], "status" => "running", "pane_token" => PANE_TOKEN}
          pane_replies << [200, {"offset" => tc[:reply_chunk].bytesize, "data" => Base64.urlsafe_encode64(tc[:reply_chunk], padding: false), "closed" => false}]

          post "/v1/sessions/#{tc[:session_id]}/invocations",
            params: {prompt: "What is 6 * 9?", model: tc[:target_model], thinking_level: "low"},
            headers: AUTH,
            as: :json
          assert_response :created

          wait_until(timeout: 10.0) do
            get "/v1/sessions/#{tc[:session_id]}/state", headers: AUTH
            response.parsed_body.dig("current", "state") == "finished"
          end
          InvocationBridge.wait_all(timeout: 5.0)

          req = pane_requests.pop(true)
          decoded_input = Base64.urlsafe_decode64(JSON.parse(req[:body]).fetch("input"))
          lines = decoded_input.lines.map { |l| JSON.parse(l) }

          if tc[:harness] == "pi"
            set_model = lines.find { |l| l["type"] == "set_model" }
            assert_not_nil set_model, "expected pi Turn 1 input to include set_model, got: #{lines.inspect}"
            assert_equal tc[:target_model], set_model["modelId"]
          else
            prompt_cmd = lines.find { |l| l["type"] == "prompt" }
            assert_not_nil prompt_cmd
            assert_equal tc[:target_model], prompt_cmd["model"], "expected codex Turn 1 prompt to include model=#{tc[:target_model]}, got: #{prompt_cmd.inspect}"
          end
        end
      end
    end
  end

  test "streams thinking_delta events and forwards thinking_level to pi, codex, and agy over ap-pane-bridge" do
    with_broker do
      with_pane_server(unix: false) do |pane_url, pane_requests, pane_replies|
        broker_url = Rails.application.config.x.dispatcher.broker_uri.to_s.sub(%r{/v1/sandboxes\z}, "")
        configure(
          broker_url,
          "DISPATCHER_PANE_URL" => pane_url,
          "DISPATCHER_HARNESS_BRIDGE_CMD" => PANE_BRIDGE_BIN
        )

        pi_session = "a" * 32
        pi_harness = "b" * 32
        create_running_session(
          session_id: pi_session,
          harness_id: pi_harness,
          operation_id: "c" * 32,
          harness: "pi",
          interface: "rpc",
          model_id: "openai/gpt-5.4"
        )
        reply 200, {"harness_id" => pi_harness, "status" => "running", "pane_token" => PANE_TOKEN}
        pi_chunks = [
          "#{JSON.generate(type: "response", command: "set_thinking_level", success: true)}\n",
          "#{JSON.generate(type: "message_update", assistantMessageEvent: {type: "thinking_delta", delta: "Working through it..."})}\n",
          "#{JSON.generate(type: "message_update", assistantMessageEvent: {type: "text_delta", delta: "Done."})}\n",
          "#{JSON.generate(type: "agent_end")}\n"
        ]
        offset = 0
        pane_replies << [200, {"offset" => 0, "data" => "", "closed" => false}]
        pi_chunks.each do |chunk|
          offset += chunk.bytesize
          pane_replies << [200, {"offset" => offset, "data" => Base64.urlsafe_encode64(chunk, padding: false), "closed" => false}]
        end

        post "/v1/sessions/#{pi_session}/invocations",
          params: {prompt: "Think carefully", model: "openai/gpt-5.4", thinking_level: "high"},
          headers: AUTH,
          as: :json
        assert_response :created
        pi_inv_id = response.parsed_body["invocation_id"]

        wait_until(timeout: 15.0) do
          get "/v1/sessions/#{pi_session}/state", headers: AUTH
          response.parsed_body.dig("current", "state") == "finished"
        end
        InvocationBridge.wait_all(timeout: 5.0)

        pi_first = JSON.parse(pane_requests.pop(true)[:body])
        pane_requests.pop(true) until pane_requests.empty?
        expected_pi_input = "#{JSON.generate(type: "set_thinking_level", level: "high")}\n#{JSON.generate(type: "prompt", message: "Think carefully", ap_invocation_id: pi_inv_id)}\n"
        assert_equal expected_pi_input, Base64.urlsafe_decode64(pi_first["input"])

        get "/v1/sessions/#{pi_session}/events", headers: AUTH
        assert_response :ok
        thinking_events = response.parsed_body["events"].select { |e| e["type"] == "thinking_delta" }
        assert_equal ["Working through it..."], thinking_events.map { |e| e.dig("payload", "text") }

        codex_session = "d" * 32
        codex_harness = "e" * 32
        create_running_session(
          session_id: codex_session,
          harness_id: codex_harness,
          operation_id: "f" * 32,
          harness: "codex",
          interface: "rpc",
          model_id: "openai/gpt-5.4"
        )
        reply 200, {"harness_id" => codex_harness, "status" => "running", "pane_token" => PANE_TOKEN}
        codex_out = [
          JSON.generate(type: "response.reasoning_summary_text.delta", item_id: "r1", delta: "Inspecting files"),
          JSON.generate(type: "item.delta", item_id: "m1", delta: "All good"),
          JSON.generate(type: "turn.completed")
        ].join("\n") + "\n"
        pane_replies << [200, {"offset" => codex_out.bytesize, "data" => Base64.urlsafe_encode64(codex_out, padding: false), "closed" => false}]

        post "/v1/sessions/#{codex_session}/invocations",
          params: {prompt: "Check repo", model: "openai/gpt-5.4", thinking_level: "xhigh"},
          headers: AUTH,
          as: :json
        assert_response :created
        codex_inv_id = response.parsed_body["invocation_id"]

        wait_until(timeout: 15.0) do
          get "/v1/sessions/#{codex_session}/state", headers: AUTH
          response.parsed_body.dig("current", "state") == "finished"
        end
        InvocationBridge.wait_all(timeout: 5.0)

        codex_first = JSON.parse(pane_requests.pop(true)[:body])
        pane_requests.pop(true) until pane_requests.empty?
        expected_codex_input = "#{JSON.generate(type: "prompt", message: "Check repo", ap_invocation_id: codex_inv_id, thinking_level: "xhigh")}\n"
        assert_equal expected_codex_input, Base64.urlsafe_decode64(codex_first["input"])

        get "/v1/sessions/#{codex_session}/events", headers: AUTH
        assert_response :ok
        codex_thinking = response.parsed_body["events"].select { |e| e["type"] == "thinking_delta" }
        assert_equal ["Inspecting files"], codex_thinking.map { |e| e.dig("payload", "text") }

        agy_session = "1" * 31 + "a"
        agy_harness = "2" * 31 + "a"
        create_running_session(
          session_id: agy_session,
          harness_id: agy_harness,
          operation_id: "3" * 31 + "a",
          harness: "agy",
          interface: "rpc",
          model_id: "google/gemini-3.8-flash"
        )
        reply 200, {"harness_id" => agy_harness, "status" => "running", "pane_token" => PANE_TOKEN}
        agy_out = [
          JSON.generate(type: "thinking_delta", text: "Checking flash"),
          JSON.generate(type: "text_delta", text: "Flash ok"),
          JSON.generate(type: "invocation_complete")
        ].join("\n") + "\n"
        pane_replies << [200, {"offset" => agy_out.bytesize, "data" => Base64.urlsafe_encode64(agy_out, padding: false), "closed" => false}]

        post "/v1/sessions/#{agy_session}/invocations",
          params: {prompt: "Check agy", model: "google/gemini-3.8-flash", thinking_level: "low"},
          headers: AUTH,
          as: :json
        assert_response :created
        agy_inv_id = response.parsed_body["invocation_id"]

        wait_until(timeout: 15.0) do
          get "/v1/sessions/#{agy_session}/state", headers: AUTH
          response.parsed_body.dig("current", "state") == "finished"
        end
        InvocationBridge.wait_all(timeout: 5.0)

        agy_first = JSON.parse(pane_requests.pop(true)[:body])
        pane_requests.pop(true) until pane_requests.empty?
        expected_agy_input = "#{JSON.generate(type: "user", message: {role: "user", content: "Check agy"}, ap_invocation_id: agy_inv_id, thinking_level: "low")}\n"
        assert_equal expected_agy_input, Base64.urlsafe_decode64(agy_first["input"])

        get "/v1/sessions/#{agy_session}/events", headers: AUTH
        assert_response :ok
        agy_thinking = response.parsed_body["events"].select { |e| e["type"] == "thinking_delta" }
        assert_equal ["Checking flash"], agy_thinking.map { |e| e.dig("payload", "text") }
      end
    end
  end

  test "fences ap-pane-bridge events by ap_invocation_id and preserves unexecuted rapid-steer followups" do
    with_broker do
      with_pane_server(unix: false) do |pane_url, pane_requests, pane_replies|
        broker_url = Rails.application.config.x.dispatcher.broker_uri.to_s.sub(%r{/v1/sandboxes\z}, "")
        configure(
          broker_url,
          "DISPATCHER_PANE_URL" => pane_url,
          "DISPATCHER_HARNESS_BRIDGE_CMD" => PANE_BRIDGE_BIN
        )

        session_id = "c" * 31 + "1"
        harness_id = "d" * 31 + "1"
        create_running_session(
          session_id: session_id,
          harness_id: harness_id,
          operation_id: "e" * 31 + "1",
          harness: "claude",
          interface: "stream-json",
          model_id: "claude-haiku-5-5"
        )

        cancelled_a = SessionInvocation.create!(
          owner: "operator",
          broker_id: "test-broker",
          session_id: session_id,
          harness_id: harness_id,
          harness: "claude",
          invocation_id: "a" * 32,
          prompt: "Followup A: include TOKEN_A",
          model: "claude-haiku-5-5",
          status: "cancelled"
        )

        reply 200, {"harness_id" => harness_id, "status" => "running", "pane_token" => PANE_TOKEN}

        stale_frame = [
          JSON.generate(type: "assistant", ap_invocation_id: cancelled_a.invocation_id, message: {content: [{type: "text", text: "STALE_A_ONLY"}]}),
          JSON.generate(type: "result", subtype: "success", ap_invocation_id: cancelled_a.invocation_id, result: "STALE_A_ONLY")
        ].join("\n") + "\n"
        pane_replies << [200, {"offset" => 0, "data" => "", "closed" => false}]
        pane_replies << [200, {"offset" => stale_frame.bytesize, "data" => Base64.urlsafe_encode64(stale_frame, padding: false), "closed" => false}]

        post "/v1/sessions/#{session_id}/invocations",
          params: {prompt: "Followup B: include TOKEN_B", model: "claude-haiku-5-5"},
          headers: AUTH,
          as: :json
        assert_response :created
        inv_b_id = response.parsed_body["invocation_id"]

        fresh_frame = [
          JSON.generate(type: "assistant", ap_invocation_id: inv_b_id, message: {content: [{type: "text", text: "TOKEN_A TOKEN_B"}]}),
          JSON.generate(type: "result", subtype: "success", ap_invocation_id: inv_b_id, result: "TOKEN_A TOKEN_B")
        ].join("\n") + "\n"
        pane_replies << [200, {"offset" => stale_frame.bytesize + fresh_frame.bytesize, "data" => Base64.urlsafe_encode64(fresh_frame, padding: false), "closed" => false}]

        wait_until(timeout: 15.0) do
          get "/v1/sessions/#{session_id}/state", headers: AUTH
          response.parsed_body.dig("current", "state") == "finished"
        end
        InvocationBridge.wait_all(timeout: 5.0)

        sent_payloads = []
        until pane_requests.empty?
          body = JSON.parse(pane_requests.pop(true)[:body])
          decoded = Base64.urlsafe_decode64(body["input"])
          sent_payloads << decoded unless decoded.empty?
        end
        prompt_msg = JSON.parse(sent_payloads.first.lines.last)
        assert_equal inv_b_id, prompt_msg["ap_invocation_id"]
        assert_includes prompt_msg.dig("message", "content"), "Followup A: include TOKEN_A"
        assert_includes prompt_msg.dig("message", "content"), "Followup B: include TOKEN_B"

        get "/v1/sessions/#{session_id}/events", headers: AUTH
        assert_response :ok
        texts = response.parsed_body["events"].select { |e| e["type"] == "text_delta" }.map { |e| e.dig("payload", "text") }.join
        assert_includes texts, "TOKEN_A TOKEN_B"
        refute_includes texts, "STALE_A_ONLY"
      end
    end
  end

  private

  def create_running_session(session_id:, harness_id:, operation_id:, harness:, interface:, model_id:, status: "running")
    HostedPlacement.create!(
      owner: "operator",
      broker_id: "test-broker",
      operation_id: operation_id,
      launch_digest: "0" * 64,
      project: "test-project",
      compartment: "test-compartment",
      policy_revision: "test-revision",
      repository: "owner/repo",
      session_id: session_id,
      harness: harness,
      interface: interface,
      model_id: model_id,
      harness_id: harness_id,
      status: status
    )
  end

  def with_pane_server(unix:)
    Dir.mktmpdir("ap-pane-", "/tmp") do |dir|
      path = File.join(dir, "pane.sock")
      server = unix ? UNIXServer.new(path) : TCPServer.new("127.0.0.1", 0)
      target = unix ? path : "http://127.0.0.1:#{server.addr[1]}"
      requests = Queue.new
      replies = Queue.new
      server_error = nil
      thread = Thread.new do
        loop do
          client = server.accept
          begin
            request_line = client.gets
            next unless request_line

            method, req_path = request_line.split(" ", 3)
            headers = {}
            while (line = client.gets) && line != "\r\n"
              key, value = line.split(":", 2)
              headers[key.downcase] = value.strip
            end
            body = client.read(headers.fetch("content-length", 0).to_i)
            requests << {method: method, path: req_path, headers: headers, body: body}
            status, payload = replies.pop
            next if status == :drop

            encoded = payload.is_a?(String) ? payload : JSON.generate(payload)
            client.write("HTTP/1.1 #{status} Test\r\nContent-Type: application/json\r\nContent-Length: #{encoded.bytesize}\r\nConnection: close\r\n\r\n#{encoded}")
          ensure
            client.close
          end
        end
      rescue IOError, Errno::EBADF
        server_error = $! unless server.closed?
      rescue => error
        server_error = error
      end
      yield target, requests, replies
    ensure
      server&.close unless server&.closed?
      thread&.kill
      thread&.join
      raise server_error if server_error && $!.nil?
    end
  end

  def wait_until(timeout: 5.0, context: nil)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      ActiveRecord::Base.connection.clear_query_cache
      return if yield
      if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
        extra = context ? " #{context.call}" : ""
        raise "Timed out waiting for condition after #{timeout}s (last status=#{response&.status}, body=#{response&.body.inspect}#{extra})"
      end

      sleep 0.05
    end
  end
end
