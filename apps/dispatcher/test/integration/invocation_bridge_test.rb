require "test_helper"
require "fileutils"

class InvocationBridgeTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false

  setup do
    [SessionTranscript, SessionEvent, SessionInvocation, SessionState, SessionUsage, TranscriptEntry, HostedPlacement, SandboxOperation].each(&:delete_all)
  end

  teardown do
    InvocationBridge.wait_all(timeout: 5.0)
    [SessionTranscript, SessionEvent, SessionInvocation, SessionState, SessionUsage, TranscriptEntry, HostedPlacement, SandboxOperation].each(&:delete_all)
  end

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze

  test "streams normalized events in-process across claude, pi, codex, and agy with state, usage, and encrypted transcript" do
    with_fake_harness do |script_path, capture_dir|
      with_broker do
        configure(
          "http://127.0.0.1:1",
          "DISPATCHER_HARNESS_BRIDGE_CMD" => "node #{script_path}"
        )

        [
          {harness: "claude", model: "anthropic/claude-opus-4-6", in_tok: 120, out_tok: 45, cache_tok: 30},
          {harness: "pi", model: "openai/gpt-5.4", in_tok: 210, out_tok: 60, cache_tok: 15},
          {harness: "codex", model: "openai/gpt-5.4", in_tok: 300, out_tok: 90, cache_tok: 50},
          {harness: "agy", model: "google/gemini-3-pro", in_tok: 180, out_tok: 75, cache_tok: 20}
        ].each_with_index do |spec, idx|
          session_id = "%032x" % (idx + 100)
          harness_id = "%032x" % (idx + 200)
          operation_id = "%032x" % (idx + 300)
          create_running_session(
            session_id: session_id,
            harness_id: harness_id,
            operation_id: operation_id,
            harness: spec[:harness],
            model_id: spec[:model]
          )

          secret_prompt = "secret-prompt-#{spec[:harness]}-#{idx}"
          post "/v1/sessions/#{session_id}/invocations",
            params: {
              prompt: secret_prompt,
              model: spec[:model],
              thinking_level: "high",
              attachments: [{"type" => "image", "media_type" => "image/png", "name" => "spec.png"}]
            },
            headers: AUTH,
            as: :json
          assert_response :created
          invocation_id = response.parsed_body.fetch("invocation_id")

          wait_until(timeout: 10.0) do
            get "/v1/sessions/#{session_id}/state", headers: AUTH
            response.parsed_body.dig("current", "state") == "finished"
          end

          captured = JSON.parse(File.read(File.join(capture_dir, "#{invocation_id}.json")))
          assert_equal spec[:harness], captured.dig("env", "AP_HARNESS")
          assert_equal session_id, captured.dig("env", "AP_SESSION_ID")
          assert_equal invocation_id, captured.dig("env", "AP_INVOCATION_ID")
          assert_equal spec[:model], captured.dig("env", "AP_MODEL")
          assert_equal "high", captured.dig("env", "AP_THINKING_LEVEL")
          assert_equal "owner/repo", captured.dig("env", "AP_REPOSITORY")
          assert_equal secret_prompt, captured.dig("stdin", "prompt")
          assert_equal 1, captured.dig("stdin", "attachments").size
          assert_equal spec[:harness], captured.dig("stdin", "harness")

          get "/v1/sessions/#{session_id}/events", headers: AUTH.merge("Accept" => "text/event-stream")
          assert_response :ok
          assert_includes response.content_type, "text/event-stream"
          frames = parse_sse(response.body)
          event_types = frames.map { |f| f[:event] }

          assert_includes event_types, "text_delta", "Expected text_delta for #{spec[:harness]}"
          assert_includes event_types, "tool_call", "Expected tool_call for #{spec[:harness]}"
          assert_includes event_types, "tool_result", "Expected tool_result for #{spec[:harness]}"
          assert_includes event_types, "invocation_complete", "Expected invocation_complete for #{spec[:harness]}"

          state_phases = frames
            .select { |f| f[:event] == "state_change" }
            .filter_map { |f| f[:data].dig("payload", "phase") }
          assert_includes state_phases, "starting_harness", "Expected starting_harness phase for #{spec[:harness]}"
          assert_includes state_phases, "harness_ready", "Expected harness_ready phase for #{spec[:harness]}"

          tool_call_frame = frames.find { |f| f[:event] == "tool_call" }
          assert_equal "edit", tool_call_frame[:data].dig("payload", "tool")
          assert_nil tool_call_frame[:data].dig("payload", "toolkit")
          assert_equal "app.rb", tool_call_frame[:data].dig("payload", "args", "path")

          tool_result_frame = frames.find { |f| f[:event] == "tool_result" }
          assert_equal "edit", tool_result_frame[:data].dig("payload", "tool")
          assert_equal "app.rb", tool_result_frame[:data].dig("payload", "diff", "path")
          assert_includes tool_result_frame[:data].dig("payload", "diff", "unified"), "-old"
          assert_includes tool_result_frame[:data].dig("payload", "diff", "unified"), "+new"

          get "/v1/sessions/#{session_id}/state", headers: AUTH
          assert_response :ok
          state_body = response.parsed_body
          assert_equal "finished", state_body.dig("current", "state")
          history_states = state_body["history"].map { |h| h["state"] }
          assert_equal "running", history_states.first
          assert_equal "finished", history_states.last

          get "/v1/sessions/#{session_id}/usage", headers: AUTH
          assert_response :ok
          usage_body = response.parsed_body
          assert_equal spec[:in_tok], usage_body["input_tokens"]
          assert_equal spec[:out_tok], usage_body["output_tokens"]
          assert_equal spec[:cache_tok], usage_body["cache_read_tokens"]

          get "/v1/sessions/#{session_id}/transcript", headers: AUTH
          assert_response :ok
          entries = response.parsed_body["entries"]
          assert_equal %w[user_prompt assistant_message], entries.map { |e| e["kind"] }
          assert_equal secret_prompt, entries[0].dig("payload", "prompt")
          assert_equal "Hello from #{spec[:harness]}!", entries[1].dig("payload", "text")
          assert_equal 1, entries[1].dig("payload", "tool_calls").size
          assert_equal "edit", entries[1].dig("payload", "tool_calls", 0, "tool")
          blocks = entries[1].dig("payload", "blocks")
          assert_kind_of Array, blocks
          assert_includes blocks.map { |b| b["type"] }, "tool_call"
          assert_includes blocks.map { |b| b["type"] }, "tool_result"
          assert_includes blocks.map { |b| b["type"] }, "text"
          assert_equal spec[:in_tok], entries[1].dig("payload", "usage", "input_tokens")
          assert_equal spec[:out_tok], entries[1].dig("payload", "usage", "output_tokens")

          raw_ciphertexts = ActiveRecord::Base.connection.select_values(
            "SELECT payload_ciphertext FROM transcript_entries WHERE session_id = '#{session_id}'"
          )
          assert_equal 2, raw_ciphertexts.size
          raw_ciphertexts.each do |cipher|
            refute_includes cipher, secret_prompt
            refute_includes cipher, "Hello from #{spec[:harness]}!"
          end
        end
      end
    end
  end

  test "cancels a slow running turn cleanly and leaves session ready for a follow-up invocation" do
    with_fake_harness do |script_path, capture_dir|
      with_broker do
        configure(
          "http://127.0.0.1:1",
          "DISPATCHER_HARNESS_BRIDGE_CMD" => "node #{script_path}"
        )

        session_id = "c" * 32
        create_running_session(
          session_id: session_id,
          harness_id: "d" * 32,
          operation_id: "e" * 32,
          harness: "claude",
          model_id: "anthropic/claude-sonnet-4-5"
        )

        post "/v1/sessions/#{session_id}/invocations",
          params: {prompt: "SLOW_TURN please wait"},
          headers: AUTH,
          as: :json
        assert_response :created
        slow_inv_id = response.parsed_body.fetch("invocation_id")

        pid_file = File.join(capture_dir, "#{slow_inv_id}.pid")
        wait_until(timeout: 5.0) { File.exist?(pid_file) && !File.read(pid_file).strip.empty? }
        child_pid = File.read(pid_file).strip.to_i
        assert child_pid.positive?

        wait_until(timeout: 5.0) do
          get "/v1/sessions/#{session_id}/events", headers: AUTH.merge("Accept" => "application/json")
          response.parsed_body["events"].any? { |e| e["type"] == "text_delta" }
        end

        post "/v1/sessions/#{session_id}/invocations/#{slow_inv_id}/cancel", headers: AUTH
        assert_response :ok
        assert_equal "cancelled", response.parsed_body["status"]
        refute InvocationBridge.active?(slow_inv_id)

        assert_raises(Errno::ESRCH) { Process.kill(0, child_pid) }

        post "/v1/sessions/#{session_id}/invocations",
          params: {prompt: "Normal follow-up turn"},
          headers: AUTH,
          as: :json
        assert_response :created
        followup_inv_id = response.parsed_body.fetch("invocation_id")

        wait_until(timeout: 10.0) do
          get "/v1/sessions/#{session_id}/state", headers: AUTH
          response.parsed_body.dig("current", "state") == "finished" &&
            response.parsed_body.dig("current", "invocation_id") == followup_inv_id
        end

        get "/v1/sessions/#{session_id}/invocations", headers: AUTH
        assert_response :ok
        by_id = response.parsed_body["invocations"].index_by { |i| i["invocation_id"] }
        assert_equal "cancelled", by_id.fetch(slow_inv_id)["status"]
        assert_equal "finished", by_id.fetch(followup_inv_id)["status"]
      end
    end
  end

  test "records failed state and error event when harness exits non-zero without invocation_complete" do
    with_fake_harness do |script_path, _capture_dir|
      with_broker do
        configure(
          "http://127.0.0.1:1",
          "DISPATCHER_HARNESS_BRIDGE_CMD" => "node #{script_path}"
        )

        session_id = "f" * 32
        create_running_session(
          session_id: session_id,
          harness_id: "1" * 32,
          operation_id: "2" * 32,
          harness: "codex",
          model_id: "openai/gpt-5.4"
        )

        post "/v1/sessions/#{session_id}/invocations",
          params: {prompt: "CRASH_TURN boom"},
          headers: AUTH,
          as: :json
        assert_response :created
        invocation_id = response.parsed_body.fetch("invocation_id")

        wait_until(timeout: 10.0) do
          get "/v1/sessions/#{session_id}/state", headers: AUTH
          response.parsed_body.dig("current", "state") == "failed"
        end

        get "/v1/sessions/#{session_id}/events", headers: AUTH.merge("Accept" => "application/json")
        assert_response :ok
        error_event = response.parsed_body["events"].find { |e| e["type"] == "error" }
        assert_not_nil error_event
        assert_equal invocation_id, error_event["invocation_id"]
        assert_equal 42, error_event.dig("payload", "exit_status")
      end
    end
  end

  test "does not double-count invocation_complete usage when broker already recorded request usage" do
    with_fake_harness do |script_path, _capture_dir|
      with_broker do
        configure(
          "http://127.0.0.1:1",
          "DISPATCHER_HARNESS_BRIDGE_CMD" => "node #{script_path}"
        )

        session_id = "f" * 32
        harness_id = "e" * 32
        operation_id = "d" * 32
        create_running_session(
          session_id: session_id,
          harness_id: harness_id,
          operation_id: operation_id,
          harness: "codex",
          model_id: "gpt-6.3-astra"
        )
        SessionUsage.record_delta!(
          owner: "operator",
          broker_id: "test-broker",
          session_id: session_id,
          deltas: {
            "input_tokens" => 50_000,
            "output_tokens" => 1_000,
            "cache_read_tokens" => 40_000,
            "cost_usd_micros" => 45_000,
            "request_count" => 3
          }
        )

        post "/v1/sessions/#{session_id}/invocations",
          params: {prompt: "hello", model: "gpt-6.3-astra"},
          headers: AUTH,
          as: :json
        assert_response :created

        wait_until(timeout: 10.0) do
          get "/v1/sessions/#{session_id}/state", headers: AUTH
          response.parsed_body.dig("current", "state") == "finished"
        end

        get "/v1/sessions/#{session_id}/usage", headers: AUTH
        assert_response :ok
        assert_equal 50_000, response.parsed_body["input_tokens"]
        assert_equal 1_000, response.parsed_body["output_tokens"]
        assert_equal 40_000, response.parsed_body["cache_read_tokens"]
        assert_equal 45_000, response.parsed_body["cost_usd_micros"]
        assert_equal 3, response.parsed_body["request_count"]
      end
    end
  end

  test "delivers raw user prompts verbatim without expanding $skill mentions" do
    with_fake_harness do |script_path, capture_dir|
      with_broker do
        configure(
          "http://127.0.0.1:1",
          "DISPATCHER_HARNESS_BRIDGE_CMD" => "node #{script_path}"
        )

        session_id = "c" * 32
        harness_id = "d" * 32
        operation_id = "e" * 32
        create_running_session(
          session_id: session_id,
          harness_id: harness_id,
          operation_id: operation_id,
          harness: "pi",
          model_id: "claude-sonnet-5-5"
        )
        placement = HostedPlacement.find_by!(session_id: session_id)
        TranscriptEntry.append!(
          owner: placement.owner,
          broker_id: placement.broker_id,
          session_id: session_id,
          kind: "system_context",
          payload: {
            "context" => {
              "skills" => ["grill-me", "pr"],
              "skills_content" => {
                "grill-me" => "---\nname: grill-me\ndescription: Relentless interview.\ndisable-model-invocation: true\n---\n\n# Grill Me\nAsk one hard question at a time.",
                "pr" => "---\nname: pr\ndescription: Write PR bodies.\n---\n\n# PR\nKeep it concise."
              }
            }
          }
        )

        raw_prompt = "$grill-me help me design auth\n\n```sh\n$pr\n```\nAlso ignore $not-granted."
        post "/v1/sessions/#{session_id}/invocations",
          params: {prompt: raw_prompt, model: "claude-sonnet-5-5"},
          headers: AUTH,
          as: :json
        assert_response :created
        invocation_id = response.parsed_body.fetch("invocation_id")

        wait_until(timeout: 10.0) do
          get "/v1/sessions/#{session_id}/state", headers: AUTH
          response.parsed_body.dig("current", "state") == "finished"
        end

        captured = JSON.parse(File.read(File.join(capture_dir, "#{invocation_id}.json")))
        delivered_prompt = captured.dig("stdin", "prompt")
        assert_equal raw_prompt, delivered_prompt
        refute_includes delivered_prompt, "<invoked_skill"

        user_entry = TranscriptEntry.where(session_id: session_id, kind: "user_prompt").last
        assert_equal raw_prompt, user_entry.decrypted_payload["prompt"]
      end
    end
  end

  test "normalizes thinking dedup, external toolkits, agy step_update, codex file_change/reconnects, and pi errors in-process without node" do
    Dir.mktmpdir("ap-ruby-harness-", "/tmp") do |dir|
      script_path = File.join(dir, "ruby_harness.rb")
      File.write(script_path, <<~RUBY)
        #!/usr/bin/env ruby
        require "json"
        $stdin.read
        emit = ->(obj) { $stdout.puts(JSON.generate(obj)); $stdout.flush }
        case ENV["AP_HARNESS"]
        when "pi"
          emit.call(type: "agent_start")
          emit.call(type: "turn_start")
          emit.call(type: "message_update", assistantMessageEvent: {type: "thinking_delta", delta: "step 1"})
          emit.call(type: "message_end", message: {role: "assistant", content: [{type: "thinking", thinking: "step 1"}]})
          emit.call(type: "extension_ui_request", method: "confirm")
          emit.call(type: "tool_execution_start", toolCallId: "pi_ext_1", toolName: "mcp__linear__list_issues", args: {team: "ENG"})
          emit.call(type: "tool_execution_end", toolCallId: "pi_ext_1", toolName: "mcp__linear__list_issues", result: {text: "ok"}, isError: false)
          emit.call(type: "agent_end", messages: [{stopReason: "error", errorMessage: "rate limit"}], usage: {input_tokens: 10, output_tokens: 5})
        when "claude"
          emit.call(type: "system", subtype: "init")
          emit.call(type: "stream_event", event: {type: "content_block_delta", delta: {type: "thinking_delta", thinking: "plan"}})
          emit.call(type: "assistant", message: {content: [{type: "thinking", thinking: "plan"}, {type: "text", text: "done"}]})
          emit.call(type: "permission_request")
          emit.call(type: "result", is_error: false, usage: {input_tokens: 11, output_tokens: 6})
        when "codex"
          emit.call(type: "turn.started")
          emit.call(type: "error", message: "Reconnecting... 1/3")
          emit.call(type: "item.started", item: {id: "fc_1", type: "file_change", kind: "create", path: "new.rb", after: "puts 1\\n"})
          emit.call(type: "item.completed", item: {id: "fc_1", type: "file_change", kind: "create", path: "new.rb", after: "puts 1\\n", summary: "Created new.rb"})
          emit.call(type: "turn.completed", usage: {input_tokens: 12, output_tokens: 7})
        when "agy"
          emit.call(event: "init")
          emit.call(event: "step_update", step_update: {
            step_index: 0,
            thinking_delta: "thinking",
            tool_info: {name: "mcp__github__get_pr", parameters: {number: 42}}
          })
          emit.call(event: "step_update", step_update: {
            step_index: 0,
            state: "DONE",
            tool_info: {name: "mcp__github__get_pr", output: "merged"}
          })
          emit.call(event: "result", result: {status: "OK", response: "final answer", usage: {input_tokens: 13, output_tokens: 8}})
        end
      RUBY
      File.chmod(0o755, script_path)

      with_broker do
        configure(
          "http://127.0.0.1:1",
          "DISPATCHER_HARNESS_BRIDGE_CMD" => "ruby #{script_path}"
        )

        %w[pi claude codex agy].each_with_index do |harness, idx|
          session_id = "%032x" % (idx + 700)
          create_running_session(
            session_id: session_id,
            harness_id: "%032x" % (idx + 800),
            operation_id: "%032x" % (idx + 900),
            harness: harness,
            model_id: "local/model"
          )

          post "/v1/sessions/#{session_id}/invocations",
            params: {prompt: "exercise #{harness}"},
            headers: AUTH,
            as: :json
          assert_response :created

          wait_until(timeout: 10.0) do
            get "/v1/sessions/#{session_id}/state", headers: AUTH
            response.parsed_body.dig("current", "state") == "finished"
          end

          get "/v1/sessions/#{session_id}/events", headers: AUTH.merge("Accept" => "application/json")
          assert_response :ok
          events = response.parsed_body["events"]

          case harness
          when "pi"
            assert_equal ["step 1"], events.select { |e| e["type"] == "thinking_delta" }.map { |e| e.dig("payload", "text") }
            assert_includes events.select { |e| e["type"] == "state_change" }.map { |e| e.dig("payload", "state") }, "needs_approval"
            tc = events.find { |e| e["type"] == "tool_call" }
            assert_equal "linear", tc.dig("payload", "toolkit")
            assert_equal "list_issues", tc.dig("payload", "tool")
            assert_equal ["rate limit"], events.select { |e| e["type"] == "error" }.map { |e| e.dig("payload", "message") }
          when "claude"
            assert_equal ["plan"], events.select { |e| e["type"] == "thinking_delta" }.map { |e| e.dig("payload", "text") }
            assert_equal ["done"], events.select { |e| e["type"] == "text_delta" }.map { |e| e.dig("payload", "text") }
            assert_includes events.select { |e| e["type"] == "state_change" }.map { |e| e.dig("payload", "state") }, "needs_approval"
          when "codex"
            assert_empty events.select { |e| e["type"] == "error" }
            tr = events.find { |e| e["type"] == "tool_result" }
            assert_equal "write", tr.dig("payload", "tool")
            assert_equal "new.rb", tr.dig("payload", "diff", "path")
            assert_includes tr.dig("payload", "diff", "unified"), "+puts 1"
          when "agy"
            assert_equal ["thinking"], events.select { |e| e["type"] == "thinking_delta" }.map { |e| e.dig("payload", "text") }
            assert_equal ["final answer"], events.select { |e| e["type"] == "text_delta" }.map { |e| e.dig("payload", "text") }
            tc = events.find { |e| e["type"] == "tool_call" }
            assert_equal "github", tc.dig("payload", "toolkit")
            assert_equal "get_pr", tc.dig("payload", "tool")
            tr = events.find { |e| e["type"] == "tool_result" }
            assert_equal "merged", tr.dig("payload", "output")
          end
        end
      end
    end
  end

  private

  def create_running_session(session_id:, harness_id:, operation_id:, harness:, model_id:)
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
      interface: "stream-json",
      model_id: model_id,
      harness_id: harness_id,
      status: "running"
    )
  end

  def parse_sse(body)
    body.split("\n\n").filter_map do |block|
      next if block.strip.empty?

      frame = {}
      block.each_line do |line|
        key, value = line.chomp.split(": ", 2)
        case key
        when "id" then frame[:id] = value.to_i
        when "event" then frame[:event] = value
        when "data" then frame[:data] = JSON.parse(value)
        end
      end
      frame
    end
  end

  def wait_until(timeout: 5.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      ActiveRecord::Base.connection.clear_query_cache
      return if yield
      if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
        raise "Timed out waiting for condition after #{timeout}s (last status=#{response&.status}, body=#{response&.body.inspect})"
      end

      sleep 0.05
    end
  end

  def with_fake_harness
    Dir.mktmpdir("ap-fake-harness-", "/tmp") do |dir|
      capture_dir = File.join(dir, "captures")
      FileUtils.mkdir_p(capture_dir)
      script_path = File.join(dir, "fake_harness.mjs")
      File.write(script_path, fake_harness_source(capture_dir))
      File.chmod(0o755, script_path)
      yield script_path, capture_dir
    end
  end

  def fake_harness_source(capture_dir)
    <<~JS
      import fs from 'node:fs';
      import path from 'node:path';

      const captureDir = #{capture_dir.to_json};
      const chunks = [];
      for await (const chunk of process.stdin) {
        chunks.push(chunk);
      }
      const stdinText = Buffer.concat(chunks).toString('utf8').trim();
      const input = stdinText ? JSON.parse(stdinText) : {};
      const harness = process.env.AP_HARNESS || input.harness || 'claude';
      const invocationId = process.env.AP_INVOCATION_ID || input.invocation_id || 'unknown';

      fs.writeFileSync(
        path.join(captureDir, `${invocationId}.json`),
        JSON.stringify({
          env: {
            AP_HARNESS: process.env.AP_HARNESS,
            AP_SESSION_ID: process.env.AP_SESSION_ID,
            AP_INVOCATION_ID: process.env.AP_INVOCATION_ID,
            AP_MODEL: process.env.AP_MODEL,
            AP_THINKING_LEVEL: process.env.AP_THINKING_LEVEL,
            AP_REPOSITORY: process.env.AP_REPOSITORY,
          },
          stdin: input,
        }),
      );

      const emit = obj => process.stdout.write(`${JSON.stringify(obj)}\\n`);
      const prompt = String(input.prompt || '');

      if (prompt.startsWith('SLOW_TURN')) {
        fs.writeFileSync(path.join(captureDir, `${invocationId}.pid`), String(process.pid));
        emit({ type: 'system', subtype: 'init' });
        emit({
          type: 'stream_event',
          event: { type: 'content_block_delta', delta: { type: 'text_delta', text: 'Working slowly...' } },
        });
        setInterval(() => {}, 1000);
      } else if (prompt.startsWith('CRASH_TURN')) {
        emit({ type: 'turn.started' });
        process.stderr.write('simulated fatal crash\\n');
        process.exit(42);
      } else if (harness === 'claude') {
        emit({ type: 'system', subtype: 'init' });
        emit({
          type: 'stream_event',
          event: { type: 'content_block_delta', delta: { type: 'text_delta', text: 'Hello from ' } },
        });
        emit({
          type: 'stream_event',
          event: { type: 'content_block_delta', delta: { type: 'text_delta', text: 'claude!' } },
        });
        emit({
          type: 'assistant',
          message: {
            content: [
              {
                type: 'tool_use',
                id: 'call_claude_1',
                name: 'call_mcp_tool',
                input: {
                  ServerName: 'agent_plane',
                  ToolName: 'edit',
                  Arguments: { path: 'app.rb', old_string: 'old', new_string: 'new' },
                },
              },
            ],
          },
        });
        emit({
          type: 'user',
          message: {
            content: [
              { type: 'tool_result', tool_use_id: 'call_claude_1', content: 'edited app.rb', is_error: false },
            ],
          },
        });
        emit({
          type: 'result',
          is_error: false,
          usage: { input_tokens: 120, output_tokens: 45, cache_read_input_tokens: 30 },
        });
      } else if (harness === 'pi') {
        emit({ type: 'agent_start' });
        emit({ type: 'message_update', assistantMessageEvent: { type: 'text_delta', delta: 'Hello from pi!' } });
        emit({
          type: 'tool_execution_start',
          toolCallId: 'call_pi_1',
          toolName: 'call_mcp_tool',
          args: {
            ServerName: 'sandbox',
            ToolName: 'edit',
            Arguments: { path: 'app.rb', oldText: 'old', newText: 'new' },
          },
        });
        emit({
          type: 'tool_execution_end',
          toolCallId: 'call_pi_1',
          toolName: 'call_mcp_tool',
          result: 'edited app.rb',
          isError: false,
        });
        emit({
          type: 'agent_end',
          usage: { input_tokens: 210, output_tokens: 60, cacheRead: 15 },
        });
      } else if (harness === 'codex') {
        emit({ type: 'turn.started' });
        emit({ type: 'item.delta', item_id: 'msg_1', delta: 'Hello from codex!' });
        emit({
          type: 'item.started',
          item: {
            id: 'call_codex_1',
            type: 'function_call',
            name: 'call_mcp_tool',
            arguments: JSON.stringify({
              ServerName: 'agent_plane',
              ToolName: 'edit',
              Arguments: { path: 'app.rb', old_str: 'old', new_str: 'new' },
            }),
          },
        });
        emit({
          type: 'item.completed',
          item: {
            id: 'call_codex_1',
            type: 'function_call_output',
            output: 'edited app.rb',
            is_error: false,
          },
        });
        emit({
          type: 'turn.completed',
          usage: { input_tokens: 300, output_tokens: 90, cached_input_tokens: 50 },
        });
      } else if (harness === 'agy') {
        emit({ type: 'turn_start' });
        emit({ type: 'text_delta', text: 'Hello from agy!' });
        emit({
          type: 'tool_call',
          call_id: 'call_agy_1',
          tool: 'call_mcp_tool',
          args: {
            ServerName: 'agent_plane',
            ToolName: 'edit',
            Arguments: { path: 'app.rb', Target: 'old', Replacement: 'new' },
          },
        });
        emit({
          type: 'tool_result',
          call_id: 'call_agy_1',
          output: 'edited app.rb',
          is_error: false,
        });
        emit({
          type: 'invocation_complete',
          usage: { input_tokens: 180, output_tokens: 75, cached_input_tokens: 20 },
        });
      }
    JS
  end
end
