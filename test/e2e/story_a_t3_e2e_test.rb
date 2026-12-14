# frozen_string_literal: true

require "minitest/autorun"
require "fileutils"
require "json"
require "open3"
require "openssl"
require "securerandom"
require "socket"
require "tmpdir"

# End-to-end Story A test booting the real provisioner, broker, and dispatcher
# Rails services with a real Git template catalog, driving:
#   1. Dynamic model discovery + inference policy + allowed_harnesses filtering
#   2. Up-front (harness, model, thinking_level) validation before launch
#   3. Real `harnesses/adapter/bin/ap-adapter.mjs` normalizing native `pi`, `claude`,
#      `codex`, and `agy` streams (meta-tool unwrapping + uniform structured diffs)
#   4. Real `POST /v1/sessions/:id/{invocations,events,state,usage,attachments,transcript}`
#      including encrypted-at-rest SQLite transcript verification and SSE cursor resume
#   5. Real `agent-plane-t3/bin/ap-t3.mjs` driven over ACP JSON-RPC stdio across all
#      4 harnesses (when `AP_T3_BIN` or adjacent `agent-plane-t3` checkout is present).
class StoryAT3E2ETest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  ADAPTER_BIN = File.join(ROOT, "harnesses", "adapter", "bin", "ap-adapter.mjs")
  PNG_DATA_URI = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="

  def self.t3_binary
    @t3_binary ||= begin
      candidates = [
        ENV["AP_T3_BIN"],
        File.expand_path("../agent-plane-t3-story-a/bin/ap-t3.mjs", ROOT),
        File.expand_path("../agent-plane-t3/bin/ap-t3.mjs", ROOT),
        File.expand_path("../../agent-plane-t3/bin/ap-t3.mjs", ROOT)
      ].compact
      candidates.find { |path| File.file?(path) }
    end
  end

  def setup
    @tmpdir = Dir.mktmpdir("ap-story-a-", "/tmp")
    File.chmod(0o700, @tmpdir)
    @pids = []

    @repo = "octocat/Hello-World"
    @compartment = "client-acme"
    @host_id = SecureRandom.uuid
    @audience = SecureRandom.uuid

    @operator_token = SecureRandom.hex(32)
    @dispatcher_token = SecureRandom.hex(32)
    @broker_token = SecureRandom.hex(32)
    @provisioner_token = SecureRandom.hex(32)
    @transcript_key = SecureRandom.hex(32)

    @operator_key = OpenSSL::PKey.generate_key("ED25519")
    @signing_key = OpenSSL::PKey.generate_key("ED25519")

    @operator_priv_path = write_private("operator-private.pem", @operator_key.private_to_pem)
    @operator_pub_path = write_private("operator.pem", @operator_key.public_to_pem)
    @signing_priv_path = write_private("signing.pem", @signing_key.private_to_pem)
    @signing_pub_path = write_private("broker.pem", @signing_key.public_to_pem)
    @host_key_path = write_private("host.key", SecureRandom.hex(32))

    @catalog_dir = File.join(@tmpdir, "catalog")
    @catalog_rev = build_git_catalog!(@catalog_dir)

    @runtime_sock = File.join(@tmpdir, "runtime.sock")
    @provisioner_sock = File.join(@tmpdir, "provisioner.sock")
    @broker_sock = File.join(@tmpdir, "broker.sock")
    @dispatcher_sock = File.join(@tmpdir, "dispatcher.sock")
    @dispatcher_data_dir = File.join(@tmpdir, "dispatcher-data")

    write_private("operator.token", @operator_token)
    write_private("client.json", JSON.generate({
      dispatcher_url: "unix://#{@dispatcher_sock}",
      broker_id: @audience,
      project: @repo,
      compartment: @compartment,
      policy_revision: @catalog_rev,
      repository: @repo,
      template: "coding"
    }))

    @runtime_events = []
    @harnesses = {}
    @runtime_mutex = Mutex.new
    start_fake_runtime!

    start_rails_service!("apps/provisioner", @provisioner_sock, {
      "RAILS_ENV" => "production",
      "SECRET_KEY_BASE" => SecureRandom.hex(32),
      "PROVISIONER_DATA_DIR" => File.join(@tmpdir, "provisioner-data"),
      "PROVISIONER_RUNTIME_ID" => @host_id,
      "PROVISIONER_BROKER_TOKEN" => @broker_token,
      "PROVISIONER_RUNTIME_TOKEN" => @provisioner_token,
      "PROVISIONER_LEASE_PUBLIC_KEY_FILE" => @signing_pub_path,
      "PROVISIONER_RUNTIME_SOCKET" => @runtime_sock
    })

    start_rails_service!("apps/broker", @broker_sock, {
      "RAILS_ENV" => "production",
      "SECRET_KEY_BASE" => SecureRandom.hex(32),
      "BROKER_DB_PATH" => File.join(@tmpdir, "broker-data", "broker.sqlite3"),
      "BROKER_ID" => @audience,
      "BROKER_PROJECT" => @repo,
      "BROKER_COMPARTMENT" => @compartment,
      "BROKER_REPOSITORY" => @repo,
      "BROKER_POLICY_REVISION" => @catalog_rev,
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_OPERATOR_PUBLIC_KEY_FILE" => @operator_pub_path,
      "BROKER_LEASE_PRIVATE_KEY_FILE" => @signing_priv_path,
      "BROKER_HOST_KEY_FILE" => @host_key_path,
      "BROKER_DISPATCHER_TOKEN" => @dispatcher_token,
      "BROKER_PROVISIONER_TOKEN" => @broker_token,
      "BROKER_RUNTIME_ID" => @host_id,
      "BROKER_PROVISIONER_URL" => "unix://#{@provisioner_sock}",
      "BROKER_MAX_CPUS" => "4",
      "BROKER_MAX_MEMORY_MIB" => "4096",
      "BROKER_MAX_LEASE_SECONDS" => "600"
    })

    start_rails_service!("apps/dispatcher", @dispatcher_sock, {
      "RAILS_ENV" => "production",
      "SECRET_KEY_BASE" => SecureRandom.hex(32),
      "DISPATCHER_DATA_DIR" => @dispatcher_data_dir,
      "DISPATCHER_OPERATOR_TOKEN" => @operator_token,
      "DISPATCHER_OPERATOR_PUBLIC_KEY_FILE" => @operator_pub_path,
      "DISPATCHER_BROKER_TOKEN" => @dispatcher_token,
      "DISPATCHER_BROKER_ID" => @audience,
      "DISPATCHER_BROKER_URL" => "unix://#{@broker_sock}",
      "DISPATCHER_PROJECT" => @repo,
      "DISPATCHER_COMPARTMENT" => @compartment,
      "DISPATCHER_REPOSITORY" => @repo,
      "DISPATCHER_POLICY_REVISION" => @catalog_rev,
      "DISPATCHER_CATALOG_PATH" => @catalog_dir,
      "DISPATCHER_TRANSCRIPT_KEY" => @transcript_key
    })
  end

  def teardown
    @pids.each do |pid|
      Process.kill("TERM", pid) rescue nil
    end
    @pids.each do |pid|
      Process.waitpid(pid) rescue nil
    end
    @runtime_server&.close rescue nil
    @runtime_thread&.kill rescue nil
    FileUtils.rm_rf(@tmpdir) if @tmpdir && Dir.exist?(@tmpdir)
  end

  def test_story_a_control_plane_and_adapter_pi_and_claude
    verify_control_plane_and_adapter!(%w[pi claude])
  end

  def test_story_a_control_plane_and_adapter_codex_and_agy
    verify_control_plane_and_adapter!(%w[codex agy])
  end

  def test_story_a_live_t3_bridge_pi_and_claude
    verify_live_t3_bridge!(%w[pi claude])
  end

  def test_story_a_live_t3_bridge_codex_and_agy
    verify_live_t3_bridge!(%w[codex agy])
  end

  private

  def verify_control_plane_and_adapter!(harnesses)
    # 1. Dynamic model discovery filters by effective inference_policy & allowed_harnesses
    status, claude_models = dispatcher_json("GET", "/v1/models?repository=#{@repo}&harness=claude")
    assert_equal 200, status, "GET /v1/models failed: #{claude_models.inspect}"
    assert_equal "zero_data_retention", claude_models["inference_policy"]
    assert_equal "claude-sonnet-4-5", claude_models.dig("default", "model")
    assert_equal "medium", claude_models.dig("default", "thinking_level")
    # ZDR project must NOT expose unrestricted-only gpt-5.4
    assert_equal ["claude-sonnet-4-5"], claude_models["models"].map { |m| m["id"] }

    # Personal unrestricted project exposes both ZDR and unrestricted routes (for harnesses that allow them)
    status, personal_codex = dispatcher_json("GET", "/v1/models?project=personal-app&harness=codex")
    assert_equal 200, status
    assert_equal "unrestricted", personal_codex["inference_policy"]
    assert_equal %w[claude-sonnet-4-5 gpt-5.4], personal_codex["models"].map { |m| m["id"] }

    # 2. Up-front model validation rejects bad thinking_level / disallowed route before any launch
    status, bad_thinking = dispatcher_json("POST", "/v1/models/validate", {
      repository: @repo, harness: "claude", model: "claude-sonnet-4-5", thinking_level: "xhigh"
    })
    assert_equal 422, status
    assert_equal "invalid_thinking_level", bad_thinking["error"]

    status, bad_policy = dispatcher_json("POST", "/v1/models/validate", {
      repository: @repo, harness: "codex", model: "gpt-5.4", thinking_level: "high"
    })
    assert_equal 422, status
    assert_equal "route_not_allowed", bad_policy["error"]
    assert_empty @runtime_events, "rejected validations must never launch compute"

    # 3. Launch a real hosted session and push adapter-normalized events for each harness
    harnesses.each do |harness|
      iface = harness == "claude" ? "stream-json" : "rpc"
      session_id = SecureRandom.hex(16)
      jws = sign_launch_jws(
        session_id: session_id,
        harness: harness,
        interface: iface,
        model_id: "claude-sonnet-4-5",
        thinking_level: "high"
      )
      status, created = dispatcher_json("POST", "/v1/sessions", {launch: jws})
      assert_equal 200, status, "POST /v1/sessions (#{harness}) failed: #{created.inspect}\nbroker.log:\n#{File.read(File.join(@tmpdir, "broker.log"))}\nprovisioner.log:\n#{File.read(File.join(@tmpdir, "provisioner.log"))}"
      assert_equal session_id, created["session_id"]
      assert_equal "running", created["status"]

      # Upload a base64 image attachment and reject an external URL
      status, bad_att = dispatcher_json("POST", "/v1/sessions/#{session_id}/attachments", {
        data_uri: "https://evil.example/a.png"
      })
      assert_equal 422, status, "expected external image URL to be rejected: #{bad_att.inspect}"

      status, att = dispatcher_json("POST", "/v1/sessions/#{session_id}/attachments", {
        data_uri: PNG_DATA_URI,
        filename: "shot.png"
      })
      assert_equal 201, status, "POST attachment failed: #{att.inspect}"
      assert_equal "image/png", att["media_type"]

      # Create an invocation
      status, inv = dispatcher_json("POST", "/v1/sessions/#{session_id}/invocations", {
        prompt: "Update app.rb for #{harness}",
        model: "claude-sonnet-4-5",
        thinking_level: "high",
        attachments: [att.slice("sha256", "media_type", "byte_size", "filename")]
      })
      assert_equal 201, status, "POST invocation failed: #{inv.inspect}"
      inv_id = inv["invocation_id"]

      # Run real harnesses/adapter/bin/ap-adapter.mjs to normalize native stream -> Dispatcher events
      normalized = run_adapter(harness, sample_native_stream(harness))
      dispatcher_events = normalized.filter_map { |ev| adapter_event_to_dispatcher(ev, inv_id) }
      dispatcher_events << {type: "thread_title", invocation_id: inv_id, payload: {title: "#{harness} edit"}}
      dispatcher_events << {type: "invocation_complete", invocation_id: inv_id, payload: {status: "completed", stop_reason: "end_turn"}}

      status, pushed = dispatcher_json("POST", "/v1/sessions/#{session_id}/events", {events: dispatcher_events})
      assert_equal 201, status, "POST events failed: #{pushed.inspect}"

      # Verify SSE streaming + Last-Event-ID resume without duplicates
      sse_status, sse_body = dispatcher_raw("GET", "/v1/sessions/#{session_id}/events?invocation_id=#{inv_id}", {
        "Accept" => "text/event-stream"
      })
      assert_equal 200, sse_status
      assert_includes sse_body, "event: tool_call\n"
      assert_includes sse_body, "\"tool\":\"edit\""
      assert_includes sse_body, "event: tool_result\n"
      assert_includes sse_body, "\"unified\":"
      assert_includes sse_body, "event: invocation_complete\n"

      last_seq = pushed["last_sequence"]
      sse_status2, sse_body2 = dispatcher_raw("GET", "/v1/sessions/#{session_id}/events?invocation_id=#{inv_id}", {
        "Accept" => "text/event-stream",
        "Last-Event-ID" => last_seq.to_s
      })
      assert_equal 200, sse_status2
      assert_equal "", sse_body2, "resuming at last_sequence must not duplicate events"

      # Record state hooks, usage, and encrypted durable transcript
      status, st = dispatcher_json("POST", "/v1/sessions/#{session_id}/state", {state: "finished", invocation_id: inv_id})
      assert_equal 201, status
      assert_equal "finished", st.dig("current", "state")

      status, usage = dispatcher_json("POST", "/v1/sessions/#{session_id}/usage", {input_tokens: 150, output_tokens: 42})
      assert_equal 200, status
      assert_equal 150, usage["input_tokens"]
      assert_equal 42, usage["output_tokens"]

      secret_note = "secret-transcript-content-#{harness}-#{SecureRandom.hex(4)}"
      status, tx = dispatcher_json("POST", "/v1/sessions/#{session_id}/transcript", {
        kind: "assistant_message",
        payload: {text: secret_note}
      })
      assert_equal 201, status
      assert_equal secret_note, tx.dig("payload", "text")

      # Verify raw SQLite database file on disk does NOT contain plaintext transcript
      raw_db = File.binread(File.join(@dispatcher_data_dir, "production.sqlite3"))
      refute_includes raw_db, secret_note.b, "transcript must be encrypted at rest in SQLite!"

      # Suspend harness to free compute capacity for the next harness
      suspend_jws = sign_suspend_jws(session_id: session_id, harness_id: created["harness_id"])
      status, suspended = dispatcher_json("POST", "/v1/sessions/#{session_id}/suspend", {launch: suspend_jws})
      assert_equal 200, status, "POST /v1/sessions/#{session_id}/suspend failed: #{suspended.inspect}"
      assert_equal "suspended", suspended["status"]
    end
  end

  def verify_live_t3_bridge!(harnesses)
    t3_bin = self.class.t3_binary
    skip "agent-plane-t3 checkout not found adjacent to workspace" unless t3_bin

    # 1. Verify --provider-all returns all 4 T3 providerInstances with live discovered models
    stdout, stderr, status = Open3.capture3(
      "node", t3_bin, "--ap", "/bin/true", "--home", @tmpdir, "--provider-all"
    )
    assert_equal 0, status.exitstatus, "ap-t3 --provider-all failed: #{stderr}"
    providers = JSON.parse(stdout).fetch("providerInstances")
    assert_equal %w[ap_pi ap_claude ap_codex ap_agy], providers.keys
    providers.each do |key, entry|
      assert_equal "acpRegistry", entry["driver"], "#{key} driver"
      assert_equal "claude-sonnet-4-5", entry.dig("models", "currentModelId"), "#{key} default model from live Dispatcher"
    end

    # 2. Drive ap-t3 over ACP JSON-RPC stdio against the real stack!
    harnesses.each do |harness|
      drive_t3_acp_session!(t3_bin, harness)
    end
  end

  def drive_t3_acp_session!(t3_bin, harness)
    Open3.popen3("node", t3_bin, "--ap", "/bin/true", "--home", @tmpdir, "--harness", harness) do |stdin, stdout, stderr, wait_thread|
      rpc = lambda do |req|
        stdin.puts(JSON.generate({jsonrpc: "2.0"}.merge(req)))
        stdin.flush
      end

      read_until_id = lambda do |target_id|
        updates = []
        loop do
          line = stdout.gets
          raise "ap-t3 (#{harness}) exited early; stderr=#{stderr.read}" unless line
          msg = JSON.parse(line)
          if msg["id"] == target_id
            return [msg, updates]
          elsif msg["method"] == "session/update"
            updates << msg.dig("params", "update")
          end
        end
      end

      # Initialize as interactive T3 Code
      rpc.call(id: 1, method: "initialize", params: {protocolVersion: 1, clientInfo: {name: "t3-code"}})
      init_reply, = read_until_id.call(1)
      assert_nil init_reply["error"], "initialize failed (#{harness}): #{init_reply.inspect}"
      assert_equal true, init_reply.dig("result", "agentCapabilities", "promptCapabilities", "image")

      # Up-front rejection of invalid thinking_level before creating a session
      rpc.call(id: 2, method: "session/new", params: {modelId: "claude-sonnet-4-5", thinkingLevel: "xhigh"})
      bad_reply, = read_until_id.call(2)
      assert bad_reply["error"], "expected invalid thinking_level to be rejected up front (#{harness})"

      # Valid session/new -> real Broker Ed25519 lease + real Dispatcher HostedPlacement
      rpc.call(id: 3, method: "session/new", params: {modelId: "claude-sonnet-4-5", thinkingLevel: "high"})
      new_reply, = read_until_id.call(3)
      assert_nil new_reply["error"], "session/new failed (#{harness}): #{new_reply.inspect}"
      session_id = new_reply.dig("result", "sessionId")
      assert_match(/\A[0-9a-f]{32}\z/, session_id)

      # Prompt with text + base64 PNG attachment; background thread pushes real adapter-normalized events
      feeder = Thread.new do
        inv_id = wait_until(10) do
          st, body = dispatcher_json("GET", "/v1/sessions/#{session_id}/invocations")
          st == 200 ? body.dig("invocations", 0, "invocation_id") : nil
        end
        raise "invocation never appeared for #{harness}" unless inv_id

        normalized = run_adapter(harness, sample_native_stream(harness))
        events = normalized.filter_map { |ev| adapter_event_to_dispatcher(ev, inv_id) }
        events << {type: "thread_title", invocation_id: inv_id, payload: {title: "Live #{harness}"}}
        events << {type: "invocation_complete", invocation_id: inv_id, payload: {status: "completed", stop_reason: "end_turn"}}
        st, body = dispatcher_json("POST", "/v1/sessions/#{session_id}/events", {events: events})
        raise "failed to push events (#{st}): #{body.inspect}" unless st == 201
      end

      rpc.call(id: 4, method: "session/prompt", params: {
        sessionId: session_id,
        prompt: [
          {type: "text", text: "Fix app.rb"},
          {type: "image", uri: PNG_DATA_URI, filename: "ui.png"}
        ]
      })
      prompt_reply, updates = read_until_id.call(4)
      feeder.join
      assert_nil prompt_reply["error"], "session/prompt failed (#{harness}): #{prompt_reply.inspect}"
      assert_equal "end_turn", prompt_reply.dig("result", "stopReason")

      # Verify uniform ACP updates: title, text_delta, unwrapped bare `edit` tool_call, structured diff!
      assert updates.any? { |u| u["sessionUpdate"] == "session_info_update" && u["title"] == "Live #{harness}" },
        "missing session_info_update for #{harness}: #{updates.inspect}"
      assert updates.any? { |u| u["sessionUpdate"] == "tool_call" && u["title"] == "edit" && u["kind"] == "edit" },
        "missing unwrapped bare edit tool_call for #{harness}: #{updates.inspect}"
      assert updates.any? { |u| u["sessionUpdate"] == "tool_call_update" && Array(u["content"]).any? { |c| c["type"] == "diff" && c["path"] == "app.rb" } },
        "missing structured diff in tool_call_update for #{harness}: #{updates.inspect}"
      assert updates.any? { |u| u["sessionUpdate"] == "agent_message_chunk" && u.dig("content", "text").include?("Updated app.rb") },
        "missing agent_message_chunk for #{harness}: #{updates.inspect}"

      # Mid-flight cancel leaves session healthy for a follow-up prompt
      cancel_feeder = Thread.new do
        inv_id = wait_until(10) do
          st, body = dispatcher_json("GET", "/v1/sessions/#{session_id}/invocations")
          st == 200 ? body.dig("invocations", 1, "invocation_id") : nil
        end
        raise "second invocation never appeared for #{harness}" unless inv_id
        dispatcher_json("POST", "/v1/sessions/#{session_id}/events", {
          events: [{type: "text_delta", invocation_id: inv_id, payload: {text: "working..."}}]
        })
      end

      rpc.call(id: 5, method: "session/prompt", params: {
        sessionId: session_id,
        prompt: [{type: "text", text: "Run long task"}]
      })
      # Wait until first text_delta arrives, then cancel mid-flight!
      cancel_feeder.join
      sleep 0.1
      rpc.call(method: "session/cancel", params: {sessionId: session_id})
      cancel_reply, = read_until_id.call(5)
      assert_nil cancel_reply["error"], "cancel reply errored (#{harness}): #{cancel_reply.inspect}"
      assert_equal "cancelled", cancel_reply.dig("result", "stopReason")

      # Follow-up prompt after cancel proves session stays healthy and cursor does not duplicate old events!
      followup_feeder = Thread.new do
        inv_id = wait_until(10) do
          st, body = dispatcher_json("GET", "/v1/sessions/#{session_id}/invocations")
          st == 200 ? body.dig("invocations", 2, "invocation_id") : nil
        end
        raise "third invocation never appeared for #{harness}" unless inv_id
        dispatcher_json("POST", "/v1/sessions/#{session_id}/events", {
          events: [
            {type: "text_delta", invocation_id: inv_id, payload: {text: "recovered-#{harness}"}},
            {type: "invocation_complete", invocation_id: inv_id, payload: {status: "completed", stop_reason: "end_turn"}}
          ]
        })
      end
      rpc.call(id: 6, method: "session/prompt", params: {
        sessionId: session_id,
        prompt: [{type: "text", text: "Follow up after cancel"}]
      })
      followup_reply, followup_updates = read_until_id.call(6)
      followup_feeder.join
      assert_nil followup_reply["error"], "follow-up prompt failed (#{harness}): #{followup_reply.inspect}"
      assert_equal "end_turn", followup_reply.dig("result", "stopReason")
      assert followup_updates.any? { |u| u["sessionUpdate"] == "agent_message_chunk" && u.dig("content", "text") == "recovered-#{harness}" }
      refute followup_updates.any? { |u| u["sessionUpdate"] == "agent_message_chunk" && u.dig("content", "text").include?("Updated app.rb") },
        "follow-up turn must not duplicate earlier events"

      # Cleanly delete/suspend session via signed ap-host-suspend+jwt
      rpc.call(id: 7, method: "session/delete", params: {sessionId: session_id})
      del_reply, = read_until_id.call(7)
      assert_nil del_reply["error"], "session/delete failed (#{harness}): #{del_reply.inspect}"

      stdin.close
      wait_thread.join(5)
    end
  end

  def sample_native_stream(harness)
    case harness
    when "claude"
      [
        {type: "assistant", message: {content: [{type: "tool_use", id: "c1", name: "call_mcp_tool", input: {tool: "edit", arguments: {path: "app.rb", old_string: "puts 1", new_string: "puts 2"}}}]}},
        {type: "user", message: {content: [{type: "tool_result", tool_use_id: "c1", content: "ok"}]}},
        {type: "assistant", message: {content: [{type: "text", text: "Updated app.rb"}]}}
      ]
    when "pi"
      [
        {type: "tool_execution_start", toolCallId: "p1", toolName: "call_mcp_tool", args: {tool: "edit", arguments: {path: "app.rb", oldText: "puts 1", newText: "puts 2"}}},
        {type: "tool_execution_end", toolCallId: "p1", toolName: "call_mcp_tool", result: {content: [{type: "text", text: "ok"}]}, isError: false},
        {type: "message_update", assistantMessageEvent: {type: "text_delta", delta: "Updated app.rb"}}
      ]
    when "codex"
      [
        {type: "item.started", item: {id: "x1", type: "mcp_tool_call", server: "agent_plane", tool: "edit", arguments: {path: "app.rb", old_string: "puts 1", new_string: "puts 2"}}},
        {type: "item.completed", item: {id: "x1", type: "mcp_tool_call", server: "agent_plane", tool: "edit", arguments: {path: "app.rb", old_string: "puts 1", new_string: "puts 2"}, result: "ok"}},
        {type: "item.completed", item: {id: "x2", type: "agent_message", text: "Updated app.rb"}}
      ]
    when "agy"
      [
        {type: "tool_call", call_id: "a1", tool: "call_mcp_tool", args: {tool: "edit", arguments: {path: "app.rb", old_string: "puts 1", new_string: "puts 2"}}},
        {type: "tool_result", call_id: "a1", output: "ok", is_error: false},
        {type: "text_delta", text: "Updated app.rb"}
      ]
    end
  end

  def run_adapter(harness, native_events)
    input = native_events.map { |e| JSON.generate(e) }.join("\n") + "\n"
    stdout, stderr, status = Open3.capture3("node", ADAPTER_BIN, "--harness", harness, stdin_data: input)
    raise "ap-adapter (#{harness}) failed: #{stderr}" unless status.success?

    stdout.lines.map { |line| JSON.parse(line) }
  end

  def adapter_event_to_dispatcher(ev, invocation_id)
    case ev["type"]
    when "text_delta"
      {type: "text_delta", invocation_id: invocation_id, payload: {text: ev["text"]}}
    when "tool_call"
      {type: "tool_call", invocation_id: invocation_id, payload: ev.slice("call_id", "tool", "toolkit", "args")}
    when "tool_result"
      {type: "tool_result", invocation_id: invocation_id, payload: ev.slice("call_id", "tool", "toolkit", "output", "is_error", "diff")}
    when "state_change"
      {type: "state_change", invocation_id: invocation_id, payload: ev.slice("state", "reason")}
    end
  end

  def build_git_catalog!(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "routes.yml"), <<~YAML)
      anthropic-zdr:
        provider: anthropic
        billing: api_key
        priority: 1
        inference_policies:
          - zero_data_retention
          - unrestricted
        allowed_harnesses:
          - pi
          - claude
          - codex
          - agy
      openai-unrestricted:
        provider: openai
        billing: subscription
        priority: 2
        inference_policies:
          - unrestricted
        allowed_harnesses:
          - pi
          - codex
          - agy
    YAML

    File.write(File.join(dir, "models.yml"), <<~YAML)
      models:
        - id: claude-sonnet-4-5
          route: anthropic-zdr
          thinking_levels: [low, medium, high]
        - id: gpt-5.4
          route: openai-unrestricted
          thinking_levels: [medium, high, xhigh]
    YAML

    File.write(File.join(dir, "templates", "coding.yml"), <<~YAML)
      name: coding
      scope: reusable
      default_model: claude-sonnet-4-5
      default_thinking_level: medium
      model_set:
        - "*"
    YAML

    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: coding
      projects:
        - name: #{@repo}
          compartment: #{@compartment}
          inference_policy: zero_data_retention
          repositories:
            - #{@repo}
        - name: personal-app
          compartment: personal
          inference_policy: unrestricted
          repositories:
            - nate/personal-app
        - name: scratch
          compartment: personal
          inference_policy: unrestricted
    YAML

    git_env = {"GIT_AUTHOR_NAME" => "Test", "GIT_AUTHOR_EMAIL" => "test@example.com", "GIT_COMMITTER_NAME" => "Test", "GIT_COMMITTER_EMAIL" => "test@example.com"}
    raise "git init failed" unless system(git_env, "git", "-C", dir, "init", "-q")
    raise "git add failed" unless system(git_env, "git", "-C", dir, "add", ".")
    raise "git commit failed" unless system(git_env, "git", "-C", dir, "commit", "-q", "-m", "init catalog")
    out, _err, st = Open3.capture3("git", "-C", dir, "rev-parse", "HEAD")
    raise "git rev-parse failed" unless st.success?
    out.strip
  end

  def sign_launch_jws(session_id:, harness:, interface:, model_id:, thinking_level: nil)
    now = Time.now.to_i
    claims = {
      "aud" => @audience,
      "compartment" => @compartment,
      "exp" => now + 300,
      "harness" => harness,
      "iat" => now,
      "interface" => interface,
      "jti" => SecureRandom.hex(16),
      "lease_seconds" => 300,
      "model_id" => model_id,
      "policy_revision" => @catalog_rev,
      "project" => @repo,
      "repository" => @repo,
      "resume_from" => nil,
      "sandbox_id" => nil,
      "session_id" => session_id,
      "template" => "coding"
    }
    claims["thinking_level"] = thinking_level if thinking_level
    header = encode_b64url(JSON.generate({"alg" => "EdDSA", "typ" => "ap-host+jwt"}))
    payload = encode_b64url(JSON.generate(claims))
    signing_input = "#{header}.#{payload}"
    sig = encode_b64url(@operator_key.sign(nil, signing_input))
    "#{signing_input}.#{sig}"
  end

  def sign_suspend_jws(session_id:, harness_id:)
    now = Time.now.to_i
    claims = {
      "aud" => @audience,
      "compartment" => @compartment,
      "exp" => now + 60,
      "iat" => now,
      "policy_revision" => @catalog_rev,
      "project" => @repo,
      "repository" => @repo,
      "session_id" => session_id,
      "sub" => harness_id
    }
    header = encode_b64url(JSON.generate({"alg" => "EdDSA", "typ" => "ap-host-suspend+jwt"}))
    payload = encode_b64url(JSON.generate(claims))
    signing_input = "#{header}.#{payload}"
    sig = encode_b64url(@operator_key.sign(nil, signing_input))
    "#{signing_input}.#{sig}"
  end

  def dispatcher_json(method, path, body = nil)
    headers = {"Accept" => "application/json"}
    headers["Content-Type"] = "application/json" if body
    status, raw = dispatcher_raw(method, path, headers, body ? JSON.generate(body) : nil)
    [status, raw.empty? ? {} : JSON.parse(raw)]
  end

  def dispatcher_raw(method, path, headers = {}, body = nil)
    sock = UNIXSocket.new(@dispatcher_sock)
    req_headers = {"Host" => "localhost", "Authorization" => "Bearer #{@operator_token}", "Connection" => "close"}.merge(headers)
    req_headers["Content-Length"] = body.bytesize.to_s if body
    sock.write("#{method} #{path} HTTP/1.1\r\n")
    req_headers.each { |k, v| sock.write("#{k}: #{v}\r\n") }
    sock.write("\r\n")
    sock.write(body) if body
    raw = sock.read
    sock.close
    head, resp_body = raw.split("\r\n\r\n", 2)
    status = head.lines.first.split(" ")[1].to_i
    if head.downcase.include?("transfer-encoding: chunked")
      resp_body = decode_chunked(resp_body.to_s)
    end
    [status, resp_body.to_s]
  end

  def decode_chunked(data)
    out = +""
    idx = 0
    while idx < data.bytesize
      crlf = data.index("\r\n", idx)
      break unless crlf
      size = data[idx...crlf].to_i(16)
      break if size == 0
      start = crlf + 2
      out << data.byteslice(start, size)
      idx = start + size + 2
    end
    out
  end

  def write_private(name, content)
    path = File.join(@tmpdir, name)
    File.write(path, content)
    File.chmod(0o600, path)
    path
  end

  def start_rails_service!(rel_dir, sock_path, env)
    dir = File.join(ROOT, rel_dir)
    data_dir = env["PROVISIONER_DATA_DIR"] || env["DISPATCHER_DATA_DIR"] || File.dirname(env["BROKER_DB_PATH"])
    FileUtils.mkdir_p(data_dir)
    log_path = File.join(@tmpdir, "#{File.basename(rel_dir)}.log")

    migrate_ok = Bundler.with_unbundled_env do
      system(env, "bundle", "exec", "bin/rails", "db:migrate", chdir: dir, out: log_path, err: log_path)
    end
    raise "db:migrate failed for #{rel_dir}: #{File.read(log_path)}" unless migrate_ok

    pid = Bundler.with_unbundled_env do
      Process.spawn(
        env,
        "bundle", "exec", "puma", "-C", "-", "-t", "2:4", "-b", "unix://#{sock_path}",
        chdir: dir, out: [log_path, "a"], err: [log_path, "a"]
      )
    end
    @pids << pid

    ready = wait_until(20) { File.socket?(sock_path) }
    raise "#{rel_dir} did not bind #{sock_path}:\n#{File.read(log_path)}" unless ready
  end

  def start_fake_runtime!
    File.delete(@runtime_sock) if File.exist?(@runtime_sock)
    @runtime_server = UNIXServer.new(@runtime_sock)
    File.chmod(0o600, @runtime_sock)

    @runtime_thread = Thread.new do
      loop do
        conn = @runtime_server.accept rescue break
        Thread.new(conn) { |c| handle_runtime_conn(c) }
      end
    end
  end

  def handle_runtime_conn(conn)
    request_line = conn.gets
    return unless request_line

    method, path, = request_line.split(" ", 3)
    headers = {}
    while (line = conn.gets) && line != "\r\n"
      k, v = line.split(":", 2)
      headers[k.downcase.strip] = v.strip if k && v
    end
    len = headers["content-length"].to_i
    body = len > 0 ? conn.read(len) : ""

    if headers["authorization"] != "Bearer #{@provisioner_token}"
      return write_http(conn, 401, {error: "unauthorized"})
    end

    if method == "POST" && path == "/v1/harnesses"
      payload = JSON.parse(body)
      claims = verify_jws!(payload.fetch("lease"))
      hid = claims.fetch("sub")
      record = {harness_id: hid, status: "running"}
      @runtime_mutex.synchronize do
        @harnesses[hid] = record
        @runtime_events << {action: :create_harness, harness_id: hid, claims: claims}
      end
      write_http(conn, 200, record)
    elsif method == "GET" && path =~ %r{\A/v1/harnesses/([0-9a-f]{32})\z}
      hid = Regexp.last_match(1)
      record = @runtime_mutex.synchronize { @harnesses[hid] }
      record ? write_http(conn, 200, record) : write_http(conn, 404, {error: "not_found"})
    elsif method == "POST" && path =~ %r{\A/v1/harnesses/([0-9a-f]{32})/suspend\z}
      hid = Regexp.last_match(1)
      payload = JSON.parse(body)
      claims = verify_jws!(payload.fetch("lease"))
      record = {harness_id: hid, status: "suspended"}
      @runtime_mutex.synchronize do
        @harnesses[hid] = record
        @runtime_events << {action: :suspend_harness, harness_id: hid, claims: claims}
      end
      write_http(conn, 200, record)
    else
      write_http(conn, 404, {error: "not_found"})
    end
  rescue => e
    write_http(conn, 400, {error: e.message}) rescue nil
  ensure
    conn.close rescue nil
  end

  def verify_jws!(token)
    header_b64, payload_b64, sig_b64 = token.split(".", 3)
    raise "malformed jws" unless header_b64 && payload_b64 && sig_b64

    sig = decode_b64url(sig_b64)
    verified = @signing_key.verify(nil, sig, "#{header_b64}.#{payload_b64}")
    raise "invalid broker lease signature" unless verified

    JSON.parse(decode_b64url(payload_b64))
  end

  def encode_b64url(str)
    [str].pack("m0").tr("+/", "-_").delete("=")
  end

  def decode_b64url(str)
    padded = str.tr("-_", "+/")
    padded += "=" * ((4 - padded.length % 4) % 4)
    padded.unpack1("m0")
  end

  def write_http(conn, status, obj)
    json = JSON.generate(obj)
    conn.write("HTTP/1.1 #{status} OK\r\nContent-Type: application/json\r\nContent-Length: #{json.bytesize}\r\nConnection: close\r\n\r\n#{json}")
  end

  def wait_until(seconds)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    loop do
      val = yield
      return val if val
      return nil if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
      sleep 0.05
    end
  end
end
