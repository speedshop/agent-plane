# frozen_string_literal: true

require "minitest/autorun"
require "fileutils"
require "json"
require "net/http"
require "open3"
require "openssl"
require "securerandom"
require "socket"
require "tmpdir"
require "uri"

# End-to-end Self-Hosting test booting the real provisioner, broker, dispatcher
# (with live InvocationBridge -> ap-adapter.mjs), Go stand-in egress proxy
# (gateways/egress), mock GitHub App API + model upstream, and (when adjacent)
# agent-plane-t3/bin/ap-t3.mjs to prove the full self-hosting loop:
#   1. .agents/setup verifies workspace toolchain readiness
#   2. Multi-provider ModelRoute resolution + 429 priority failover + allowed_harnesses
#   3. Unscoped personal token refusal + GitHub App RS256 installation token minting
#      + Go gateways/egress swapping stand-in GH_TOKEN (Bearer & git Basic auth)
#   4. Live InvocationBridge driving a real harness process through ap-adapter.mjs
#      with zero external feeder -> SSE events, state hooks, usage, encrypted transcript
#   5. Live agent-plane-t3 ACP session driving the bridged harness end-to-end.
class SelfHostingE2ETest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  ADAPTER_BIN = File.join(ROOT, "harnesses", "adapter", "bin", "ap-adapter.mjs")

  def self.egress_binary
    @egress_binary ||= begin
      bin = File.join(Dir.tmpdir, "ap-egress-e2e-#{Process.pid}")
      ok = system("go", "build", "-o", bin, "./cmd/egress", chdir: File.join(ROOT, "gateways", "egress"))
      raise "failed to build gateways/egress binary" unless ok
      at_exit { FileUtils.rm_f(bin) }
      bin
    end
  end

  def self.t3_binary
    @t3_binary ||= begin
      candidates = [
        ENV["AP_T3_BIN"],
        File.expand_path("../agent-plane-t3/bin/ap-t3.mjs", ROOT),
        File.expand_path("../../agent-plane-t3/bin/ap-t3.mjs", ROOT)
      ].compact
      candidates.find { |path| File.file?(path) }
    end
  end

  def setup
    @tmpdir = Dir.mktmpdir("ap-self-host-", "/tmp")
    File.chmod(0o700, @tmpdir)
    @pids = []

    @repo = "speedshop/agent-plane"
    @compartment = "internal"
    @host_id = SecureRandom.uuid
    @audience = SecureRandom.uuid

    @operator_token = SecureRandom.hex(32)
    @dispatcher_token = SecureRandom.hex(32)
    @broker_token = SecureRandom.hex(32)
    @provisioner_token = SecureRandom.hex(32)
    @egress_token = SecureRandom.hex(32)
    @gateway_token = SecureRandom.hex(32)
    @transcript_key = SecureRandom.hex(32)

    @operator_key = OpenSSL::PKey.generate_key("ED25519")
    @signing_key = OpenSSL::PKey.generate_key("ED25519")
    @github_rsa_key = OpenSSL::PKey::RSA.generate(2048)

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
    @egress_sock = File.join(@tmpdir, "egress.sock")
    @dispatcher_data_dir = File.join(@tmpdir, "dispatcher-data")

    write_private("operator.token", @operator_token)
    write_private("client.json", JSON.generate({
      dispatcher_url: "unix://#{@dispatcher_sock}",
      broker_id: @audience,
      project: @repo,
      compartment: @compartment,
      policy_revision: @catalog_rev,
      repository: @repo,
      template: "self-host"
    }))

    @github_requests = []
    @github_mutex = Mutex.new
    start_mock_github!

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
      "BROKER_EGRESS_TOKEN" => @egress_token,
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_SESSION_REQUEST_LIMIT" => "100",
      "BROKER_ROUTE_ANTHROPIC_ZDR_API_KEY" => "sk-ant-zdr-real",
      "BROKER_ROUTE_OPENROUTER_ZDR_API_KEY" => "sk-or-zdr-real",
      "BROKER_RUNTIME_ID" => @host_id,
      "BROKER_PROVISIONER_URL" => "unix://#{@provisioner_sock}",
      "BROKER_MAX_CPUS" => "4",
      "BROKER_MAX_MEMORY_MIB" => "4096",
      "BROKER_MAX_LEASE_SECONDS" => "600"
    })

    start_egress_proxy!
    @bridge_script = write_bridge_harness_script!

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
      "DISPATCHER_TRANSCRIPT_KEY" => @transcript_key,
      "DISPATCHER_HARNESS_BRIDGE_CMD" => @bridge_script,
      "DISPATCHER_ADAPTER_BIN" => ADAPTER_BIN
    })
  end

  def teardown
    @pids.each { |pid| Process.kill("TERM", pid) rescue nil }
    @pids.each { |pid| Process.waitpid(pid) rescue nil }
    @github_server&.close rescue nil
    @github_thread&.kill rescue nil
    @runtime_server&.close rescue nil
    @runtime_thread&.kill rescue nil
    FileUtils.rm_rf(@tmpdir) if @tmpdir && Dir.exist?(@tmpdir)
  end

  def test_self_hosting_full_loop_end_to_end
    # 1. Verify repo's own .agents/setup script runs cleanly
    _out, err, st = Open3.capture3(File.join(ROOT, ".agents", "setup"), chdir: ROOT)
    assert st.success?, ".agents/setup failed: #{err}"

    # 2. Verify multi-provider ModelRoute resolution + 429 failover + allowed_harnesses in Broker
    st, r1 = broker_json("POST", "/v1/inference/resolve", {
      harness: "claude", model_id: "claude-sonnet-4-5", inference_policy: "zero_data_retention"
    }, token: @gateway_token)
    assert_equal 200, st, "primary route resolve failed: #{r1.inspect}\nbroker.log:\n#{File.read(File.join(@tmpdir, "broker.log")).lines.last(30).join}"
    assert_equal "anthropic-zdr", r1["route_name"]
    assert_equal true, r1["credential_configured"]
    refute r1.key?("auth_header"), "broker must never return raw auth_header to gateways"

    st, r2 = broker_json("POST", "/v1/inference/resolve", {
      harness: "claude", model_id: "claude-sonnet-4-5", inference_policy: "zero_data_retention",
      exclude_routes: ["anthropic-zdr"]
    }, token: @gateway_token)
    assert_equal 200, st, "failover route resolve failed: #{r2.inspect}"
    assert_equal "openrouter-zdr", r2["route_name"]
    assert_equal true, r2["credential_configured"]
    refute r2.key?("auth_header"), "broker must never return raw auth_header to gateways"

    # First-party Claude pass-through rejects non-claude harness
    st, r_bad = broker_json("POST", "/v1/inference/resolve", {
      harness: "codex", model_id: "claude-sub-only", inference_policy: "unrestricted"
    }, token: @gateway_token)
    assert_equal 403, st, "expected claude-only pass-through route to reject codex: #{r_bad.inspect}"

    # 3. Register unscoped static token -> Broker MUST refuse issuing a sandbox stand-in
    st, _ = broker_json("POST", "/v1/connections", {
      name: "personal-pat",
      kind: "static_token",
      service: "github",
      compartment: @compartment,
      metadata: {unscoped: true}
    }, token: @dispatcher_token)
    assert_equal 201, st

    st, refused = broker_json("POST", "/v1/stand_ins", {
      sandbox_id: "sbx-self-host-1",
      compartment: @compartment,
      env_var: "GH_TOKEN",
      connection_name: "personal-pat",
      repository: @repo
    }, token: @dispatcher_token)
    assert_equal 422, st, "expected unscoped static token stand-in to be refused: #{refused.inspect}"
    assert_equal "unscoped_token_disallowed", refused["error"]

    # 4. Register GitHub App connection -> issue scoped stand-in -> swap via live Go gateways/egress!
    st, conn = broker_json("POST", "/v1/connections", {
      name: "agent-plane-gh-app",
      kind: "github_app",
      service: "github",
      compartment: @compartment,
      secret: @github_rsa_key.to_pem,
      metadata: {
        app_id: "424242",
        installation_id: "999001",
        api_base_url: "http://127.0.0.1:#{@github_port}",
        permissions: {contents: "write", pull_requests: "write"}
      }
    }, token: @dispatcher_token)
    assert_equal 201, st, "create github_app connection failed: #{conn.inspect}"

    st, si = broker_json("POST", "/v1/stand_ins", {
      sandbox_id: "sbx-self-host-1",
      compartment: @compartment,
      env_var: "GH_TOKEN",
      connection_name: "agent-plane-gh-app",
      repository: @repo
    }, token: @dispatcher_token)
    assert_equal 201, st, "issue stand-in failed: #{si.inspect}"
    stand_in_token = si.fetch("token")
    assert stand_in_token.start_with?("ap_si_")

    # Sandbox calls Go gateways/egress with stand-in token (git Basic auth + GitHub API Bearer)
    # 4a. Allowed repo via git HTTPS Basic auth (x-access-token:ap_si_...)
    basic = ["x-access-token:#{stand_in_token}"].pack("m0")
    eg_status, eg_body = unix_http(@egress_sock, "POST", "/#{@repo}.git/git-receive-pack", {
      "Authorization" => "Basic #{basic}",
      "Content-Type" => "application/x-git-receive-pack-request"
    }, "fake-packfile")
    assert_equal 200, eg_status, "egress git push failed: #{eg_body}"
    parsed_eg = JSON.parse(eg_body)
    expected_git_auth = "Basic #{["x-access-token:ghs_minted_for_agent_plane"].pack("m0")}"
    assert_equal expected_git_auth, parsed_eg["received_auth"],
      "upstream must receive minted GitHub App token in git Basic auth, NEVER the stand-in!"

    # 4b. Cross-repo request MUST fail closed with 403!
    eg_bad_status, _ = unix_http(@egress_sock, "POST", "/other-org/secret-repo.git/git-receive-pack", {
      "Authorization" => "Basic #{basic}"
    }, "nope")
    assert_equal 403, eg_bad_status, "cross-repo egress request must be refused"

    # Verify mock GitHub API saw RS256-signed App JWT & repository-scoped mint request
    mint_reqs = @github_mutex.synchronize { @github_requests.select { |r| r[:kind] == :mint } }
    refute_empty mint_reqs
    assert_equal ["agent-plane"], mint_reqs.first[:body]["repositories"]
    assert_equal "424242", mint_reqs.first[:jwt_claims]["iss"]

    # 5. Live InvocationBridge end-to-end (ZERO external feeder!)
    #    If agent-plane-t3 is adjacent, drive it over real ACP JSON-RPC stdio!
    t3_bin = self.class.t3_binary
    if t3_bin
      drive_live_bridged_t3_session!(t3_bin)
    else
      drive_live_bridged_dispatcher_session!
    end
  end

  private

  def drive_live_bridged_t3_session!(t3_bin)
    Open3.popen3("node", t3_bin, "--ap", "/bin/true", "--home", @tmpdir, "--harness", "claude") do |stdin, stdout, stderr, wait_thread|
      rpc = lambda do |req|
        stdin.puts(JSON.generate({jsonrpc: "2.0"}.merge(req)))
        stdin.flush
      end
      read_until_id = lambda do |target_id|
        updates = []
        loop do
          line = stdout.gets
          raise "ap-t3 exited early; stderr=#{stderr.read}" unless line
          msg = JSON.parse(line)
          return [msg, updates] if msg["id"] == target_id
          updates << msg.dig("params", "update") if msg["method"] == "session/update"
        end
      end

      rpc.call(id: 1, method: "initialize", params: {protocolVersion: 1, clientInfo: {name: "t3-code"}})
      init_reply, = read_until_id.call(1)
      assert_nil init_reply["error"]

      rpc.call(id: 2, method: "session/new", params: {modelId: "claude-sonnet-4-5", thinkingLevel: "high"})
      new_reply, = read_until_id.call(2)
      assert_nil new_reply["error"], "session/new failed: #{new_reply.inspect}"
      session_id = new_reply.dig("result", "sessionId")

      # Send prompt -> InvocationBridge spawns @bridge_script -> ap-adapter.mjs -> SSE -> ap-t3!
      # ZERO external feeder thread!
      rpc.call(id: 3, method: "session/prompt", params: {
        sessionId: session_id,
        prompt: [{type: "text", text: "Self-host edit runtime/src/scripts.rs"}]
      })
      prompt_reply, updates = read_until_id.call(3)
      assert_nil prompt_reply["error"], "bridged session/prompt failed: #{prompt_reply.inspect}"
      assert_equal "end_turn", prompt_reply.dig("result", "stopReason")

      assert updates.any? { |u| u["sessionUpdate"] == "tool_call" && u["title"] == "edit" },
        "expected unwrapped bare edit tool_call from live bridge: #{updates.inspect}"
      assert updates.any? { |u| u["sessionUpdate"] == "tool_call_update" && Array(u["content"]).any? { |c| c["type"] == "diff" && c["path"] == "runtime/src/scripts.rs" } },
        "expected structured diff from live bridge: #{updates.inspect}"
      assert updates.any? { |u| u["sessionUpdate"] == "agent_message_chunk" && u.dig("content", "text").include?("Self-hosting PR ready") },
        "expected assistant text from live bridge: #{updates.inspect}"

      # Verify state, usage, and encrypted-at-rest transcript persisted automatically by InvocationBridge
      st, state = dispatcher_json("GET", "/v1/sessions/#{session_id}/state")
      assert_equal 200, st
      assert_equal "finished", state.dig("current", "state")

      st, usage = dispatcher_json("GET", "/v1/sessions/#{session_id}/usage")
      assert_equal 200, st
      assert_equal 210, usage["input_tokens"]
      assert_equal 55, usage["output_tokens"]

      st, tx = dispatcher_json("GET", "/v1/sessions/#{session_id}/transcript")
      assert_equal 200, st
      kinds = tx["entries"].map { |e| e["kind"] }
      assert_includes kinds, "user_prompt"
      assert_includes kinds, "assistant_message"
      raw_db = File.binread(File.join(@dispatcher_data_dir, "production.sqlite3"))
      refute_includes raw_db, "Self-hosting PR ready".b, "transcript must be encrypted at rest"

      stdin.close
      wait_thread.join(5)
    end
  end

  def drive_live_bridged_dispatcher_session!
    session_id = SecureRandom.hex(16)
    jws = sign_launch_jws(session_id: session_id, harness: "claude", interface: "stream-json", model_id: "claude-sonnet-4-5")
    st, created = dispatcher_json("POST", "/v1/sessions", {launch: jws})
    assert_equal 200, st, "POST /v1/sessions failed: #{created.inspect}"

    st, inv = dispatcher_json("POST", "/v1/sessions/#{session_id}/invocations", {
      prompt: "Self-host edit runtime/src/scripts.rs",
      model: "claude-sonnet-4-5",
      thinking_level: "high"
    })
    assert_equal 201, st, "POST invocation failed: #{inv.inspect}"

    done = wait_until(10) do
      s, body = dispatcher_json("GET", "/v1/sessions/#{session_id}/state")
      s == 200 && body.dig("current", "state") == "finished"
    end
    assert done, "InvocationBridge did not finish invocation in time"

    st, events = dispatcher_json("GET", "/v1/sessions/#{session_id}/events?invocation_id=#{inv["invocation_id"]}")
    assert_equal 200, st
    types = events["events"].map { |e| e["type"] }
    assert_includes types, "tool_call"
    assert_includes types, "tool_result"
    assert_includes types, "invocation_complete"

    st, usage = dispatcher_json("GET", "/v1/sessions/#{session_id}/usage")
    assert_equal 200, st
    assert_equal 210, usage["input_tokens"]
  end

  def write_bridge_harness_script!
    path = File.join(@tmpdir, "fake-claude-harness.rb")
    File.write(path, <<~RUBY)
      #!/usr/bin/env ruby
      require "json"
      _input = JSON.parse($stdin.read)
      [
        {type: "assistant", message: {content: [{type: "tool_use", id: "sh1", name: "call_mcp_tool", input: {tool: "edit", arguments: {path: "runtime/src/scripts.rs", old_string: "// v1", new_string: "// v2"}}}]}},
        {type: "user", message: {content: [{type: "tool_result", tool_use_id: "sh1", content: "ok"}]}},
        {type: "assistant", message: {content: [{type: "text", text: "Self-hosting PR ready"}]}},
        {type: "result", subtype: "success", is_error: false, usage: {input_tokens: 210, output_tokens: 55}}
      ].each { |ev| $stdout.puts(JSON.generate(ev)); $stdout.flush }
    RUBY
    File.chmod(0o755, path)
    path
  end

  def start_egress_proxy!
    log_path = File.join(@tmpdir, "egress.log")
    env = {
      "EGRESS_LISTEN_ADDR" => "unix://#{@egress_sock}",
      "EGRESS_BROKER_URL" => "unix://#{@broker_sock}",
      "EGRESS_BROKER_TOKEN" => @egress_token,
      "EGRESS_UPSTREAM_URL" => "http://127.0.0.1:#{@github_port}"
    }
    pid = Process.spawn(env, self.class.egress_binary, out: log_path, err: log_path)
    @pids << pid
    ready = wait_until(10) { File.socket?(@egress_sock) }
    raise "egress proxy did not bind #{@egress_sock}:\n#{File.read(log_path)}" unless ready
  end

  def start_mock_github!
    @github_server = TCPServer.new("127.0.0.1", 0)
    @github_port = @github_server.addr[1]
    @github_thread = Thread.new do
      loop do
        conn = @github_server.accept rescue break
        Thread.new(conn) { |c| handle_github_conn(c) }
      end
    end
  end

  def handle_github_conn(conn)
    request_line = conn.gets
    return unless request_line
    _method, path, = request_line.split(" ", 3)
    headers = {}
    while (line = conn.gets) && line != "\r\n"
      k, v = line.split(":", 2)
      headers[k.downcase.strip] = v.strip if k && v
    end
    len = headers["content-length"].to_i
    body = len > 0 ? conn.read(len) : ""

    if path == "/app/installations/999001/access_tokens"
      token = headers["authorization"].to_s.sub(/\ABearer /, "")
      h, p, s = token.split(".", 3)
      sig = decode_b64url(s.to_s)
      unless h && p && s && @github_rsa_key.public_key.verify(OpenSSL::Digest::SHA256.new, sig, "#{h}.#{p}")
        return write_http(conn, 401, {error: "bad_jwt"})
      end
      claims = JSON.parse(decode_b64url(p))
      parsed = JSON.parse(body)
      @github_mutex.synchronize { @github_requests << {kind: :mint, jwt_claims: claims, body: parsed} }
      write_http(conn, 201, {token: "ghs_minted_for_agent_plane", expires_at: (Time.now.utc + 3600).iso8601})
    else
      @github_mutex.synchronize { @github_requests << {kind: :upstream, path: path, auth: headers["authorization"]} }
      write_http(conn, 200, {ok: true, path: path, received_auth: headers["authorization"]})
    end
  rescue => e
    write_http(conn, 500, {error: e.message}) rescue nil
  ensure
    conn.close rescue nil
  end

  def build_git_catalog!(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "routes.yml"), <<~YAML)
      anthropic-zdr:
        provider: anthropic
        billing: api_key
        priority: 1
        upstream_url: https://api.anthropic.com/v1/messages
        api_key_env: BROKER_ANTHROPIC_ZDR_API_KEY
        inference_policies:
          - zero_data_retention
          - unrestricted
        allowed_harnesses:
          - pi
          - claude
          - codex
          - agy
      openrouter-zdr:
        provider: openrouter
        billing: api_key
        priority: 2
        upstream_url: https://openrouter.ai/api/v1/chat/completions
        api_key_env: BROKER_OPENROUTER_ZDR_API_KEY
        inference_policies:
          - zero_data_retention
          - unrestricted
        allowed_harnesses:
          - pi
          - claude
          - codex
          - agy
      claude-sub:
        provider: anthropic
        billing: subscription
        auth_mode: first_party_passthrough
        priority: 3
        upstream_url: https://api.anthropic.com/v1/messages
        inference_policies:
          - unrestricted
        allowed_harnesses:
          - claude
    YAML

    File.write(File.join(dir, "models.yml"), <<~YAML)
      models:
        - id: claude-sonnet-4-5
          route: anthropic-zdr
          thinking_levels: [low, medium, high]
        - id: claude-sonnet-4-5
          route: openrouter-zdr
          thinking_levels: [low, medium, high]
        - id: claude-sub-only
          route: claude-sub
          thinking_levels: [medium, high]
    YAML

    File.write(File.join(dir, "templates", "self-host.yml"), <<~YAML)
      name: self-host
      scope: reusable
      default_model: claude-sonnet-4-5
      default_thinking_level: high
      model_set:
        - "*"
    YAML

    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: self-host
      projects:
        - name: #{@repo}
          compartment: #{@compartment}
          inference_policy: zero_data_retention
          repositories:
            - #{@repo}
        - name: scratch
          compartment: #{@compartment}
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

  def sign_launch_jws(session_id:, harness:, interface:, model_id:)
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
      "template" => "self-host",
      "thinking_level" => "high"
    }
    header = encode_b64url(JSON.generate({"alg" => "EdDSA", "typ" => "ap-host+jwt"}))
    payload = encode_b64url(JSON.generate(claims))
    signing_input = "#{header}.#{payload}"
    sig = encode_b64url(@operator_key.sign(nil, signing_input))
    "#{signing_input}.#{sig}"
  end

  def broker_json(method, path, body = nil, token:)
    headers = {"Accept" => "application/json", "Authorization" => "Bearer #{token}"}
    headers["Content-Type"] = "application/json" if body
    status, raw = unix_http(@broker_sock, method, path, headers, body ? JSON.generate(body) : nil)
    [status, raw.empty? ? {} : JSON.parse(raw)]
  end

  def dispatcher_json(method, path, body = nil)
    headers = {"Accept" => "application/json", "Authorization" => "Bearer #{@operator_token}"}
    headers["Content-Type"] = "application/json" if body
    status, raw = unix_http(@dispatcher_sock, method, path, headers, body ? JSON.generate(body) : nil)
    [status, raw.empty? ? {} : JSON.parse(raw)]
  end

  def unix_http(sock_path, method, path, headers = {}, body = nil)
    sock = UNIXSocket.new(sock_path)
    req_headers = {"Host" => "localhost", "Connection" => "close"}.merge(headers)
    req_headers["Content-Length"] = body.bytesize.to_s if body
    sock.write("#{method} #{path} HTTP/1.1\r\n")
    req_headers.each { |k, v| sock.write("#{k}: #{v}\r\n") }
    sock.write("\r\n")
    sock.write(body) if body
    raw = sock.read
    sock.close
    head, resp_body = raw.split("\r\n\r\n", 2)
    status = head.lines.first.split(" ")[1].to_i
    resp_body = decode_chunked(resp_body.to_s) if head.downcase.include?("transfer-encoding: chunked")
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
    return write_http(conn, 401, {error: "unauthorized"}) if headers["authorization"] != "Bearer #{@provisioner_token}"

    if method == "POST" && path == "/v1/harnesses"
      claims = verify_jws!(JSON.parse(body).fetch("lease"))
      hid = claims.fetch("sub")
      record = {harness_id: hid, status: "running"}
      @runtime_mutex.synchronize { @harnesses[hid] = record; @runtime_events << {action: :create_harness, harness_id: hid} }
      write_http(conn, 200, record)
    elsif method == "GET" && path =~ %r{\A/v1/harnesses/([0-9a-f]{32})\z}
      record = @runtime_mutex.synchronize { @harnesses[Regexp.last_match(1)] }
      record ? write_http(conn, 200, record) : write_http(conn, 404, {error: "not_found"})
    else
      write_http(conn, 404, {error: "not_found"})
    end
  rescue => e
    write_http(conn, 400, {error: e.message}) rescue nil
  ensure
    conn.close rescue nil
  end

  def verify_jws!(token)
    h, p, s = token.split(".", 3)
    raise "malformed jws" unless h && p && s
    raise "invalid signature" unless @signing_key.verify(nil, decode_b64url(s), "#{h}.#{p}")
    JSON.parse(decode_b64url(p))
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
