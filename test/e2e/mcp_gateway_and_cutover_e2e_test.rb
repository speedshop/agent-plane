# frozen_string_literal: true

require "minitest/autorun"
require "fileutils"
require "json"
require "open3"
require "openssl"
require "securerandom"
require "socket"
require "tmpdir"

class McpGatewayAndCutoverE2ETest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def self.mcp_binary
    @mcp_binary ||= begin
      bin = File.join(Dir.tmpdir, "ap-gateway-mcp-e2e-#{Process.pid}")
      ok = system("go", "build", "-o", bin, "./cmd/ap-gateway", chdir: File.join(ROOT, "gateways"))
      raise "failed to build ap-gateway binary" unless ok
      at_exit { FileUtils.rm_f(bin) }
      bin
    end
  end

  def setup
    @tmpdir = Dir.mktmpdir("ap-mcp-cutover-", "/tmp")
    File.chmod(0o700, @tmpdir)
    @pids = []

    @repo = "acme/backend"
    @compartment = "acme"
    @host_id = SecureRandom.uuid
    @audience = SecureRandom.uuid

    @operator_token = SecureRandom.hex(32)
    @dispatcher_token = SecureRandom.hex(32)
    @broker_token = SecureRandom.hex(32)
    @provisioner_token = SecureRandom.hex(32)
    @gateway_token = SecureRandom.hex(32)
    @broker_enc_key = SecureRandom.hex(32)

    @operator_key = OpenSSL::PKey.generate_key("ED25519")
    @signing_key = OpenSSL::PKey.generate_key("ED25519")

    @operator_pub_path = write_private("operator.pem", @operator_key.public_to_pem)
    @signing_priv_path = write_private("signing.pem", @signing_key.private_to_pem)
    @signing_pub_path = write_private("broker.pem", @signing_key.public_to_pem)
    @host_key_path = write_private("host.key", SecureRandom.hex(32))

    @catalog_dir = File.join(@tmpdir, "catalog")
    @catalog_rev = build_git_catalog!(@catalog_dir)

    @provisioner_sock = File.join(@tmpdir, "provisioner.sock")
    @broker_sock = File.join(@tmpdir, "broker.sock")
    @dispatcher_sock = File.join(@tmpdir, "dispatcher.sock")
    @mcp_sock = File.join(@tmpdir, "mcp.sock")
    @broker_db_path = File.join(@tmpdir, "broker-data", "broker.sqlite3")

    @upstream_calls = []
    @upstream_mutex = Mutex.new
    start_mock_mcp_upstream!

    start_rails_service!("apps/provisioner", @provisioner_sock, {
      "RAILS_ENV" => "production",
      "SECRET_KEY_BASE" => SecureRandom.hex(32),
      "PROVISIONER_DATA_DIR" => File.join(@tmpdir, "provisioner-data"),
      "PROVISIONER_RUNTIME_ID" => @host_id,
      "PROVISIONER_BROKER_TOKEN" => @broker_token,
      "PROVISIONER_RUNTIME_TOKEN" => @provisioner_token,
      "PROVISIONER_LEASE_PUBLIC_KEY_FILE" => @signing_pub_path,
      "PROVISIONER_RUNTIME_SOCKET" => File.join(@tmpdir, "unused-runtime.sock")
    })

    start_rails_service!("apps/broker", @broker_sock, {
      "RAILS_ENV" => "production",
      "SECRET_KEY_BASE" => SecureRandom.hex(32),
      "BROKER_DB_PATH" => @broker_db_path,
      "BROKER_ENCRYPTION_KEY" => @broker_enc_key,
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
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_ALLOW_LOOPBACK_UPSTREAMS" => "1",
      "BROKER_SESSION_REQUEST_LIMIT" => "100",
      "BROKER_RUNTIME_ID" => @host_id,
      "BROKER_PROVISIONER_URL" => "unix://#{@provisioner_sock}",
      "BROKER_MAX_CPUS" => "4",
      "BROKER_MAX_MEMORY_MIB" => "4096",
      "BROKER_MAX_LEASE_SECONDS" => "600"
    })

    start_rails_service!("apps/dispatcher", @dispatcher_sock, {
      "RAILS_ENV" => "production",
      "SECRET_KEY_BASE" => SecureRandom.hex(32),
      "DISPATCHER_DATA_DIR" => File.join(@tmpdir, "dispatcher-data"),
      "DISPATCHER_OPERATOR_TOKEN" => @operator_token,
      "DISPATCHER_OPERATOR_PUBLIC_KEY_FILE" => @operator_pub_path,
      "DISPATCHER_BROKER_TOKEN" => @dispatcher_token,
      "DISPATCHER_BROKER_ID" => @audience,
      "DISPATCHER_BROKER_URL" => "unix://#{@broker_sock}",
      "DISPATCHER_PROJECT" => @repo,
      "DISPATCHER_COMPARTMENT" => @compartment,
      "DISPATCHER_REPOSITORY" => @repo,
      "DISPATCHER_POLICY_REVISION" => @catalog_rev,
      "DISPATCHER_CATALOG_PATH" => @catalog_dir
    })

    start_mcp_gateway!
  end

  def teardown
    @pids.each { |pid| Process.kill("TERM", pid) rescue nil }
    @pids.each { |pid| Process.waitpid(pid) rescue nil }
    @upstream_server&.close rescue nil
    @upstream_thread&.kill rescue nil
    FileUtils.rm_rf(@tmpdir) if @tmpdir && Dir.exist?(@tmpdir)
  end

  def test_encrypted_broker_mcp_gateway_health_and_catalog_reload_end_to_end
    [@provisioner_sock, @broker_sock, @dispatcher_sock, @mcp_sock].each do |sock|
      st, body = unix_http(sock, "GET", "/health")
      assert_equal 200, st, "/health failed on #{sock}: #{body}"
      assert_equal "ok", JSON.parse(body)["status"]
    end

    secret_token = "acme-upstream-secret-#{SecureRandom.hex(8)}"
    st, conn = broker_json("POST", "/v1/connections", {
      name: "acme-tracker",
      kind: "static_token",
      service: "tracker",
      compartment: @compartment,
      secret: secret_token,
      metadata: {scopes: ["issues:read"]}
    }, token: @dispatcher_token)
    assert_equal 201, st, "create connection failed: #{conn.inspect}"
    refute conn.key?("secret"), "API response must never return connection secret"

    raw_broker_db = File.binread(@broker_db_path)
    refute_includes raw_broker_db, secret_token.b, "Connection secret must be AES-256-GCM encrypted at rest in SQLite!"

    session_id = SecureRandom.hex(16)
    st, tok_resp = broker_json("POST", "/v1/mcp/tokens", {
      session_id: session_id,
      compartment: @compartment,
      toolkit: "acme-tools",
      connection_name: "acme-tracker",
      upstream_url: "http://127.0.0.1:#{@upstream_port}/mcp",
      allowed_tools: %w[get_issue list_projects],
      forbidden_tools: %w[delete_org],
      ttl_seconds: 300
    }, token: @dispatcher_token)
    assert_equal 201, st, "issue mcp token failed: #{tok_resp.inspect}"
    mcp_token = tok_resp.fetch("token")
    assert mcp_token.start_with?("ap_mcp_")

    st, list_body = mcp_rpc("acme-tools", mcp_token, {jsonrpc: "2.0", id: 1, method: "tools/list", params: {}})
    assert_equal 200, st, "tools/list failed: #{list_body.inspect}"
    tool_names = list_body.dig("result", "tools").map { |t| t["name"] }
    assert_equal %w[call_tool describe_tool read_tool_output search_tools], tool_names.sort

    st, search_body = mcp_rpc("acme-tools", mcp_token, {
      jsonrpc: "2.0", id: 10, method: "tools/call",
      params: {name: "search_tools", arguments: {}}
    })
    assert_equal 200, st, "search_tools failed: #{search_body.inspect}"
    search_text = search_body.dig("result", "content", 0, "text").to_s
    assert_includes search_text, "get_issue"
    assert_includes search_text, "list_projects"
    refute_includes search_text, "delete_org"

    st, call_body = mcp_rpc("acme-tools", mcp_token, {
      jsonrpc: "2.0", id: 2, method: "tools/call",
      params: {name: "call_tool", arguments: {name: "get_issue", arguments: {id: "ACM-42"}}}
    })
    assert_equal 200, st, "tools/call get_issue failed: #{call_body.inspect}"
    assert_equal "issue ACM-42", call_body.dig("result", "content", 0, "text")
    last_upstream = @upstream_mutex.synchronize { @upstream_calls.last }
    assert_equal "Bearer #{secret_token}", last_upstream[:auth]

    st_forb, _ = mcp_rpc("acme-tools", mcp_token, {
      jsonrpc: "2.0", id: 3, method: "tools/call",
      params: {name: "call_tool", arguments: {name: "delete_org", arguments: {}}}
    })
    assert_equal 403, st_forb

    st_dir, dir_tok_resp = broker_json("POST", "/v1/mcp/tokens", {
      session_id: session_id,
      compartment: @compartment,
      toolkit: "acme-tools",
      connection_name: "acme-tracker",
      upstream_url: "http://127.0.0.1:#{@upstream_port}/mcp",
      allowed_tools: %w[get_issue list_projects],
      forbidden_tools: %w[delete_org],
      metadata: {exposure: "direct"},
      ttl_seconds: 300
    }, token: @dispatcher_token)
    assert_equal 201, st_dir, "issue direct mcp token failed: #{dir_tok_resp.inspect}"
    st_dir_list, dir_list_body = mcp_rpc("acme-tools", dir_tok_resp.fetch("token"), {jsonrpc: "2.0", id: 11, method: "tools/list", params: {}})
    assert_equal 200, st_dir_list
    dir_tool_names = dir_list_body.dig("result", "tools").map { |t| t["name"] }
    assert_equal %w[get_issue list_projects read_tool_output], dir_tool_names.sort

    st_wrong_tk, _ = mcp_rpc("globex-tools", mcp_token, {
      jsonrpc: "2.0", id: 4, method: "tools/list", params: {}
    })
    assert_equal 403, st_wrong_tk

    st_rev, _ = broker_json("POST", "/v1/mcp/tokens/#{session_id}/revoke", {}, token: @dispatcher_token)
    assert_equal 200, st_rev
    st_after, _ = mcp_rpc("acme-tools", mcp_token, {jsonrpc: "2.0", id: 5, method: "tools/list", params: {}})
    assert_equal 403, st_after

    new_rev = add_globex_to_catalog!(@catalog_dir)
    st_rel, rel_body = dispatcher_json("POST", "/v1/admin/catalog/reload", {policy_revision: new_rev})
    assert_equal 200, st_rel, "dispatcher reload failed: #{rel_body.inspect}"
    assert_equal new_rev, rel_body["policy_revision"]

    st_res, resolved = dispatcher_json("POST", "/v1/projects/resolve", {repository: "globex/web"})
    assert_equal 200, st_res, "resolve newly reloaded globex/web failed: #{resolved.inspect}"
    assert_equal "globex", resolved.dig("project", "compartment")
  end

  STATELESS_META = {
    "io.modelcontextprotocol/protocolVersion" => "2026-07-28",
    "io.modelcontextprotocol/clientInfo" => {"name" => "calendar-client", "version" => "1"},
    "io.modelcontextprotocol/clientCapabilities" => {}
  }.freeze

  def test_stateless_discovery_keeps_protocol_context_for_progressive_tools
    status, connection = broker_json("POST", "/v1/connections", {
      name: "acme-calendar", kind: "static_token", service: "calendar",
      compartment: @compartment, secret: SecureRandom.hex(32)
    }, token: @dispatcher_token)
    assert_equal 201, status, connection.inspect
    status, issued = broker_json("POST", "/v1/mcp/tokens", {
      session_id: SecureRandom.hex(16), compartment: @compartment, toolkit: "calendar",
      connection_name: "acme-calendar", upstream_url: "http://127.0.0.1:#{@upstream_port}/calendar",
      allowed_tools: %w[list_calendars], forbidden_tools: %w[delete_event], ttl_seconds: 300
    }, token: @dispatcher_token)
    assert_equal 201, status
    token = issued.fetch("token")
    request = lambda do |id, method, params = {}|
      meta = method == "tools/call" ? STATELESS_META.merge("progressToken" => id) : STATELESS_META
      mcp_rpc("calendar", token, {jsonrpc: "2.0", id: id, method: method, params: params.merge(_meta: meta)})
    end

    status, discovery = request.call(1, "server/discover")
    assert_equal 200, status
    assert_equal ["2026-07-28"], discovery.dig("result", "supportedVersions")
    status, wrappers = request.call(2, "tools/list")
    assert_equal 200, status
    assert_includes wrappers.dig("result", "tools").map { |tool| tool["name"] }, "search_tools"

    status, search = request.call(3, "tools/call", name: "search_tools", arguments: {query: "calendar"})
    assert_equal 200, status, search.inspect
    assert_includes search.dig("result", "content", 0, "text"), "list_calendars"
    refute_includes search.dig("result", "content", 0, "text"), "delete_event"
    status, description = request.call(4, "tools/call", name: "describe_tool", arguments: {name: "list_calendars"})
    assert_equal 200, status
    assert_includes description.dig("result", "content", 0, "text"), "list_calendars"
    status, calendars = request.call(5, "tools/call", name: "call_tool", arguments: {name: "list_calendars", arguments: {}})
    assert_equal 200, status, calendars.inspect
    assert_equal "calendar list", calendars.dig("result", "content", 0, "text")
    status, = request.call(6, "tools/call", name: "call_tool", arguments: {name: "delete_event"})
    assert_equal 403, status
    assert_equal %w[server/discover tools/list tools/call], @upstream_mutex.synchronize { @upstream_calls.map { |call| call[:method] } }
  end

  private

  def mcp_rpc(toolkit, token, payload)
    st, raw = unix_http(@mcp_sock, "POST", "/mcp/#{toolkit}", {
      "Accept" => "application/json",
      "Content-Type" => "application/json",
      "Authorization" => "Bearer #{token}"
    }, JSON.generate(payload))
    parsed = begin
      raw.empty? ? {} : JSON.parse(raw)
    rescue JSON::ParserError
      {"raw" => raw}
    end
    [st, parsed]
  end

  def start_mcp_gateway!
    st, svc = broker_json("POST", "/v1/services", {
      service_id: "mcp-gateway",
      service_kind: "mcp-gateway",
      compartment: @compartment,
      allowed_audiences: ["broker"]
    }, token: @dispatcher_token)
    raise "failed to register mcp-gateway service identity: #{st} #{svc.inspect}" unless st == 201

    @mcp_service_token = svc.fetch("token")
    log_path = File.join(@tmpdir, "mcp-gateway.log")
    pid = Process.spawn({
      "MCP_LISTEN_ADDR" => "unix://#{@mcp_sock}",
      "MCP_BROKER_URL" => "unix://#{@broker_sock}",
      "MCP_BROKER_TOKEN" => @mcp_service_token
    }, self.class.mcp_binary, "mcp", out: log_path, err: log_path)
    @pids << pid
    ready = wait_until(10) { File.socket?(@mcp_sock) }
    raise "mcp gateway did not bind:\n#{File.read(log_path)}" unless ready
  end

  def start_mock_mcp_upstream!
    @upstream_server = TCPServer.new("127.0.0.1", 0)
    @upstream_port = @upstream_server.addr[1]
    @upstream_thread = Thread.new do
      loop do
        conn = @upstream_server.accept rescue break
        Thread.new(conn) { |c| handle_upstream_conn(c) }
      end
    end
  end

  def handle_upstream_conn(conn)
    line = conn.gets
    return unless line
    headers = {}
    while (h = conn.gets) && h != "\r\n"
      k, v = h.split(":", 2)
      headers[k.downcase.strip] = v.strip if k && v
    end
    body = conn.read(headers["content-length"].to_i)
    req = JSON.parse(body)
    @upstream_mutex.synchronize { @upstream_calls << {method: req["method"], auth: headers["authorization"]} }

    return serve_calendar(conn, headers, req) if line.start_with?("POST /calendar ")

    result = case req["method"]
    when "tools/list"
      {tools: [{name: "get_issue"}, {name: "list_projects"}, {name: "delete_org"}]}
    when "tools/call"
      {content: [{type: "text", text: "issue #{req.dig("params", "arguments", "id")}"}]}
    else
      {}
    end
    write_http(conn, 200, {jsonrpc: "2.0", id: req["id"], result: result})
  rescue => e
    write_http(conn, 500, {error: e.message}) rescue nil
  ensure
    conn.close rescue nil
  end

  def serve_calendar(conn, headers, req)
    method = req.fetch("method")
    unless req.dig("params", "_meta") == STATELESS_META
      return write_http(conn, 400, {error: "Missing Mcp-Session-Id header"})
    end
    if method != "server/discover" && (headers["mcp-protocol-version"] != "2026-07-28" ||
        headers["mcp-method"] != method || headers["mcp-name"] != req.dig("params", "name"))
      return write_http(conn, 400, {error: "MCP headers do not match the forwarded request"})
    end
    result = case method
    when "server/discover"
      {supportedVersions: ["2026-07-28"], capabilities: {tools: {}}}
    when "tools/list"
      {tools: [{name: "list_calendars"}, {name: "delete_event"}]}
    when "tools/call"
      return write_http(conn, 400, {error: "wrong tool"}) unless req.dig("params", "name") == "list_calendars"
      {content: [{type: "text", text: "calendar list"}]}
    end
    write_http(conn, 200, {jsonrpc: "2.0", id: req["id"], result: result})
  end

  def build_git_catalog!(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "templates", "acme.yml"), <<~YAML)
      name: acme
      scope: compartment-pinned
      compartment: acme
      default_model: claude-sonnet-4-5
      model_set: ["*"]
    YAML
    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: acme
      projects:
        - name: acme/backend
          compartment: acme
          inference_policy: zero_data_retention
          repositories: [acme/backend]
        - name: scratch
          compartment: acme
          inference_policy: unrestricted
    YAML
    git_env = {"GIT_AUTHOR_NAME" => "Test", "GIT_AUTHOR_EMAIL" => "test@example.com", "GIT_COMMITTER_NAME" => "Test", "GIT_COMMITTER_EMAIL" => "test@example.com"}
    raise "git init" unless system(git_env, "git", "-C", dir, "init", "-q")
    raise "git add" unless system(git_env, "git", "-C", dir, "add", ".")
    raise "git commit" unless system(git_env, "git", "-C", dir, "commit", "-q", "-m", "init")
    Open3.capture2("git", "-C", dir, "rev-parse", "HEAD").first.strip
  end

  def add_globex_to_catalog!(dir)
    File.write(File.join(dir, "templates", "globex.yml"), <<~YAML)
      name: globex
      scope: compartment-pinned
      compartment: globex
      default_model: claude-sonnet-4-5
      model_set: ["*"]
    YAML
    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: acme
      projects:
        - name: acme/backend
          compartment: acme
          inference_policy: zero_data_retention
          repositories: [acme/backend]
        - name: globex/web
          compartment: globex
          default_template: globex
          inference_policy: zero_data_retention
          repositories: [globex/web]
        - name: scratch
          compartment: acme
          inference_policy: unrestricted
    YAML
    git_env = {"GIT_AUTHOR_NAME" => "Test", "GIT_AUTHOR_EMAIL" => "test@example.com", "GIT_COMMITTER_NAME" => "Test", "GIT_COMMITTER_EMAIL" => "test@example.com"}
    raise "git add" unless system(git_env, "git", "-C", dir, "add", ".")
    raise "git commit" unless system(git_env, "git", "-C", dir, "commit", "-q", "-m", "add globex")
    Open3.capture2("git", "-C", dir, "rev-parse", "HEAD").first.strip
  end

  def broker_json(method, path, body = nil, token:)
    headers = {"Accept" => "application/json", "Authorization" => "Bearer #{token}"}
    headers["Content-Type"] = "application/json" if body
    st, raw = unix_http(@broker_sock, method, path, headers, body ? JSON.generate(body) : nil)
    parsed = begin
      raw.empty? ? {} : JSON.parse(raw)
    rescue JSON::ParserError
      {"raw" => raw}
    end
    [st, parsed]
  end

  def dispatcher_json(method, path, body = nil)
    headers = {"Accept" => "application/json", "Authorization" => "Bearer #{@operator_token}"}
    headers["Content-Type"] = "application/json" if body
    st, raw = unix_http(@dispatcher_sock, method, path, headers, body ? JSON.generate(body) : nil)
    parsed = begin
      raw.empty? ? {} : JSON.parse(raw)
    rescue JSON::ParserError
      {"raw" => raw}
    end
    [st, parsed]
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
    if head.downcase.include?("transfer-encoding: chunked")
      out = +""
      idx = 0
      while idx < resp_body.bytesize
        crlf = resp_body.index("\r\n", idx)
        break unless crlf
        size = resp_body[idx...crlf].to_i(16)
        break if size == 0
        out << resp_body.byteslice(crlf + 2, size)
        idx = crlf + 2 + size + 2
      end
      resp_body = out
    end
    [status, resp_body.to_s]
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
    ok = Bundler.with_unbundled_env { system(env, "bundle", "exec", "bin/rails", "db:migrate", chdir: dir, out: log_path, err: log_path) }
    raise "migrate failed for #{rel_dir}:\n#{File.read(log_path)}" unless ok
    pid = Bundler.with_unbundled_env do
      Process.spawn(env, "bundle", "exec", "puma", "-C", "-", "-t", "2:4", "-b", "unix://#{sock_path}", chdir: dir, out: [log_path, "a"], err: [log_path, "a"])
    end
    @pids << pid
    raise "#{rel_dir} did not bind:\n#{File.read(log_path)}" unless wait_until(20) { File.socket?(sock_path) }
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
