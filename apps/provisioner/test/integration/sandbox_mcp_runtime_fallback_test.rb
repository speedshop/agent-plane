require "test_helper"
require "socket"

class SandboxMcpRuntimeFallbackTest < ActionDispatch::IntegrationTest
  self.use_transactional_tests = false

  SECRET = "test-sandbox-capability-secret"
  RUNTIME_TOKEN = "test-runtime-token"

  setup do
    @data_dir = Dir.mktmpdir("provisioner-mcp-runtime-test-")
    @received_calls = []
    @next_status = 200
    @tcp_server = TCPServer.new("127.0.0.1", 0)
    port = @tcp_server.addr[1]

    @server_thread = Thread.new do
      loop do
        client = @tcp_server.accept
        request_line = client.gets
        next unless request_line

        _method, path, _proto = request_line.split(" ", 3)
        headers = {}
        while (line = client.gets) && line != "\r\n"
          k, v = line.split(":", 2)
          headers[k.downcase.strip] = v.to_s.strip if k
        end
        len = headers["content-length"].to_i
        raw_body = len > 0 ? client.read(len) : ""
        body = JSON.parse(raw_body)
        @received_calls << {path: path, auth: headers["authorization"], body: body}
        if @next_status != 200
          status = @next_status
          reason = (status == 409) ? "Conflict" : "Service Unavailable"
          json = JSON.generate("error" => "sandbox_exited")
          client.write("HTTP/1.1 #{status} #{reason}\r\nContent-Type: application/json\r\nContent-Length: #{json.bytesize}\r\nConnection: close\r\n\r\n#{json}")
          client.close
          next
        end
        tool = body["tool"]
        args = body["arguments"] || {}
        reply = case tool
        when "read"
          {"exit_code" => 0, "stdout" => "line1\nline2\n", "stderr" => ""}
        when "write", "edit"
          {"exit_code" => 0, "stdout" => "ok", "stderr" => ""}
        when "bash"
          {"exit_code" => 0, "stdout" => "ran: #{args["command"]}\n", "stderr" => ""}
        else
          {"exit_code" => 1, "stdout" => "", "stderr" => "unknown tool"}
        end
        json = JSON.generate(reply)
        client.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{json.bytesize}\r\nConnection: close\r\n\r\n#{json}")
        client.close
      end
    rescue IOError, Errno::EBADF
      nil
    end

    @prev_env = {
      "PROVISIONER_DATA_DIR" => ENV["PROVISIONER_DATA_DIR"],
      "PROVISIONER_SANDBOX_CAPABILITY_SECRET" => ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"],
      "PROVISIONER_RUNTIME_URL" => ENV["PROVISIONER_RUNTIME_URL"],
      "PROVISIONER_RUNTIME_TOKEN" => ENV["PROVISIONER_RUNTIME_TOKEN"]
    }
    ENV["PROVISIONER_DATA_DIR"] = @data_dir
    ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"] = SECRET
    ENV["PROVISIONER_RUNTIME_URL"] = "http://127.0.0.1:#{port}"
    ENV["PROVISIONER_RUNTIME_TOKEN"] = RUNTIME_TOKEN

    ManagedSandbox.delete_all
    SandboxOperation.delete_all
  end

  teardown do
    @tcp_server&.close unless @tcp_server&.closed?
    @server_thread&.join(2)
    ManagedSandbox.delete_all
    SandboxOperation.delete_all
    @prev_env.each { |k, v| v.nil? ? ENV.delete(k) : ENV[k] = v }
    FileUtils.rm_rf(@data_dir)
  end

  def call_mcp(name, arguments, sandbox_id:, session_id:)
    token = SandboxCapabilityToken.sign(
      {
        "session_id" => session_id,
        "compartment" => "engineering",
        "project" => "demo",
        "repository" => "speedshop/demo",
        "default_sandbox_id" => sandbox_id,
        "max_cpus" => 2,
        "max_memory_mib" => 2048,
        "max_concurrent" => 2,
        "broker_id" => "broker-1",
        "exp" => Time.now.to_i + 300
      },
      secret: SECRET
    )
    post "/mcp/sandbox",
      params: JSON.generate({"jsonrpc" => "2.0", "id" => 1, "method" => "tools/call", "params" => {"name" => name, "arguments" => arguments}}),
      headers: {"Content-Type" => "application/json", "Authorization" => "Bearer #{token}"}
    assert_response :success
    JSON.parse(response.body).fetch("result")
  end

  test "read_file, write_file, and exec forward to runtime-managed SandboxOperation when no local ManagedSandbox exists" do
    session_id = SecureRandom.hex(16)
    sandbox_id = SecureRandom.hex(16)
    SandboxOperation.create!(
      operation_id: sandbox_id,
      sandbox_id: sandbox_id,
      runtime_id: sandbox_id,
      lease_digest: Digest::SHA256.hexdigest("test-#{sandbox_id}")
    )

    read_res = call_mcp("read_file", {"path" => "README.md"}, sandbox_id: sandbox_id, session_id: session_id)
    assert_equal false, read_res["isError"]
    assert_equal "line1\nline2\n", read_res.dig("structuredContent", "content")

    write_res = call_mcp("write_file", {"path" => "hello.txt", "content" => "hi"}, sandbox_id: sandbox_id, session_id: session_id)
    assert_equal false, write_res["isError"]
    assert_equal "written", write_res.dig("structuredContent", "status")

    edit_res = call_mcp("write_file", {"path" => "hello.txt", "old_text" => "hi", "new_text" => "yo"}, sandbox_id: sandbox_id, session_id: session_id)
    assert_equal false, edit_res["isError"]
    assert_equal "written", edit_res.dig("structuredContent", "status")

    exec_res = call_mcp("exec", {"command" => "git status --short"}, sandbox_id: sandbox_id, session_id: session_id)
    assert_equal false, exec_res["isError"]
    assert_equal 0, exec_res.dig("structuredContent", "exit_code")
    assert_equal "ran: git status --short\n", exec_res.dig("structuredContent", "stdout")

    assert_equal 4, @received_calls.length
    assert_equal "/v1/sandboxes/#{sandbox_id}/tools", @received_calls[0][:path]
    assert_equal "Bearer #{RUNTIME_TOKEN}", @received_calls[0][:auth]
    assert_equal({"tool" => "read", "arguments" => {"path" => "README.md"}}, @received_calls[0][:body])
    assert_equal({"tool" => "write", "arguments" => {"path" => "hello.txt", "content" => "hi"}}, @received_calls[1][:body])
    assert_equal({"tool" => "edit", "arguments" => {"path" => "hello.txt", "oldText" => "hi", "newText" => "yo"}}, @received_calls[2][:body])
    assert_equal({"tool" => "bash", "arguments" => {"command" => "git status --short"}}, @received_calls[3][:body])
  end

  test "surfaces actionable sandbox_unavailable error when runtime sandbox has crashed or exited (HTTP 409)" do
    session_id = SecureRandom.hex(16)
    sandbox_id = SecureRandom.hex(16)
    SandboxOperation.create!(
      operation_id: sandbox_id,
      sandbox_id: sandbox_id,
      runtime_id: sandbox_id,
      lease_digest: Digest::SHA256.hexdigest("test-#{sandbox_id}")
    )

    @next_status = 409
    exec_res = call_mcp("exec", {"command" => "git status --short"}, sandbox_id: sandbox_id, session_id: session_id)
    assert_equal true, exec_res["isError"]
    text = exec_res.dig("content", 0, "text").to_s
    assert_includes text, "sandbox_unavailable"
    assert_includes text, "create_sandbox"
  end
end
