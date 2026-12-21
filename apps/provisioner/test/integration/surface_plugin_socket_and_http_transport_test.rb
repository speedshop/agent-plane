# frozen_string_literal: true

require "test_helper"
require "json"
require "socket"
require "tmpdir"

class SurfacePluginSocketAndHttpTransportTest < ActionDispatch::IntegrationTest
  include SignedLeaseFixture

  self.use_transactional_tests = false

  setup do
    @data_dir = Dir.mktmpdir("ap-surface-transport-")
    @prev_data_dir = ENV["PROVISIONER_DATA_DIR"]
    ENV["PROVISIONER_DATA_DIR"] = @data_dir
    @prev_provisioner_config = Rails.application.config.x.provisioner
    Rails.application.config.x.provisioner = configure("/tmp/unused-surface-transport.sock")
    ComputeSurfaceRecord.delete_all
    ComputeSurfaceRegistry.reset!
  end

  teardown do
    Rails.application.config.x.provisioner = @prev_provisioner_config
    ComputeSurfaceRecord.delete_all
    ComputeSurfaceRegistry.reset!
    if @prev_data_dir.nil?
      ENV.delete("PROVISIONER_DATA_DIR")
    else
      ENV["PROVISIONER_DATA_DIR"] = @prev_data_dir
    end
    FileUtils.rm_rf(@data_dir) if @data_dir && Dir.exist?(@data_dir)
  end

  test "Unix socket JSON-RPC plugin serves sandbox operations without spawning subprocesses" do
    sock_path = File.join(@data_dir, "surface.sock")
    server = UNIXServer.new(sock_path)
    files = {}
    thread = Thread.new do
      loop do
        client = server.accept
        raw = client.gets
        req = JSON.parse(raw)
        op = req["method"].to_s.delete_prefix("surface.")
        params = req["params"] || {}
        res = case op
        when "create"
          {"sandbox_id" => params["sandbox_id"], "state" => "running"}
        when "write_file"
          files[params["path"]] = params["content"]
          {"sandbox_id" => params["sandbox_id"], "path" => params["path"], "bytes_written" => params["content"].bytesize}
        when "read_file"
          content = files.fetch(params["path"])
          {"sandbox_id" => params["sandbox_id"], "path" => params["path"], "content" => content, "size_bytes" => content.bytesize}
        when "terminate"
          {"sandbox_id" => params["sandbox_id"], "state" => "missing"}
        end
        client.puts(JSON.generate({"jsonrpc" => "2.0", "id" => req["id"], "result" => res}))
        client.close
      end
    rescue IOError, Errno::EBADF
      nil
    end

    begin
      post "/v1/surfaces",
        params: JSON.generate(
          "id" => "unix-exedev",
          "kind" => "plugin",
          "tier" => "elastic",
          "runtimes" => ["exedev"],
          "operations" => %w[create state exec_bounded read_file write_file terminate],
          "plugin" => {"socket" => sock_path}
        ),
        headers: broker_json_headers
      assert_response :created
      assert_equal "unix", response.parsed_body.dig("surface", "plugin", "transport")

      post "/v1/surfaces/unix-exedev/operations/create",
        params: JSON.generate({"sandbox_id" => "sb-unix-1", "runtime" => "exedev"}),
        headers: broker_json_headers
      assert_response :ok
      assert_equal "running", response.parsed_body.dig("result", "state")

      post "/v1/surfaces/unix-exedev/operations/write_file",
        params: JSON.generate({"sandbox_id" => "sb-unix-1", "path" => "hi.txt", "content" => "fast-unix"}),
        headers: broker_json_headers
      assert_response :ok
      assert_equal 9, response.parsed_body.dig("result", "bytes_written")

      post "/v1/surfaces/unix-exedev/operations/read_file",
        params: JSON.generate({"sandbox_id" => "sb-unix-1", "path" => "hi.txt"}),
        headers: broker_json_headers
      assert_response :ok
      assert_equal "fast-unix", response.parsed_body.dig("result", "content")

      post "/v1/surfaces/unix-exedev/operations/terminate",
        params: JSON.generate({"sandbox_id" => "sb-unix-1"}),
        headers: broker_json_headers
      assert_response :ok
      assert_equal "missing", response.parsed_body.dig("result", "state")
    ensure
      server.close
      thread.join(1)
    end
  end

  test "HTTP JSON-RPC plugin serves sandbox operations over loopback HTTP" do
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    thread = Thread.new do
      loop do
        client = server.accept
        headers = {}
        client.gets
        while (line = client.gets) && line != "\r\n"
          k, v = line.split(":", 2)
          headers[k.downcase.strip] = v.strip if k && v
        end
        body = client.read(headers["content-length"].to_i)
        req = JSON.parse(body)
        resp_body = JSON.generate({
          "jsonrpc" => "2.0",
          "id" => req["id"],
          "result" => {"sandbox_id" => req.dig("params", "sandbox_id"), "exit_code" => 0, "stdout" => "http-ok", "stderr" => "", "timed_out" => false, "truncated" => false}
        })
        client.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{resp_body.bytesize}\r\nConnection: close\r\n\r\n#{resp_body}")
        client.close
      end
    rescue IOError, Errno::EBADF
      nil
    end

    begin
      post "/v1/surfaces",
        params: JSON.generate(
          "id" => "http-exedev",
          "kind" => "plugin",
          "tier" => "elastic",
          "runtimes" => ["exedev"],
          "operations" => %w[create state exec_bounded terminate],
          "plugin" => {"url" => "http://127.0.0.1:#{port}/rpc"}
        ),
        headers: broker_json_headers
      assert_response :created
      assert_equal "http", response.parsed_body.dig("surface", "plugin", "transport")

      post "/v1/surfaces/http-exedev/operations/exec_bounded",
        params: JSON.generate({"sandbox_id" => "sb-http-1", "command" => ["/bin/echo", "hi"]}),
        headers: broker_json_headers
      assert_response :ok
      assert_equal "http-ok", response.parsed_body.dig("result", "stdout")
    ensure
      server.close
      thread.join(1)
    end
  end

  test "rejects relative Unix socket paths and non-HTTP plugin URLs" do
    post "/v1/surfaces",
      params: JSON.generate(
        "id" => "bad-sock",
        "kind" => "plugin",
        "runtimes" => ["exedev"],
        "plugin" => {"socket" => "relative/provider.sock"}
      ),
      headers: broker_json_headers
    assert_response :unprocessable_entity

    post "/v1/surfaces",
      params: JSON.generate(
        "id" => "bad-url",
        "kind" => "plugin",
        "runtimes" => ["exedev"],
        "plugin" => {"url" => "file:///etc/passwd"}
      ),
      headers: broker_json_headers
    assert_response :unprocessable_entity
  end

  private

  def broker_json_headers
    {
      "Authorization" => "Bearer #{BROKER_TOKEN}",
      "Content-Type" => "application/json"
    }
  end
end
