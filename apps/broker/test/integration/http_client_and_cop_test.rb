# frozen_string_literal: true

require "test_helper"
require "json"
require "open3"
require "socket"
require "tmpdir"

class HttpClientAndCopTest < ActiveSupport::TestCase
  test "json_request always injects Content-Type, Accept, and Authorization headers" do
    captured = []
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    thread = Thread.new do
      2.times do
        socket = server.accept
        captured << read_http_request(socket)
        write_http_response(socket, 200, JSON.generate(ok: true))
      ensure
        socket&.close
      end
    end

    token_calls = 0
    client = AgentPlaneShared::HttpClient.new(
      base_url: "http://127.0.0.1:#{port}",
      auth_header: -> {
        token_calls += 1
        "Bearer secret-token-#{token_calls}"
      },
      retry_delays: [0.01, 0.01]
    )

    post_reply = client.json_request(:post, "/v1/tickets", body: {ticket: "one-time"})
    assert_equal 200, post_reply.status
    assert_equal({"ok" => true}, post_reply.json)

    get_reply = client.json_request(:get, "/v1/status", idempotent: true)
    assert_equal 200, get_reply.status
    assert_equal({"ok" => true}, get_reply.json)

    thread.join(5)
    assert_equal 2, captured.size

    assert_equal "POST", captured[0][:method]
    assert_equal "application/json", captured[0][:headers]["content-type"]
    assert_equal "application/json", captured[0][:headers]["accept"]
    assert_equal "Bearer secret-token-1", captured[0][:headers]["authorization"]
    assert_equal({"ticket" => "one-time"}, JSON.parse(captured[0][:body]))

    assert_equal "GET", captured[1][:method]
    assert_equal "application/json", captured[1][:headers]["content-type"]
    assert_equal "application/json", captured[1][:headers]["accept"]
    assert_equal "Bearer secret-token-2", captured[1][:headers]["authorization"]
  ensure
    server&.close
    thread&.join(1)
  end

  test "idempotent false does not retry 502 or 504 responses or pre-connect errors" do
    [502, 504].each do |status|
      attempts = 0
      server = TCPServer.new("127.0.0.1", 0)
      port = server.addr[1]
      thread = Thread.new do
        socket = server.accept
        attempts += 1
        read_http_request(socket)
        write_http_response(socket, status, JSON.generate(error: "upstream_failed"))
      ensure
        socket&.close
      end

      client = AgentPlaneShared::HttpClient.new(
        base_url: "http://127.0.0.1:#{port}",
        auth_header: "Bearer one-time-auth",
        retry_delays: [0.01, 0.01]
      )

      reply = client.json_request(:post, "/v1/one-time-ticket", body: {nonce: "abc"})
      assert_equal status, reply.status
      thread.join(5)
      assert_equal 1, attempts
    ensure
      server&.close
      thread&.join(1)
    end

    Dir.mktmpdir("aph-", "/tmp") do |dir|
      missing_socket = File.join(dir, "missing.sock")
      client = AgentPlaneShared::HttpClient.new(
        socket: missing_socket,
        auth_header: "Bearer test",
        retry_delays: [0.2, 0.2]
      )
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      assert_raises(AgentPlaneShared::HttpClient::PreConnectError) do
        client.json_request(:post, "http://localhost/v1/one-time-ticket", body: {nonce: "abc"})
      end
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
      assert_operator elapsed, :<, 0.15
    end
  end

  test "idempotent true retries transient 502, 503, 504 responses and pre-connect socket errors" do
    attempts = 0
    statuses = [502, 503, 504, 200]
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    thread = Thread.new do
      statuses.each do |code|
        socket = server.accept
        attempts += 1
        read_http_request(socket)
        write_http_response(socket, code, JSON.generate(attempt: attempts, status: code))
      ensure
        socket&.close
      end
    end

    client = AgentPlaneShared::HttpClient.new(
      base_url: "http://127.0.0.1:#{port}",
      auth_header: "Bearer retry-auth",
      retry_delays: [0.01, 0.01, 0.01]
    )

    reply = client.json_request(:get, "/v1/flaky", idempotent: true)
    assert_equal 200, reply.status
    assert_equal({"attempt" => 4, "status" => 200}, reply.json)
    thread.join(5)
    assert_equal 4, attempts
  ensure
    server&.close
    thread&.join(1)
  end

  test "idempotent true retries pre-connect error until unix socket appears" do
    Dir.mktmpdir("aph-", "/tmp") do |dir|
      socket_path = File.join(dir, "late.sock")
      unix_server = nil
      rebind = Thread.new do
        sleep 0.05
        unix_server = UNIXServer.new(socket_path)
        socket = unix_server.accept
        read_http_request(socket)
        write_http_response(socket, 200, JSON.generate(recovered: true))
      ensure
        socket&.close
      end

      client = AgentPlaneShared::HttpClient.new(
        socket: socket_path,
        auth_header: "Bearer unix-auth",
        retry_delays: [0.02, 0.04, 0.08, 0.16]
      )
      reply = client.json_request(:get, "http://localhost/v1/health", idempotent: true)
      assert_equal 200, reply.status
      assert_equal({"recovered" => true}, reply.json)
      rebind.join(5)
    ensure
      unix_server&.close
      rebind&.join(1)
    end
  end

  test "AgentPlane/NoRawNetHttpInClients RuboCop cop flags raw Net::HTTP and HTTPX in *_client.rb" do
    repo_root = File.expand_path("../../../..", __dir__)

    bad_source = <<~RUBY
      require "net/http"
      require "httpx"

      class BadClient
        def fetch(uri)
          req = Net::HTTP::Post.new(uri)
          Net::HTTP.start(uri.host, uri.port) { |http| http.request(req) }
          Net::HTTP.new(uri.host, uri.port)
          HTTPX.with(timeout: {connect_timeout: 2}).get(uri)
        end
      end
    RUBY

    good_source = <<~RUBY
      class GoodClient
        def initialize(url, token)
          @http = AgentPlaneShared::HttpClient.new(base_url: url, auth_header: "Bearer \#{token}")
        end

        def fetch
          @http.json_request(:get, "/v1/health", idempotent: true)
        end
      end
    RUBY

    bad_report = run_rubocop_cop(repo_root, "apps/broker/app/services/example_client.rb", bad_source)
    bad_offenses = bad_report.fetch("files").flat_map { |f| f.fetch("offenses") }
    assert_equal 4, bad_offenses.size
    assert bad_offenses.all? { |o| o.fetch("cop_name") == "AgentPlane/NoRawNetHttpInClients" }

    good_report = run_rubocop_cop(repo_root, "apps/broker/app/services/example_client.rb", good_source)
    good_offenses = good_report.fetch("files").flat_map { |f| f.fetch("offenses") }
    assert_empty good_offenses
  end

  private

  def read_http_request(socket)
    request_line = socket.gets
    return {method: nil, path: nil, headers: {}, body: ""} if request_line.nil?

    method, path, = request_line.split(" ", 3)
    headers = {}
    while (line = socket.gets) && line != "\r\n"
      key, value = line.split(":", 2)
      headers[key.strip.downcase] = value.to_s.strip if key
    end
    length = headers["content-length"].to_i
    body = length.positive? ? socket.read(length).to_s : ""
    {method: method, path: path, headers: headers, body: body}
  end

  def write_http_response(socket, status, body)
    socket.write(
      "HTTP/1.1 #{status} Status\r\n" \
      "Content-Type: application/json\r\n" \
      "Content-Length: #{body.bytesize}\r\n" \
      "Connection: close\r\n\r\n" \
      "#{body}"
    )
  end

  def run_rubocop_cop(repo_root, virtual_path, source)
    out, err, _status = Bundler.with_unbundled_env do
      Open3.capture3(
        "bundle", "exec", "rubocop",
        "--only", "AgentPlane/NoRawNetHttpInClients",
        "--format", "json",
        "--stdin", virtual_path,
        stdin_data: source,
        chdir: repo_root
      )
    end
    assert_not_empty out, "rubocop produced no JSON output (stderr: #{err})"
    JSON.parse(out)
  end
end
