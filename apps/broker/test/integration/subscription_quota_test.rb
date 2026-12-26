require "base64"
require "socket"
require_relative "../support/placements_test_case"

class SubscriptionQuotaTest < PlacementsTest
  setup do
    SubscriptionQuotaService.reset!
    ChatgptOauthAuth.clear_cache! if defined?(ChatgptOauthAuth)
    @servers = []
  end

  teardown do
    @servers.each do |entry|
      entry[:server].close unless entry[:server].closed?
      entry[:thread].kill
      entry[:thread].join
    end
    SubscriptionQuotaService.reset!
    ChatgptOauthAuth.clear_cache! if defined?(ChatgptOauthAuth)
  end

  test "requires dispatcher bearer auth and rejects query parameters" do
    get "/v1/usage/limits"
    assert_error 401, "unauthorized"
    assert_equal "no-store", response.headers["Cache-Control"]

    get "/v1/usage/limits", headers: headers("wrong-token")
    assert_error 401, "unauthorized"

    get "/v1/usage/limits?foo=bar", headers: headers
    assert_error 400, "invalid_request"
  end

  test "returns T3 HttpQuotaResponse v1 from passively captured Claude and Codex headers without probing upstream" do
    now = Time.utc(2026, 12, 26, 3, 0, 0)
    SubscriptionQuotaService.record_headers(
      route_name: "claude-code",
      provider: "claude-code",
      headers: {
        "anthropic-ratelimit-unified-5h-utilization" => "0.425",
        "anthropic-ratelimit-unified-5h-reset" => "1798272000",
        "anthropic-ratelimit-unified-7d-utilization" => "0.18",
        "anthropic-ratelimit-unified-7d-reset" => "1798848000"
      },
      now: now
    )
    SubscriptionQuotaService.record_headers(
      route_name: "chatgpt",
      provider: "chatgpt",
      headers: {
        "x-codex-primary-used-percent" => "31.5",
        "x-codex-primary-window-minutes" => "300",
        "x-codex-primary-reset-after-seconds" => "3600",
        "x-codex-secondary-used-percent" => "12",
        "x-codex-secondary-window-minutes" => "10080",
        "x-codex-secondary-reset-at" => "1798848000"
      },
      now: now
    )

    get "/v1/usage/limits", headers: headers
    assert_response :ok
    assert_equal "no-store", response.headers["Cache-Control"]

    body = response.parsed_body
    assert_equal 1, body["version"]
    assert_equal 2, body["accounts"].length

    claude = body["accounts"].find { |a| a["id"] == "claude-code" }
    assert_equal "Claude", claude["label"]
    assert_equal "ap_claude", claude["providerInstanceId"]
    assert_equal 2, claude["windows"].length
    assert_equal "five_hour", claude["windows"][0]["id"]
    assert_equal "session", claude["windows"][0]["kind"]
    assert_equal "Session", claude["windows"][0]["label"]
    assert_equal 42.5, claude["windows"][0]["usedPercent"]
    assert_equal Time.at(1_798_272_000).utc.iso8601, claude["windows"][0]["resetsAt"]
    assert_equal "seven_day", claude["windows"][1]["id"]
    assert_equal "weekly", claude["windows"][1]["kind"]
    assert_equal 18.0, claude["windows"][1]["usedPercent"]

    codex = body["accounts"].find { |a| a["id"] == "chatgpt" }
    assert_equal "Codex (ChatGPT)", codex["label"]
    assert_equal "ap_codex", codex["providerInstanceId"]
    assert_equal 2, codex["windows"].length
    assert_equal "primary", codex["windows"][0]["id"]
    assert_equal "session", codex["windows"][0]["kind"]
    assert_equal 31.5, codex["windows"][0]["usedPercent"]
    assert_equal "2026-12-26T04:00:00Z", codex["windows"][0]["resetsAt"]
    assert_equal "secondary", codex["windows"][1]["id"]
    assert_equal "weekly", codex["windows"][1]["kind"]
    assert_equal 12.0, codex["windows"][1]["usedPercent"]
  end

  test "probes Claude and ChatGPT OAuth usage endpoints when cache is cold and caches results" do
    hits = Hash.new(0)
    captured = {}

    upstream = start_stub_server do |path, req_headers|
      hits[path] += 1
      captured[path] = req_headers
      case path
      when "/claude/usage"
        [200, JSON.generate({
          "five_hour" => {"utilization" => 27.4, "resets_at" => "2026-12-26T08:00:00Z"},
          "seven_day" => {"utilization" => 9.2, "resets_at" => "2027-01-01T00:00:00Z"}
        })]
      when "/chatgpt/usage"
        [200, JSON.generate({
          "plan_type" => "pro",
          "rate_limit" => {
            "primary_window" => {"used_percent" => 64, "reset_at" => 1_798_272_000, "limit_window_seconds" => 18_000},
            "secondary_window" => {"used_percent" => 22, "reset_at" => 1_798_848_000, "limit_window_seconds" => 604_800}
          }
        })]
      else
        [404, "{}"]
      end
    end

    jwt_header = Base64.urlsafe_encode64(JSON.generate({"alg" => "none", "typ" => "JWT"}), padding: false)
    jwt_payload = Base64.urlsafe_encode64(JSON.generate({
      "exp" => Time.now.to_i + 3600,
      "https://api.openai.com/auth" => {"chatgpt_account_id" => "acct_test_1234"}
    }), padding: false)
    chatgpt_jwt = "#{jwt_header}.#{jwt_payload}.sig"

    @env.merge!(
      "BROKER_ROUTE_CLAUDE_CODE_OAUTH_TOKEN" => "sk-ant-oat01-test-token",
      "BROKER_CLAUDE_USAGE_URL" => "#{upstream}/claude/usage",
      "BROKER_ROUTE_CHATGPT_OAUTH_TOKEN" => chatgpt_jwt,
      "BROKER_CHATGPT_USAGE_URL" => "#{upstream}/chatgpt/usage"
    )
    configure

    get "/v1/usage/limits", headers: headers
    assert_response :ok
    body = response.parsed_body
    assert_equal 1, body["version"]
    assert_equal %w[claude-code chatgpt], body["accounts"].map { |a| a["id"] }
    assert_equal 27.4, body["accounts"][0]["windows"][0]["usedPercent"]
    assert_equal 64.0, body["accounts"][1]["windows"][0]["usedPercent"]

    assert_equal "Bearer sk-ant-oat01-test-token", captured["/claude/usage"]["authorization"]
    assert_equal "oauth-2025-04-20", captured["/claude/usage"]["anthropic-beta"]
    assert_equal "claude-code/2.1.273", captured["/claude/usage"]["user-agent"]
    assert_equal "Bearer #{chatgpt_jwt}", captured["/chatgpt/usage"]["authorization"]
    assert_equal "codex-1", captured["/chatgpt/usage"]["openai-beta"]
    assert_equal "acct_test_1234", captured["/chatgpt/usage"]["chatgpt-account-id"]

    get "/v1/usage/limits", headers: headers
    assert_response :ok
    assert_equal 1, hits["/claude/usage"]
    assert_equal 1, hits["/chatgpt/usage"]
  end

  private

  def start_stub_server(&handler)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    thread = Thread.new do
      loop do
        client = server.accept
        begin
          request_line = client.gets
          next unless request_line

          path = request_line.split(" ")[1]
          req_headers = {}
          while (line = client.gets) && line != "\r\n"
            k, v = line.split(":", 2)
            req_headers[k.downcase] = v.strip if k && v
          end
          status, body = handler.call(path, req_headers)
          client.write("HTTP/1.1 #{status} OK\r\nContent-Type: application/json\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
        ensure
          client.close unless client.closed?
        end
      end
    rescue IOError
      nil
    end
    @servers << {server: server, thread: thread}
    "http://127.0.0.1:#{port}"
  end
end
