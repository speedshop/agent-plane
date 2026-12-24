require_relative "../support/placements_test_case"
require "open3"
require "socket"

class OrderedRoutesAndRateLimitRetryTest < PlacementsTest
  setup do
    ModelRoute.delete_all
    InferenceCall.delete_all
    HarnessLease.delete_all

    @catalog_dir = Dir.mktmpdir("ap-broker-ordered-routes-")
    @host_key_file = Tempfile.create("broker-ordered-routes-host-key")
    @host_key_file.write(SecureRandom.hex(32))
    @host_key_file.flush

    @gateway_token = SecureRandom.hex(32)
    @route_a_key = "test-route-a-key-#{SecureRandom.hex(10)}"
    @route_b_key = "test-route-b-key-#{SecureRandom.hex(10)}"

    @provider.stop
    @provider = LoopbackProvisioner.new do |request|
      claims = payload(request.body.fetch("lease"))
      ["200 OK", JSON.generate(harness_id: claims.fetch("sub"), status: "running")]
    end
  end

  teardown do
    ModelRoute.delete_all
    InferenceCall.delete_all
    HarnessLease.delete_all
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
    if @host_key_file
      @host_key_file.close
      File.unlink(@host_key_file.path) if File.exist?(@host_key_file.path)
    end
  end

  test "two templates with opposite grants.inference.routes order select their own first matching route regardless of global priority" do
    configure_two_template_catalog(
      route_a_url: "http://127.0.0.1:19901/v1/chat/completions",
      route_b_url: "http://127.0.0.1:19902/v1/chat/completions"
    )

    post "/v1/inference/resolve",
      params: JSON.generate(
        harness: "pi",
        model_id: "shared-model",
        compartment: "acme",
        template: "prefer-a"
      ),
      headers: {"Authorization" => "Bearer #{@gateway_token}", "Content-Type" => "application/json"}
    assert_response :ok
    assert_equal "route-a", response.parsed_body["route_name"]

    post "/v1/inference/resolve",
      params: JSON.generate(
        harness: "pi",
        model_id: "shared-model",
        compartment: "acme",
        template: "prefer-b"
      ),
      headers: {"Authorization" => "Bearer #{@gateway_token}", "Content-Type" => "application/json"}
    assert_response :ok
    assert_equal "route-b", response.parsed_body["route_name"]

    post "/v1/inference/resolve",
      params: JSON.generate(
        harness: "codex",
        model_id: "shared-model",
        compartment: "acme",
        template: "prefer-a"
      ),
      headers: {"Authorization" => "Bearer #{@gateway_token}", "Content-Type" => "application/json"}
    assert_response :ok
    assert_equal "route-b", response.parsed_body["route_name"]
  end

  test "retries transient 429 on the chosen route with exponential backoff and Retry-After without spilling to fallback route" do
    sse_ok = "data: {\"choices\":[{\"delta\":{\"content\":\"recovered\"}}]}\n\n" \
      "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":3}}\n\ndata: [DONE]\n\n"

    route_b_hits = 0
    route_a_timestamps = []

    with_multi_response_upstream([
      {status: "429 Too Many Requests", headers: {"Retry-After" => "0.05", "Content-Type" => "application/json"}, body: '{"error":"rate_limited"}'},
      {status: "429 Too Many Requests", headers: {"Content-Type" => "application/json"}, body: '{"error":"rate_limited"}'},
      {status: "200 OK", headers: {"Content-Type" => "text/event-stream"}, body: sse_ok}
    ], on_request: -> { route_a_timestamps << Process.clock_gettime(Process::CLOCK_MONOTONIC) }) do |route_a_url|
      with_multi_response_upstream([
        {status: "200 OK", headers: {"Content-Type" => "text/event-stream"}, body: sse_ok}
      ], on_request: -> { route_b_hits += 1 }) do |route_b_url|
        configure_two_template_catalog(
          route_a_url: route_a_url,
          route_b_url: route_b_url,
          extra_env: {
            "BROKER_429_MAX_RETRIES" => "3",
            "BROKER_429_BASE_DELAY_SECONDS" => "0.03",
            "BROKER_429_MAX_DELAY_SECONDS" => "0.5",
            "BROKER_429_JITTER_RATIO" => "0.2"
          }
        )

        lease = launch_harness(
          project: "acme/app",
          compartment: "acme",
          repository: "acme/app",
          template: "prefer-a",
          harness: "pi",
          interface: "rpc",
          model_id: "shared-model"
        )

        ticket = exchange_ticket(lease, route: "chat/completions", model: "shared-model")
        invoke_stream(ticket, route: "chat/completions", model: "shared-model")

        assert_response :ok
        assert_equal sse_ok, response.body
        assert_equal 3, route_a_timestamps.length, "expected 2 retries + 1 success on route-a"
        assert_equal 0, route_b_hits, "429 on route-a must NEVER silently spill to route-b"

        first_gap = route_a_timestamps[1] - route_a_timestamps[0]
        assert_operator first_gap, :>=, 0.04, "expected first retry to honor Retry-After >= 0.05s, got #{first_gap}"

        second_gap = route_a_timestamps[2] - route_a_timestamps[1]
        assert_operator second_gap, :>=, 0.05, "expected exponential backoff on second retry, got #{second_gap}"

        assert_equal "completed", InferenceCall.sole.outcome
      end
    end
  end

  test "returns 429 upstream_rate_limited once retries on the chosen route are exhausted without spilling" do
    route_b_hits = 0
    route_a_hits = 0

    with_multi_response_upstream([
      {status: "429 Too Many Requests", headers: {"Retry-After" => "0.01", "Content-Type" => "application/json"}, body: '{"error":"rate_limited"}'},
      {status: "429 Too Many Requests", headers: {"Retry-After" => "0.01", "Content-Type" => "application/json"}, body: '{"error":"rate_limited"}'},
      {status: "429 Too Many Requests", headers: {"Retry-After" => "0.01", "Content-Type" => "application/json"}, body: '{"error":"rate_limited"}'}
    ], on_request: -> { route_a_hits += 1 }) do |route_a_url|
      with_multi_response_upstream([
        {status: "200 OK", headers: {"Content-Type" => "text/event-stream"}, body: "data: [DONE]\n\n"}
      ], on_request: -> { route_b_hits += 1 }) do |route_b_url|
        configure_two_template_catalog(
          route_a_url: route_a_url,
          route_b_url: route_b_url,
          extra_env: {
            "BROKER_429_MAX_RETRIES" => "2",
            "BROKER_429_BASE_DELAY_SECONDS" => "0.01",
            "BROKER_429_MAX_DELAY_SECONDS" => "0.1"
          }
        )

        lease = launch_harness(
          project: "acme/app",
          compartment: "acme",
          repository: "acme/app",
          template: "prefer-a",
          harness: "pi",
          interface: "rpc",
          model_id: "shared-model"
        )

        ticket = exchange_ticket(lease, route: "chat/completions", model: "shared-model")
        invoke_stream(ticket, route: "chat/completions", model: "shared-model")

        assert_response :too_many_requests
        assert_equal "upstream_rate_limited", response.parsed_body["error"]
        assert_equal "0.01", response.headers["Retry-After"]
        assert_equal 3, route_a_hits, "expected 1 initial attempt + 2 retries on route-a"
        assert_equal 0, route_b_hits, "exhausted 429 must never spill to route-b"
        assert_equal "rate_limited", InferenceCall.sole.outcome
      end
    end
  end

  test "fails fast without retrying on 429 usage_limit_reached and surfaces safe reset info" do
    route_b_hits = 0
    route_a_hits = 0
    quota_body = JSON.generate(
      error: {
        type: "usage_limit_reached",
        message: "The usage limit has been reached; private-secret-marker",
        plan_type: "pro",
        resets_at: 1798322468,
        eligible_promo: nil,
        limit_window_minutes: 10080,
        resets_in_seconds: 175875
      }
    )

    with_multi_response_upstream([
      {
        status: "429 Too Many Requests",
        headers: {
          "Content-Type" => "application/json",
          "x-codex-primary-used-percent" => "100",
          "x-codex-primary-reset-after-seconds" => "175876",
          "x-codex-primary-reset-at" => "1798322468"
        },
        body: quota_body
      }
    ], on_request: -> { route_a_hits += 1 }) do |route_a_url|
      with_multi_response_upstream([
        {status: "200 OK", headers: {"Content-Type" => "text/event-stream"}, body: "data: [DONE]\n\n"}
      ], on_request: -> { route_b_hits += 1 }) do |route_b_url|
        configure_two_template_catalog(
          route_a_url: route_a_url,
          route_b_url: route_b_url,
          extra_env: {
            "BROKER_429_MAX_RETRIES" => "4",
            "BROKER_429_BASE_DELAY_SECONDS" => "0.5",
            "BROKER_429_MAX_DELAY_SECONDS" => "2.0"
          }
        )

        lease = launch_harness(
          project: "acme/app",
          compartment: "acme",
          repository: "acme/app",
          template: "prefer-a",
          harness: "pi",
          interface: "rpc",
          model_id: "shared-model"
        )

        ticket = exchange_ticket(lease, route: "chat/completions", model: "shared-model")
        invoke_stream(ticket, route: "chat/completions", model: "shared-model")

        assert_response :too_many_requests
        assert_equal 1, route_a_hits, "quota exhaustion must fail fast without retrying"
        assert_equal 0, route_b_hits, "quota exhaustion must never spill to route-b"
        assert_equal "upstream_rate_limited", response.parsed_body["error"]
        assert_equal "usage_limit_reached", response.parsed_body["reason"]
        assert_equal "route-a", response.parsed_body["route"]
        assert_equal "175876", response.headers["Retry-After"]
        assert_equal 175876, response.parsed_body["retry_after_seconds"]
        assert_equal 1798322468, response.parsed_body["resets_at"]
        assert_includes response.parsed_body["message"].to_s, "usage_limit_reached"
        refute_includes response.body, "private-secret-marker"
        assert_equal "rate_limited", InferenceCall.sole.outcome
      end
    end
  end

  test "fails fast without retrying on 429 insufficient_quota and on Retry-After far beyond retry budget" do
    route_a_hits = 0
    with_multi_response_upstream([
      {
        status: "429 Too Many Requests",
        headers: {"Content-Type" => "application/json"},
        body: JSON.generate(error: {type: "insufficient_quota", message: "raw billing secret"})
      },
      {
        status: "429 Too Many Requests",
        headers: {"Content-Type" => "application/json", "Retry-After" => "3600"},
        body: JSON.generate(error: {type: "rate_limit_error", message: "try again in an hour"})
      }
    ], on_request: -> { route_a_hits += 1 }) do |route_a_url|
      with_multi_response_upstream([]) do |route_b_url|
        configure_two_template_catalog(
          route_a_url: route_a_url,
          route_b_url: route_b_url,
          extra_env: {
            "BROKER_429_MAX_RETRIES" => "3",
            "BROKER_429_BASE_DELAY_SECONDS" => "0.1",
            "BROKER_429_MAX_DELAY_SECONDS" => "0.2"
          }
        )

        lease = launch_harness(
          project: "acme/app",
          compartment: "acme",
          repository: "acme/app",
          template: "prefer-a",
          harness: "pi",
          interface: "rpc",
          model_id: "shared-model"
        )

        ticket1 = exchange_ticket(lease, route: "chat/completions", model: "shared-model")
        invoke_stream(ticket1, route: "chat/completions", model: "shared-model")

        assert_response :too_many_requests
        assert_equal 1, route_a_hits, "insufficient_quota must fail fast without retrying"
        assert_equal "upstream_rate_limited", response.parsed_body["error"]
        assert_equal "insufficient_quota", response.parsed_body["reason"]
        refute_includes response.body, "raw billing secret"

        ticket2 = exchange_ticket(lease, route: "chat/completions", model: "shared-model")
        invoke_stream(ticket2, route: "chat/completions", model: "shared-model")

        assert_response :too_many_requests
        assert_equal 2, route_a_hits, "long Retry-After beyond retry budget must fail fast without retrying"
        assert_equal "upstream_rate_limited", response.parsed_body["error"]
        assert_equal "3600", response.headers["Retry-After"]
        assert_equal 3600, response.parsed_body["retry_after_seconds"]
      end
    end
  end

  private

  def configure_two_template_catalog(route_a_url:, route_b_url:, extra_env: {})
    FileUtils.mkdir_p(File.join(@catalog_dir, "templates"))

    File.write(File.join(@catalog_dir, "routes.yml"), <<~YAML)
      route-a:
        provider: openai
        billing: api_key
        priority: 50
        upstream_url: #{route_a_url}
        inference_policies: [unrestricted]
        allowed_harnesses: [pi]
      route-b:
        provider: baseten
        billing: api_key
        priority: 5
        upstream_url: #{route_b_url}
        inference_policies: [unrestricted]
        allowed_harnesses: [pi, codex]
    YAML

    File.write(File.join(@catalog_dir, "models.yml"), <<~YAML)
      models:
        - id: shared-model
          route: route-a
          harnesses: [pi]
        - id: shared-model
          route: route-b
          harnesses: [pi, codex]
    YAML

    File.write(File.join(@catalog_dir, "templates", "prefer-a.yml"), <<~YAML)
      name: prefer-a
      scope: reusable
      harnesses: [pi, codex]
      grants:
        inference:
          default:
            model: shared-model
            thinking: medium
          models: [shared-model]
          routes: [route-a, route-b]
          policy: unrestricted
          budgets:
            request_limit: 5
    YAML

    File.write(File.join(@catalog_dir, "templates", "prefer-b.yml"), <<~YAML)
      name: prefer-b
      scope: reusable
      harnesses: [pi, codex]
      grants:
        inference:
          default:
            model: shared-model
            thinking: medium
          models: [shared-model]
          routes: [route-b, route-a]
          policy: unrestricted
          budgets:
            request_limit: 5
    YAML

    File.write(File.join(@catalog_dir, "projects.yml"), <<~YAML)
      default_template: prefer-a
      project_rules: []
      projects:
        - name: acme/app
          compartment: acme
          inference_policy: unrestricted
          default_template: prefer-a
          repositories: [acme/app]
    YAML

    @rev = commit_catalog(@catalog_dir)
    @env.reject! { |k, _| k.start_with?("BROKER_ROUTE_", "BROKER_PI_", "BROKER_CLAUDE_", "BROKER_OPENAI_", "BROKER_ANTHROPIC_", "BROKER_429_") }
    @env.merge!(
      "BROKER_PROVISIONER_URL" => @provider.origin,
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_POLICY_REVISION" => @rev,
      "BROKER_COMPARTMENT" => "acme",
      "BROKER_MAX_CPUS" => "4",
      "BROKER_MAX_MEMORY_MIB" => "2048",
      "BROKER_HOST_KEY_FILE" => @host_key_file.path,
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_SESSION_REQUEST_LIMIT" => "5",
      "BROKER_ROUTE_ROUTE_A_API_KEY" => @route_a_key,
      "BROKER_ROUTE_ROUTE_B_API_KEY" => @route_b_key
    ).merge!(extra_env)
    configure
  end

  def commit_catalog(dir)
    run_git(dir, "init") unless File.directory?(File.join(dir, ".git"))
    run_git(dir, "config", "user.email", "test@example.com")
    run_git(dir, "config", "user.name", "Test")
    run_git(dir, "add", ".")
    run_git(dir, "commit", "-m", "Update catalog", "--allow-empty")
    run_git(dir, "rev-parse", "HEAD").strip
  end

  def run_git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end

  def launch_harness(project:, compartment:, repository:, template:, harness:, interface:, model_id:)
    now = Time.now.to_i
    claims = {
      "aud" => "lab-broker",
      "jti" => SecureRandom.hex(16),
      "session_id" => SecureRandom.hex(16),
      "project" => project,
      "compartment" => compartment,
      "repository" => repository,
      "template" => template,
      "policy_revision" => @rev,
      "harness" => harness,
      "interface" => interface,
      "model_id" => model_id,
      "lease_seconds" => 300,
      "sandbox_id" => nil,
      "resume_from" => nil,
      "iat" => now,
      "exp" => now + 120
    }
    token = CompactJws.sign(claims, @operator, type: "ap-host+jwt")
    post "/v1/harnesses", params: JSON.generate(launch: token), headers: headers
    assert_response :ok
    HarnessLease.order(:id).last
  end

  def exchange_ticket(lease, route:, model:)
    now = Time.now.to_i
    nonce = SecureRandom.hex(16)
    message = ["ap-model-request-v1", lease.harness_id, route, model, now.to_s, nonce].join("\n")
    sig = OpenSSL::HMAC.hexdigest("SHA256", lease.token(BrokerSettings.current, "model"), message)
    proof = "v1.#{now}.#{nonce}.#{sig}"

    post "/v1/inference/exchange",
      params: JSON.generate(harness_id: lease.harness_id, route: route, model: model, proof: proof),
      headers: {"Authorization" => "Bearer #{@gateway_token}", "Content-Type" => "application/json"}
    assert_response :ok
    response.parsed_body.fetch("ticket")
  end

  def invoke_stream(ticket, route:, model:)
    post "/v1/inference/#{route}",
      params: JSON.generate(
        model: model,
        stream: true,
        messages: [{"role" => "user", "content" => "hi"}]
      ),
      headers: {
        "Authorization" => "Bearer #{@gateway_token}",
        "Content-Type" => "application/json",
        "X-Agent-Plane-Ticket" => ticket
      }
  end

  def with_multi_response_upstream(responses, on_request: nil)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    queue = responses.dup
    stop = false

    thread = Thread.new do
      until stop
        ready = begin
          IO.select([server], nil, nil, 0.05)
        rescue IOError, Errno::EBADF
          break
        end
        next unless ready

        client = begin
          server.accept
        rescue IOError, Errno::EBADF
          break
        end
        begin
          request_line = client.gets
          next unless request_line

          content_length = 0
          while (line = client.gets) && line != "\r\n" && line != "\n"
            if line.downcase.start_with?("content-length:")
              content_length = line.split(":", 2).last.to_i
            end
          end
          client.read(content_length) if content_length > 0

          on_request&.call
          spec = queue.shift || {status: "500 Internal Server Error", headers: {"Content-Type" => "text/plain"}, body: "exhausted"}
          body = spec[:body].to_s
          hdrs = (spec[:headers] || {}).merge("Content-Length" => body.bytesize.to_s, "Connection" => "close")
          raw_headers = hdrs.map { |k, v| "#{k}: #{v}" }.join("\r\n")
          client.write("HTTP/1.1 #{spec[:status]}\r\n#{raw_headers}\r\n\r\n#{body}")
          client.flush
        rescue IOError, Errno::EPIPE, Errno::ECONNRESET
          nil
        ensure
          client.close unless client.closed?
        end
      end
    end

    yield "http://127.0.0.1:#{port}/v1/chat/completions"
  ensure
    stop = true
    thread&.join(2)
    server&.close unless server&.closed?
  end
end
