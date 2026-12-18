require "test_helper"
require "timeout"

class WorkspaceDemandsApiTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false
  setup { [SessionEvent, SessionInvocation, HostedPlacement, SandboxOperation].each(&:delete_all) }
  teardown { [SessionEvent, SessionInvocation, HostedPlacement, SandboxOperation].each(&:delete_all) }

  SESSION_ID = "a" * 32
  HARNESS_ID = "b" * 32
  NEXT_HARNESS_ID = "c" * 32
  NEXT_OPERATION_ID = "d" * 32
  NEXT_SANDBOX_ID = "e" * 32
  PATH = "/v1/harnesses/#{HARNESS_ID}/workspace"
  PROOF = "v1.123.new.#{'f' * 64}"
  AUTH = {"Authorization" => "Bearer #{PROOF}", "Content-Type" => "application/json"}.freeze
  OPERATOR_AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze

  test "forwards every demand with Broker credentials and tracks only confirmed scoped receipts" do
    with_broker(unix: true) do
      placement = create_placement
      reply 200, receipt("starting")
      demand
      assert_response :ok
      assert_equal "no-store", response.headers["Cache-Control"]
      assert_equal({"sandbox_id" => SANDBOX_ID, "status" => "starting"}, response.parsed_body)
      assert_forwarded
      operation = SandboxOperation.sole
      assert_equal placement.slice(*HostedPlacement::SCOPE_FIELDS, "session_id"),
        operation.slice(*HostedPlacement::SCOPE_FIELDS, "session_id")
      assert_equal OPERATION_ID, operation.operation_id
      assert_nil operation.resume_from
      assert_nil placement.reload.sandbox_id
      refute_includes operation.attributes.values, PROOF

      %w[running starting suspended running].zip(%w[running running suspended suspended]).each do |reported, tracked|
        reply 200, receipt(reported)
        demand
        assert_response :ok
        assert_equal({"sandbox_id" => SANDBOX_ID, "status" => tracked}, response.parsed_body)
        assert_forwarded
      end
      assert_equal "suspended", operation.reload.status
      operation.update!(status: "archived")
      reply 200, receipt("suspended")
      demand
      assert_response :conflict
      assert_forwarded
      assert_equal "archived", operation.reload.status
      assert_equal 1, SandboxOperation.count
    end
  end

  test "adopts the existing operator wake by operation ID without losing replay or regressing state" do
    with_broker do
      create_placement
      reply 200, receipt("suspended")
      demand
      assert_response :ok
      assert_forwarded

      claims = launch_claims.except("command").merge("jti" => NEXT_OPERATION_ID,
        "workspace" => {"session_id" => SESSION_ID, "resume_from" => SANDBOX_ID})
      token = sign(claims)
      wake = {"sandbox_id" => NEXT_SANDBOX_ID, "status" => "running"}
      reply 200, wake
      post "/v1/sandboxes", params: {launch: token}, headers: OPERATOR_AUTH, as: :json
      assert_response :ok
      assert_forwarded(token, path: "/v1/sandboxes")

      stale = receipt("starting").merge("operation_id" => NEXT_OPERATION_ID, "sandbox_id" => NEXT_SANDBOX_ID,
        "resume_from" => SANDBOX_ID)
      reply 200, stale
      proof = PROOF.sub(".new.", ".#{SANDBOX_ID}.")
      demand(headers: AUTH.merge("Authorization" => "Bearer #{proof}"))
      assert_response :ok
      assert_equal wake, response.parsed_body
      assert_forwarded(proof)
      operation = SandboxOperation.find_by!(operation_id: NEXT_OPERATION_ID)
      assert_equal Digest::SHA256.hexdigest(token), operation.launch_digest
      assert_equal SANDBOX_ID, operation.resume_from
      assert_equal "running", operation.status
      assert_equal 2, SandboxOperation.count

      reply 200, wake
      post "/v1/sandboxes", params: {launch: token}, headers: OPERATOR_AUTH, as: :json
      assert_response :ok
      assert_equal wake, response.parsed_body
      assert_forwarded(token, path: "/v1/sandboxes")
    end
  end

  test "rejects malformed requests and does not extend runtime proof to operator routes" do
    with_broker do
      create_placement
      [nil, "Bearer #{OPERATOR_TOKEN}", PROOF, "Bearer #{PROOF}\n", "Bearer #{PROOF.sub('123', '1' * 13)}",
       "Bearer #{PROOF.sub('new', 'A' * 32)}", "Bearer #{PROOF.chop}", "Bearer #{PROOF}, Bearer other"].each do |authorization|
        demand(headers: AUTH.merge("Authorization" => authorization))
        assert_response :unauthorized
      end
      ["", "null", "[]", '{"sandbox_id":null}', '{"a":1,"a":2}', "/* comment */{}", "{} " * 50].each do |body|
        demand(body: body)
        assert_response :bad_request
      end
      demand(headers: AUTH.merge("Content-Type" => "text/plain"))
      assert_response :bad_request
      demand(path: "#{PATH}?operation_id=#{OPERATION_ID}")
      assert_response :bad_request
      demand(path: PATH.sub(HARNESS_ID, "B" * 32))
      assert_response :not_found
      get PATH, headers: AUTH
      assert_response :not_found
      %W[/v1/sandboxes /v1/sandboxes/#{SANDBOX_ID}/suspend /v1/sessions /v1/sessions/#{SESSION_ID}/pane].each do |path|
        demand(path: path)
        assert_response :unauthorized
      end
      get "/v1/workspaces", headers: AUTH
      assert_response :unauthorized
      assert @broker_requests.empty?
      assert_empty SandboxOperation.all
    end
  end

  test "only the current running confirmed on-demand placement in the configured scope may demand" do
    with_broker do
      demand
      assert_response :forbidden
      placement = create_placement
      {owner: "other", project: "other", broker_id: "other", compartment: "other", repository: "other/repo",
       policy_revision: "other", workspace_seconds: nil, sandbox_id: SANDBOX_ID, harness_id: nil,
       status: "starting"}.each do |field, value|
        original = placement[field]
        placement.update!(field => value)
        demand
        assert_response :forbidden
        placement.update!(field => original)
      end

      create_placement(operation_id: NEXT_OPERATION_ID, harness_id: NEXT_HARNESS_ID, resume_from: HARNESS_ID)
      demand
      assert_response :forbidden
      assert @broker_requests.empty?
      assert_empty SandboxOperation.all
    end
  end

  test "discards a delayed successful Broker receipt when the placement is no longer running" do
    with_broker do
      placement = create_placement
      client = open_session
      request = Thread.new { client.post(PATH, params: "{}", headers: AUTH) }
      assert_forwarded(request: Timeout.timeout(5) { @broker_requests.pop })
      placement.update!(status: "suspended")
      reply 200, receipt("running")
      request.value
      assert_equal 409, client.response.status
      assert_empty SandboxOperation.all
    ensure
      request&.kill
      request&.join
    end
  end

  test "does not trust malformed Broker receipts and exposes only known Broker errors" do
    with_broker do
      create_placement
      valid = receipt("running")
      invalid = [valid.except("resume_from"), valid.merge("operation_id" => "A" * 32), valid.merge("sandbox_id" => nil),
        valid.merge("resume_from" => SANDBOX_ID), valid.merge("resume_from" => false), valid.merge("status" => "archived"),
        valid.merge("launch" => PROOF), JSON.generate(valid).sub('"status":"running"', '"status":"starting","status":"running"')]
      invalid.each do |body|
        reply 200, body
        demand
        assert_response :bad_gateway
        assert_equal({"error" => "broker_unconfirmed"}, response.parsed_body)
        assert_forwarded
      end
      [[403, "launch_not_authorized"], [404, "unknown_harness"], [409, "operation_conflict"],
       [409, "capacity_exhausted"], [502, "provisioner_unconfirmed"]].each do |status, error|
        reply status, {error: error, launch: PROOF}
        demand
        assert_response status
        assert_equal({"error" => error}, response.parsed_body)
        assert_forwarded
      end
      assert_empty SandboxOperation.all
    end
  end

  test "refuses Broker operation or sandbox ID collisions without claiming another record" do
    with_broker do
      placement = create_placement
      scope = placement.slice(*HostedPlacement::SCOPE_FIELDS, "session_id")
      operation = SandboxOperation.create!(scope.merge(operation_id: OPERATION_ID, sandbox_id: SANDBOX_ID,
        launch_digest: "operator-digest", status: "running"))
      valid = receipt("suspended")
      [{owner: "other"}, {project: "other"}, {session_id: NEXT_HARNESS_ID}, {session_id: nil},
       {snapshot_build: true}, {resume_from: NEXT_SANDBOX_ID}, {sandbox_id: NEXT_SANDBOX_ID}].each do |changes|
        original = operation.slice(*changes.keys)
        operation.update!(changes)
        reply 200, valid
        demand
        assert_response :bad_gateway
        assert_forwarded
        assert_equal "running", operation.reload.status
        operation.update!(original)
      end

      reply 200, valid.merge("operation_id" => NEXT_OPERATION_ID)
      demand
      assert_response :bad_gateway
      assert_forwarded
      assert_equal operation.id, SandboxOperation.sole.id
    end
  end

  test "forwards workspace_startup_failed 422 and failure_detail from Broker" do
    with_broker do
      create_placement
      reply 200, receipt("exited").merge("failure_detail" => ".agents/setup failed (exit 127): bundle: not found")
      demand
      assert_response :ok
      assert_forwarded
      assert_equal(
        {
          "sandbox_id" => SANDBOX_ID,
          "status" => "exited",
          "failure_detail" => ".agents/setup failed (exit 127): bundle: not found"
        },
        response.parsed_body
      )

      reply 422, {"error" => "workspace_startup_failed", "detail" => ".agents/setup failed (exit 127): bundle: not found"}
      demand
      assert_response :unprocessable_entity
      assert_forwarded
      assert_equal(
        {
          "error" => "workspace_startup_failed",
          "detail" => ".agents/setup failed (exit 127): bundle: not found"
        },
        response.parsed_body
      )
    end
  end

  test "SWARM-007: retries transient connection refused during Broker rollout and succeeds when Broker comes back" do
    probe = TCPServer.new("127.0.0.1", 0)
    port = probe.addr[1]
    probe.close

    body_json = JSON.generate(receipt("running"))
    server_ready = Queue.new
    server_thread = Thread.new do
      sleep 0.15
      srv = TCPServer.new("127.0.0.1", port)
      server_ready << srv
      client = srv.accept
      request_line = client.gets
      while (line = client.gets) && line != "\r\n"; end
      if request_line&.include?("POST")
      end
      client.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{body_json.bytesize}\r\nConnection: close\r\n\r\n#{body_json}")
      client.close
    rescue IOError, Errno::EBADF
      nil
    ensure
      srv&.close
    end

    configure("http://127.0.0.1:#{port}")
    create_placement
    demand
    assert_response :ok
    assert_equal({"sandbox_id" => SANDBOX_ID, "status" => "running"}, response.parsed_body)
  ensure
    server_thread&.join(3)
  end

  test "emits deduplicated sandbox boot and ready state_change events for active invocation" do
    with_broker(unix: true) do
      placement = create_placement
      invocation = SessionInvocation.submit!(placement: placement, prompt: "What ruby version do you have?")

      reply 200, receipt("starting")
      demand
      assert_response :ok

      reply 200, receipt("starting")
      demand
      assert_response :ok

      reply 200, receipt("running")
      demand
      assert_response :ok

      events = SessionEvent.where(session_id: SESSION_ID, invocation_id: invocation.invocation_id, event_type: "state_change")
        .order(:sequence)
        .map(&:payload)
      assert_equal %w[starting_sandbox sandbox_ready], events.map { |p| p["phase"] }
      assert_equal "waking", events.first["state"]
      assert_equal "Booting sandbox…", events.first["message"]
      assert_equal "running", events.last["state"]
      assert_equal SANDBOX_ID, events.last["sandbox_id"]
    end
  end

  test "emits sandbox_failed state_change event when workspace demand fails" do
    with_broker(unix: true) do
      placement = create_placement
      invocation = SessionInvocation.submit!(placement: placement, prompt: "What ruby version do you have?")

      reply 503, {"error" => "capacity_exhausted"}
      demand
      assert_response :service_unavailable

      events = SessionEvent.where(session_id: SESSION_ID, invocation_id: invocation.invocation_id, event_type: "state_change")
        .order(:sequence)
        .map(&:payload)
      assert_equal %w[starting_sandbox sandbox_failed], events.map { |p| p["phase"] }
    end
  end

  private

  def create_placement(**overrides)
    configuration = Rails.application.config.x.dispatcher
    bindings = configuration.launch_bindings.except("aud")
    HostedPlacement.create!(bindings.merge(owner: "operator", broker_id: configuration.broker_id, session_id: SESSION_ID,
      operation_id: OPERATION_ID, harness_id: HARNESS_ID, harness: "pi", interface: "rpc", model_id: "local/model",
      launch_digest: "digest", workspace_seconds: 60, status: "running", **overrides))
  end

  def demand(path: PATH, body: "{}", headers: AUTH)
    post path, params: body, headers: headers
  end

  def receipt(status)
    {"operation_id" => OPERATION_ID, "sandbox_id" => SANDBOX_ID, "resume_from" => nil, "status" => status}
  end

  def assert_forwarded(proof = PROOF, path: PATH, request: @broker_requests.pop(true))
    method, target, headers, body = request
    assert_equal ["POST", path], [method, target]
    assert_equal "Bearer #{BROKER_TOKEN}", headers.fetch("authorization")
    assert_equal({"launch" => proof}, JSON.parse(body))
  end
end
