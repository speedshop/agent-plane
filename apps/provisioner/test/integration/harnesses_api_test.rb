require "test_helper"
require_relative "../support/harness_lease_fixture"
require_relative "../support/runtime_socket_fixture"

class HarnessesApiTest < ActionDispatch::IntegrationTest
  include SignedLeaseFixture
  include HarnessLeaseFixture
  include RuntimeSocketFixture

  PATH = "/v1/harnesses"
  PLACEMENT_PATH = "#{PATH}/#{HARNESS_ID}"

  self.use_transactional_tests = false

  setup do
    HarnessOperation.delete_all
    SandboxOperation.delete_all
    start_runtime_fixture
    @lease = sign_harness
  end

  teardown do
    stop_runtime_fixture
  end

  test "places a harness without a sandbox and routes status and suspend over the configured socket" do
    serve([200, %({ "status" : "starting", "harness_id" : "#{HARNESS_ID}" })],
      [200, {harness_id: HARNESS_ID, status: "running"}], [200, {harness_id: HARNESS_ID, status: "suspended"}])

    submit
    assert_response :ok
    assert_equal JSON.generate(harness_id: HARNESS_ID, status: "starting"), response.body
    assert_equal "no-store", response.headers["Cache-Control"]
    assert_equal ["POST #{PATH} HTTP/1.1", "Bearer #{RUNTIME_TOKEN}", JSON.generate(lease: @lease)], received_request

    ActiveRecord::Base.connection_handler.clear_all_connections!
    submit
    assert_response :ok
    assert_equal JSON.generate(harness_id: HARNESS_ID, status: "starting"), response.body
    assert_equal Digest::SHA256.hexdigest(@lease), HarnessOperation.sole.lease_digest
    assert_equal 0, SandboxOperation.count

    get PLACEMENT_PATH, headers: broker_headers
    assert_response :ok
    assert_equal({"harness_id" => HARNESS_ID, "status" => "running"}, response.parsed_body)
    assert_equal ["GET #{PLACEMENT_PATH} HTTP/1.1", "Bearer #{RUNTIME_TOKEN}", ""], received_request

    suspend = sign_harness(suspend_claims, type: "ap-harness-suspend+jwt")
    post "#{PLACEMENT_PATH}/suspend", params: JSON.generate(lease: suspend), headers: broker_headers
    assert_response :ok
    assert_equal({"harness_id" => HARNESS_ID, "status" => "suspended"}, response.parsed_body)
    assert_equal ["POST #{PLACEMENT_PATH}/suspend HTTP/1.1", "Bearer #{RUNTIME_TOKEN}", JSON.generate(lease: suspend)], received_request
  end

  test "refuses unauthorized and malformed requests without dispatching" do
    post PATH, params: '{malformed', headers: broker_headers(RUNTIME_TOKEN)
    assert_response :unauthorized
    assert_equal "Bearer", response.headers["WWW-Authenticate"]
    get PLACEMENT_PATH
    assert_response :unauthorized
    post "#{PLACEMENT_PATH}/suspend", headers: broker_headers(RUNTIME_TOKEN)
    assert_response :unauthorized
    post PATH, params: JSON.generate(lease: @lease), headers: {"Authorization" => "Bearer #{BROKER_TOKEN}"}
    assert_response :unsupported_media_type
    ['{malformed', '{"lease":"one","lease":"two"}', JSON.generate(lease: @lease, runtime: "other"), "x" * 65_537].each do |body|
      post PATH, params: body, headers: broker_headers
      assert_response :bad_request
    end
    submit(sign_harness(harness_claims.merge("aud" => "other-host")))
    assert_response :forbidden
    submit(sign(claims))
    assert_response :forbidden
    assert_equal 0, HarnessOperation.count
    assert_equal :wait_readable, @server.accept_nonblock(exception: false)
  end

  test "scopes routing and idempotency separately from sandboxes and binds suspension to the recorded placement" do
    SandboxOperation.create!(sandbox_id: HARNESS_ID, operation_id: OPERATION_ID, runtime_id: RUNTIME_ID, lease_digest: "sandbox")
    get PLACEMENT_PATH, headers: broker_headers
    assert_response :not_found
    post "#{PLACEMENT_PATH}/suspend", params: JSON.generate(lease: sign_harness(suspend_claims, type: "ap-harness-suspend+jwt")), headers: broker_headers
    assert_response :not_found
    assert_equal :wait_readable, @server.accept_nonblock(exception: false)

    serve([200, {harness_id: HARNESS_ID, status: "running"}])
    submit
    assert_response :ok
    received_request
    assert_equal 1, SandboxOperation.count
    assert_equal 1, HarnessOperation.count

    payload = suspend_claims
    [@lease, sign_harness(payload, type: "ap-suspend+jwt"),
      sign_harness(payload.merge("sub" => SANDBOX_ID), type: "ap-harness-suspend+jwt"),
      sign_harness(payload.merge("aud" => "other-host"), type: "ap-harness-suspend+jwt")].each do |grant|
      post "#{PLACEMENT_PATH}/suspend", params: JSON.generate(lease: grant), headers: broker_headers
      assert_response :forbidden
    end
    post "/v1/sandboxes/#{HARNESS_ID}/suspend", params: JSON.generate(lease: sign_harness(payload, type: "ap-harness-suspend+jwt")), headers: broker_headers
    assert_response :forbidden
    get "#{PLACEMENT_PATH}.json", headers: broker_headers
    assert_response :not_found
    %w[archive wake stream tools].each do |action|
      post "#{PLACEMENT_PATH}/#{action}", headers: broker_headers
      assert_response :not_found
    end

    configure(@socket_path, runtime_id: "other-host")
    get PLACEMENT_PATH, headers: broker_headers
    assert_response :service_unavailable
    assert_equal :wait_readable, @server.accept_nonblock(exception: false)
  end

  test "rejects changed retries and recovers an expired dispatch claim or a transient runtime failure" do
    HarnessOperation.create!(harness_id: HARNESS_ID, operation_id: OPERATION_ID, runtime_id: RUNTIME_ID,
      lease_digest: Digest::SHA256.hexdigest(@lease), dispatch_deadline: 1.minute.ago)
    serve(nil, [429, {lease: @lease}], [503, {lease: @lease}], [200, {harness_id: HARNESS_ID, status: "exited"}])

    submit
    assert_response :bad_gateway
    [harness_claims.merge("model_id" => "different"), harness_claims.merge("sub" => SANDBOX_ID),
      harness_claims.merge("jti" => "a" * 32)].each do |changed|
      submit(sign_harness(changed))
      assert_response :conflict
    end
    [429, 503, 200].each do |status|
      submit
      assert_response status
      if status != 200
        assert_equal({"error" => "runtime_rejected"}, response.parsed_body)
        assert_nil HarnessOperation.sole.response_body
      end
    end
    first = received_request
    3.times { assert_equal first, received_request }
    assert_equal({"harness_id" => HARNESS_ID, "status" => "exited"}, response.parsed_body)
  end

  test "does not forward or persist unexpected output or an echoed lease" do
    serve([200, {harness_id: HARNESS_ID, status: "running", stdout: @lease}],
      [200, {harness_id: SANDBOX_ID, status: "running"}], [200, {harness_id: HARNESS_ID, status: "archived"}],
      [200, %({"harness_id":"#{HARNESS_ID}","status":"starting","status":"running"})], [409, {error: @lease, sealed: SEALED}])
    4.times do
      submit
      assert_response :bad_gateway
      assert_equal({"error" => "invalid_runtime_response"}, response.parsed_body)
      assert_nil HarnessOperation.sole.response_body
      received_request
    end

    2.times do
      submit
      assert_response :conflict
      assert_equal({"error" => "runtime_rejected"}, response.parsed_body)
    end
    received_request
    assert_equal :wait_readable, @server.accept_nonblock(exception: false)
    assert_equal '{"error":"runtime_rejected"}', HarnessOperation.sole.response_body
    refute_includes HarnessOperation.sole.attributes.values.map(&:to_s).join, @lease
  end

  test "rejects oversized harness success and error replies without recording them" do
    success = JSON.generate(harness_id: HARNESS_ID, status: "running")
    error = JSON.generate(lease: @lease, private_output: "runtime-private-output")
    serve([200, success.ljust(4097)], [409, error.ljust(4097)],
      chunked_reply(200, success.ljust(2048), " " * 2049), chunked_reply(409, error.ljust(2048), " " * 2049),
      chunked_reply(200, success.ljust(2048), " " * 2048))

    log = StringIO.new
    logger = ActiveSupport::Logger.new(log)
    Rails.logger.broadcast_to(logger)
    4.times do
      submit
      assert_response :bad_gateway
      assert_equal({"error" => "runtime_unavailable"}, response.parsed_body)
      operation = HarnessOperation.sole
      assert_nil operation.response_status
      assert_nil operation.response_body
      assert_nil operation.dispatch_deadline
      refute_includes operation.attributes.values.map(&:to_s).join, @lease
      received_request
    end
    submit
    assert_response :ok
    assert_equal success, response.body
    assert_equal success, HarnessOperation.sole.response_body
    received_request

    assert_includes log.string, "Host runtime request failed: runtime_unavailable"
    refute_includes log.string, @lease
    refute_includes log.string, "runtime-private-output"
  ensure
    Rails.logger.stop_broadcasting_to(logger) if logger
  end

  test "closes the connection before reading a chunk declared larger than the harness limit" do
    peer_closed = Queue.new
    serve(lambda do |client|
      client.write("HTTP/1.1 200 Response\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1001\r\n")
      peer_closed << (IO.select([client], nil, nil, 2) && client.read(1).nil?)
    end)

    submit
    assert_response :bad_gateway
    assert_equal({"error" => "runtime_unavailable"}, response.parsed_body)
    assert peer_closed.pop(timeout: 3), "provisioner waited for the oversized chunk body"
    assert_nil HarnessOperation.sole.response_body
  end

  test "concurrent retries do not dispatch while the first harness request is in flight" do
    release = Queue.new
    serve([200, {harness_id: HARNESS_ID, status: "starting"}]) { release.pop }
    first = Thread.new do
      session = open_session
      session.post PATH, params: JSON.generate(lease: @lease), headers: broker_headers
      session.response.status
    end

    assert_equal "POST #{PATH} HTTP/1.1", received_request.first
    submit
    assert_response :service_unavailable
    assert_equal({"error" => "operation_pending"}, response.parsed_body)
  ensure
    if first
      release << true
      assert_equal 200, first.value
    end
  end

  test "proxies pane exchanges with the per-harness bearer token and returns exact runtime status and body" do
    pane_token = Base64.urlsafe_encode64(SecureRandom.random_bytes(64), padding: false)
    pane_headers = {"Authorization" => "Bearer #{pane_token}", "Content-Type" => "application/json"}
    payload = JSON.generate(offset: 0, input: Base64.urlsafe_encode64("hello\n", padding: false), eof: false)
    frame = {"offset" => 6, "data" => Base64.urlsafe_encode64("world\n", padding: false), "closed" => false}

    serve(
      [200, frame],
      [401, {error: "unauthorized"}],
      [409, {error: "conflict"}],
      [410, {error: "gone"}]
    )

    post "#{PLACEMENT_PATH}/pane", params: payload, headers: pane_headers
    assert_response :ok
    assert_equal "no-store", response.headers["Cache-Control"]
    assert_equal frame, response.parsed_body
    assert_equal ["POST #{PLACEMENT_PATH}/pane HTTP/1.1", "Bearer #{pane_token}", payload], received_request

    [401, 409, 410].each do |expected_status|
      post "#{PLACEMENT_PATH}/pane", params: payload, headers: pane_headers
      assert_response expected_status
      assert_equal ["POST #{PLACEMENT_PATH}/pane HTTP/1.1", "Bearer #{pane_token}", payload], received_request
    end
  end

  test "rejects malformed or unauthorized pane requests before reaching runtime" do
    pane_token = Base64.urlsafe_encode64(SecureRandom.random_bytes(64), padding: false)
    pane_headers = {"Authorization" => "Bearer #{pane_token}", "Content-Type" => "application/json"}
    valid_body = JSON.generate(offset: nil, input: "", eof: false)

    post "#{PLACEMENT_PATH}/pane", params: valid_body, headers: {"Content-Type" => "application/json"}
    assert_response :unauthorized
    assert_equal "Bearer", response.headers["WWW-Authenticate"]

    post "#{PLACEMENT_PATH}/pane", params: valid_body, headers: broker_headers
    assert_response :unauthorized

    post "#{PLACEMENT_PATH}/pane", params: valid_body, headers: {"Authorization" => "Bearer #{pane_token}"}
    assert_response :unsupported_media_type

    [
      "{malformed",
      JSON.generate(input: "", eof: false, extra: 1),
      JSON.generate(offset: -1, input: "", eof: false),
      JSON.generate(offset: 0, input: "not-base64==", eof: false),
      JSON.generate(offset: 0, input: "", eof: "yes"),
      "x" * 65_537
    ].each do |bad_body|
      post "#{PLACEMENT_PATH}/pane", params: bad_body, headers: pane_headers
      assert_response :bad_request
    end

    post "#{PATH}/not-a-hex-id/pane", params: valid_body, headers: pane_headers
    assert_response :not_found

    assert_equal :wait_readable, @server.accept_nonblock(exception: false)
  end

  private

  def chunked_reply(status, *chunks)
    lambda do |client|
      body = chunks.map { |chunk| "#{chunk.bytesize.to_s(16)}\r\n#{chunk}\r\n" }.join
      client.write("HTTP/1.1 #{status} Response\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n#{body}0\r\n\r\n")
    end
  end

  def submit(lease = @lease)
    post PATH, params: JSON.generate(lease: lease), headers: broker_headers
  end
end
