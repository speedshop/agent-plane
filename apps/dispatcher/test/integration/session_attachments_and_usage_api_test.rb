require "test_helper"
require "base64"
require "digest"

class SessionAttachmentsAndUsageApiTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false
  setup do
    [SessionUsage, HostedPlacement].each(&:delete_all)
  end
  teardown do
    [SessionUsage, HostedPlacement].each(&:delete_all)
  end

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  SESSION_ID = "a" * 32
  HARNESS_ID = "b" * 32

  test "tracks cumulative per-session token and cost usage and rejects invalid deltas" do
    with_broker(unix: true) do
      path = "/v1/sessions/#{SESSION_ID}/usage"

      get path
      assert_response :unauthorized

      get path, headers: AUTH
      assert_response :not_found

      post path, params: {input_tokens: 10}, headers: AUTH, as: :json
      assert_response :not_found

      create_running_session

      get path, headers: AUTH
      assert_response :ok
      assert_equal(
        {
          "session_id" => SESSION_ID,
          "input_tokens" => 0,
          "output_tokens" => 0,
          "cache_read_tokens" => 0,
          "total_tokens" => 0,
          "request_count" => 0,
          "cost_usd_micros" => 0,
          "cost_usd" => 0.0
        },
        response.parsed_body
      )

      post path,
        params: {input_tokens: 1200, output_tokens: 450, cache_read_tokens: 800, cost_usd_micros: 15_250},
        headers: AUTH,
        as: :json
      assert_response :ok
      assert_equal(
        {
          "session_id" => SESSION_ID,
          "input_tokens" => 1200,
          "output_tokens" => 450,
          "cache_read_tokens" => 800,
          "total_tokens" => 1650,
          "request_count" => 0,
          "cost_usd_micros" => 15_250,
          "cost_usd" => 0.01525
        },
        response.parsed_body
      )

      post path,
        params: {input_tokens: 300, output_tokens: 150, cost_usd_micros: 4_750},
        headers: AUTH,
        as: :json
      assert_response :ok
      assert_equal(
        {
          "session_id" => SESSION_ID,
          "input_tokens" => 1500,
          "output_tokens" => 600,
          "cache_read_tokens" => 800,
          "total_tokens" => 2100,
          "request_count" => 0,
          "cost_usd_micros" => 20_000,
          "cost_usd" => 0.02
        },
        response.parsed_body
      )

      get path, headers: AUTH
      assert_response :ok
      assert_equal 1500, response.parsed_body["input_tokens"]
      assert_equal 600, response.parsed_body["output_tokens"]
      assert_equal 800, response.parsed_body["cache_read_tokens"]
      assert_equal 20_000, response.parsed_body["cost_usd_micros"]

      post path, params: {input_tokens: -5}, headers: AUTH, as: :json
      assert_response :bad_request

      post path, params: {cost_usd_micros: 1.5}, headers: AUTH, as: :json
      assert_response :bad_request

      post path, params: {}, headers: AUTH, as: :json
      assert_response :bad_request

      post path, params: {input_tokens: 10, extra: 1}, headers: AUTH, as: :json
      assert_response :bad_request

      calls_path = "/v1/sessions/#{SESSION_ID}/usage/calls"
      get calls_path
      assert_response :unauthorized

      get "#{calls_path}?after_number=bad", headers: AUTH
      assert_response :bad_request

      broker_calls_payload = {
        "session_id" => SESSION_ID,
        "calls" => [
          {
            "number" => 2,
            "route" => "responses",
            "model_id" => "gpt-6.3-astra",
            "input_tokens" => 120_000,
            "output_tokens" => 1_500,
            "cache_read_tokens" => 100_000,
            "input_includes_cache_read" => true,
            "cost_usd_micros" => 90_000,
            "outcome" => "completed",
            "finished_at" => "2026-12-24T12:00:00.000Z"
          }
        ]
      }
      reply(200, broker_calls_payload)
      get "#{calls_path}?after_number=1", headers: AUTH
      assert_response :ok
      assert_equal broker_calls_payload, response.parsed_body
      method, target = @broker_requests.pop(true)
      assert_equal "GET", method
      assert_equal "/v1/sessions/#{SESSION_ID}/inference_calls?after_number=1", target

      reply(404, {"error" => "unknown_session"})
      get calls_path, headers: AUTH
      assert_response :ok
      assert_equal({"session_id" => SESSION_ID, "calls" => []}, response.parsed_body)

      reply(503, {"error" => "unavailable"})
      get calls_path, headers: AUTH
      assert_response :bad_gateway
    end
  end

  test "accepts safe base64 raster image data URIs and rejects SSRF, XSS, and oversized attachments" do
    with_broker(unix: true) do
      path = "/v1/sessions/#{SESSION_ID}/attachments"

      post path, params: {data_uri: "data:image/png;base64,iVBORw=="}, as: :json
      assert_response :unauthorized

      post path, params: {data_uri: "data:image/png;base64,iVBORw=="}, headers: AUTH, as: :json
      assert_response :not_found

      create_running_session

      sample_bytes = "\x89PNG\r\n\x1a\nfake-image-payload".b
      encoded = Base64.strict_encode64(sample_bytes)
      expected_sha = Digest::SHA256.hexdigest(sample_bytes)

      %w[png jpeg gif webp].each do |subtype|
        post path,
          params: {data_uri: "data:image/#{subtype};base64,#{encoded}", filename: "shot.#{subtype}"},
          headers: AUTH,
          as: :json
        assert_response :created
        assert_equal(
          {
            "session_id" => SESSION_ID,
            "media_type" => "image/#{subtype}",
            "byte_size" => sample_bytes.bytesize,
            "sha256" => expected_sha,
            "filename" => "shot.#{subtype}"
          },
          response.parsed_body
        )
      end

      svg_b64 = Base64.strict_encode64("<svg onload=alert(1)></svg>")
      html_b64 = Base64.strict_encode64("<script>alert(1)</script>")
      rejected_uris = [
        "http://169.254.169.254/latest/meta-data/",
        "https://example.com/image.png",
        "file:///etc/passwd",
        "data:image/svg+xml;base64,#{svg_b64}",
        "data:text/html;base64,#{html_b64}",
        "data:image/png;base64,",
        "data:image/png;base64,not-valid-base64!!!",
        "javascript:alert(1)"
      ]

      rejected_uris.each do |bad_uri|
        post path, params: {data_uri: bad_uri}, headers: AUTH, as: :json
        assert_response :unprocessable_entity, "Expected 422 for #{bad_uri}"
        assert_equal({"error" => "invalid_attachment"}, response.parsed_body)
      end

      post path,
        params: {data_uri: "data:image/png;base64,#{encoded}", filename: "../etc/passwd"},
        headers: AUTH,
        as: :json
      assert_response :unprocessable_entity

      oversized = Base64.strict_encode64("a" * (ImageAttachment::MAX_DECODED_BYTES + 1))
      post path, params: {data_uri: "data:image/png;base64,#{oversized}"}, headers: AUTH, as: :json
      assert_response :content_too_large
      assert_equal({"error" => "payload_too_large"}, response.parsed_body)
    end
  end

  private

  def create_running_session
    HostedPlacement.create!(
      owner: "operator",
      broker_id: "test-broker",
      operation_id: OPERATION_ID,
      launch_digest: "0" * 64,
      project: "test-project",
      compartment: "test-compartment",
      policy_revision: "test-revision",
      repository: "owner/repo",
      session_id: SESSION_ID,
      harness: "codex",
      interface: "gui",
      model_id: "openai/gpt-5",
      harness_id: HARNESS_ID,
      status: "running"
    )
  end
end
