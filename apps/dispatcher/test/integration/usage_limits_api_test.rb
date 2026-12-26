require "test_helper"

class UsageLimitsApiTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze

  test "forwards /v1/usage/limits to Broker and enforces operator auth" do
    with_broker(unix: true) do
      get "/v1/usage/limits"
      assert_response :unauthorized

      get "/v1/usage/limits?extra=1", headers: AUTH
      assert_response :bad_request

      payload = {
        "version" => 1,
        "accounts" => [
          {
            "id" => "claude-code",
            "label" => "Claude",
            "providerInstanceId" => "ap_claude",
            "windows" => [
              {
                "id" => "five_hour",
                "kind" => "session",
                "label" => "Session",
                "usedPercent" => 35.0,
                "resetsAt" => "2026-12-26T08:00:00Z"
              }
            ]
          }
        ]
      }
      reply(200, payload)

      get "/v1/usage/limits", headers: AUTH
      assert_response :ok
      assert_equal payload, response.parsed_body

      method, target = @broker_requests.pop(true)
      assert_equal "GET", method
      assert_equal "/v1/usage/limits", target

      reply(500, {"error" => "boom"})
      get "/v1/usage/limits", headers: AUTH
      assert_response :bad_gateway
      assert_equal({"error" => "broker_unavailable"}, response.parsed_body)
    end
  end
end
