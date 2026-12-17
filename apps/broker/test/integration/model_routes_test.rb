require_relative "../support/placements_test_case"

class ModelRoutesTest < PlacementsTest
  setup do
    ModelRoute.delete_all
  end

  test "requires bearer authentication on all model route endpoints" do
    get "/v1/routes"
    assert_error 401, "unauthorized"
    assert_equal "Bearer", response.headers["WWW-Authenticate"]
    assert_equal "no-store", response.headers["Cache-Control"]

    post "/v1/routes",
      params: JSON.generate(name: "anthropic", provider: "anthropic", billing: "api_key", secret: "sk-ant-test"),
      headers: headers("wrong-token")
    assert_error 401, "unauthorized"

    post "/v1/routes/anthropic/revoke", headers: headers("wrong-token")
    assert_error 401, "unauthorized"
  end

  test "creates api_key and subscription routes and lists active routes ordered by priority without leaking secrets" do
    raw_secret = "sk-ant-api03-super-secret-value-987654321"

    post "/v1/routes",
      params: JSON.generate(
        name: "anthropic-fallback",
        provider: "anthropic",
        billing: "api_key",
        priority: 20,
        inference_policies: %w[standard batch],
        secret: raw_secret
      ),
      headers: headers
    assert_response :created
    assert_equal "no-store", response.headers["Cache-Control"]

    created = response.parsed_body
    assert_equal "anthropic-fallback", created["name"]
    assert_equal "lab", created["compartment"]
    assert_equal "anthropic", created["provider"]
    assert_equal "api_key", created["billing"]
    assert_equal 20, created["priority"]
    assert_equal %w[standard batch], created["inference_policies"]
    assert_equal [], created["allowed_harnesses"]
    assert_equal true, created["secret_configured"]
    assert_equal "active", created["status"]
    assert_nil created["revoked_at"]
    refute created.key?("sign_in_url")
    refute created.key?("secret")
    refute created.key?("secret_digest")
    refute_includes response.body, raw_secret
    refute_includes response.body, Digest::SHA256.hexdigest(raw_secret)

    post "/v1/routes",
      params: JSON.generate(
        name: "claude-sub",
        compartment: "lab",
        provider: "claude",
        billing: "subscription",
        priority: 10,
        inference_policies: %w[interactive],
        allowed_harnesses: %w[claude pi]
      ),
      headers: headers
    assert_response :created

    sub = response.parsed_body
    assert_equal "claude-sub", sub["name"]
    assert_equal "subscription", sub["billing"]
    assert_equal 10, sub["priority"]
    assert_equal %w[interactive], sub["inference_policies"]
    assert_equal %w[claude pi], sub["allowed_harnesses"]
    assert_equal false, sub["secret_configured"]
    assert_equal "/operator/routes/claude-sub/sign-in", sub["sign_in_url"]

    get "/v1/routes", headers: headers
    assert_response :ok
    assert_equal "no-store", response.headers["Cache-Control"]
    refute_includes response.body, raw_secret
    refute_includes response.body, Digest::SHA256.hexdigest(raw_secret)

    listed = response.parsed_body.fetch("routes")
    assert_equal %w[claude-sub anthropic-fallback], listed.map { |r| r["name"] }
    assert_equal [10, 20], listed.map { |r| r["priority"] }
    assert_equal %w[interactive], listed.first["inference_policies"]
    assert_equal %w[claude pi], listed.first["allowed_harnesses"]
    assert_equal %w[standard batch], listed.last["inference_policies"]
  end

  test "enforces compartment isolation across listing, creation, and revocation" do
    ModelRoute.create!(
      name: "lab-route",
      compartment: "lab",
      provider: "anthropic",
      billing: "api_key",
      priority: 10,
      secret: "lab-secret"
    )
    other = ModelRoute.create!(
      name: "prod-route",
      compartment: "prod",
      provider: "openai",
      billing: "api_key",
      priority: 5,
      secret: "prod-secret"
    )

    get "/v1/routes", headers: headers
    assert_response :ok
    assert_equal ["lab-route"], response.parsed_body.fetch("routes").map { |r| r["name"] }
    refute_includes response.body, "prod-route"
    refute_includes response.body, "prod-secret"

    get "/v1/routes?compartment=lab", headers: headers
    assert_response :ok
    assert_equal ["lab-route"], response.parsed_body.fetch("routes").map { |r| r["name"] }

    get "/v1/routes?compartment=prod", headers: headers
    assert_error 403, "compartment_not_authorized"

    post "/v1/routes",
      params: JSON.generate(
        name: "evil-prod",
        compartment: "prod",
        provider: "claude",
        billing: "subscription"
      ),
      headers: headers
    assert_error 403, "compartment_not_authorized"
    assert_nil ModelRoute.find_by(name: "evil-prod")

    post "/v1/routes/prod-route/revoke", headers: headers
    assert_error 404, "unknown_route"
    assert other.reload.active?
  end

  test "validates billing rules, duplicates, schema constraints, and malformed payloads" do
    ModelRoute.create!(name: "lab-claude", compartment: "lab", provider: "claude", billing: "subscription")
    ModelRoute.create!(name: "prod-claude", compartment: "prod", provider: "claude", billing: "subscription")

    post "/v1/routes",
      params: JSON.generate(name: "lab-claude", provider: "claude", billing: "subscription"),
      headers: headers
    assert_error 409, "route_exists"

    post "/v1/routes",
      params: JSON.generate(name: "prod-claude", provider: "claude", billing: "subscription"),
      headers: headers
    assert_error 409, "route_exists"

    post "/v1/routes",
      params: JSON.generate(name: "bad-billing", provider: "anthropic", billing: "oauth", secret: "sk-test"),
      headers: headers
    assert_error 422, "invalid_route"

    post "/v1/routes",
      params: JSON.generate(name: "missing-secret", provider: "anthropic", billing: "api_key"),
      headers: headers
    assert_error 422, "invalid_route"

    post "/v1/routes",
      params: JSON.generate(name: "empty-secret", provider: "anthropic", billing: "api_key", secret: ""),
      headers: headers
    assert_error 422, "invalid_route"

    post "/v1/routes",
      params: JSON.generate(name: "sub-with-secret", provider: "claude", billing: "subscription", secret: "sk-not-allowed"),
      headers: headers
    assert_error 422, "invalid_route"

    post "/v1/routes",
      params: JSON.generate(name: "neg-prio", provider: "claude", billing: "subscription", priority: -1),
      headers: headers
    assert_error 422, "invalid_route"

    post "/v1/routes",
      params: JSON.generate(name: "str-prio", provider: "claude", billing: "subscription", priority: "10"),
      headers: headers
    assert_error 400, "invalid_request"

    post "/v1/routes",
      params: JSON.generate(name: "bad-policies", provider: "claude", billing: "subscription", inference_policies: "standard"),
      headers: headers
    assert_error 422, "invalid_route"

    post "/v1/routes",
      params: JSON.generate(name: "bad-harnesses", provider: "claude", billing: "subscription", allowed_harnesses: ["Bad Harness!"]),
      headers: headers
    assert_error 422, "invalid_route"

    post "/v1/routes",
      params: JSON.generate(name: "extra-key", provider: "claude", billing: "subscription", extra: true),
      headers: headers
    assert_error 400, "invalid_request"

    post "/v1/routes", params: "{not-json", headers: headers
    assert_error 400, "invalid_request"

    bad_db_billing = ModelRoute.new(name: "db-bad-billing", compartment: "lab", provider: "claude", billing: "other")
    assert_raises(ActiveRecord::StatementInvalid) { bad_db_billing.save!(validate: false) }

    bad_db_priority = ModelRoute.new(name: "db-bad-priority", compartment: "lab", provider: "claude", billing: "subscription", priority: -5)
    assert_raises(ActiveRecord::StatementInvalid) { bad_db_priority.save!(validate: false) }
  end

  test "revokes routes cleanly, excludes revoked routes from GET /v1/routes, and is idempotent" do
    ModelRoute.create!(
      name: "anthropic-primary",
      compartment: "lab",
      provider: "anthropic",
      billing: "api_key",
      priority: 10,
      secret: "sk-ant-primary"
    )
    ModelRoute.create!(
      name: "claude-sub",
      compartment: "lab",
      provider: "claude",
      billing: "subscription",
      priority: 20
    )

    post "/v1/routes/anthropic-primary/revoke", headers: headers
    assert_response :ok
    first_body = response.parsed_body
    assert_equal "anthropic-primary", first_body["name"]
    assert_equal "revoked", first_body["status"]
    assert first_body["revoked_at"].present?

    get "/v1/routes", headers: headers
    assert_response :ok
    assert_equal ["claude-sub"], response.parsed_body.fetch("routes").map { |r| r["name"] }

    assert_raises(ModelRoute::NotFound) do
      ModelRoute.resolve!(name: "anthropic-primary", compartment: "lab")
    end

    travel 5.seconds do
      post "/v1/routes/anthropic-primary/revoke", headers: headers
      assert_response :ok
      assert_equal first_body["revoked_at"], response.parsed_body["revoked_at"]
    end

    post "/v1/routes/nonexistent/revoke", headers: headers
    assert_error 404, "unknown_route"
  end
end
