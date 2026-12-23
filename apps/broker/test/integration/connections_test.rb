require_relative "../support/placements_test_case"

class ConnectionsTest < PlacementsTest
  setup do
    Connection.delete_all
  end

  test "requires bearer authentication on all connection endpoints" do
    get "/v1/connections"
    assert_error 401, "unauthorized"
    assert_equal "Bearer", response.headers["WWW-Authenticate"]
    assert_equal "no-store", response.headers["Cache-Control"]

    post "/v1/connections", params: JSON.generate(name: "acme-github", kind: "github_app", service: "github"),
      headers: headers("wrong-token")
    assert_error 401, "unauthorized"

    post "/v1/connections/acme-github/revoke", headers: headers("wrong-token")
    assert_error 401, "unauthorized"
  end

  test "creates and lists connections with metadata without ever leaking raw secrets" do
    raw_secret = "sntrys_super_secret_token_987654321"

    post "/v1/connections",
      params: JSON.generate(
        name: "acme-sentry",
        kind: "static_token",
        service: "sentry",
        metadata: {"org" => "acme", "scopes" => ["event:read"]},
        secret: raw_secret
      ),
      headers: headers
    assert_response :created
    assert_equal "no-store", response.headers["Cache-Control"]

    created = response.parsed_body
    assert_equal "acme-sentry", created["name"]
    assert_equal "lab", created["compartment"]
    assert_equal "static_token", created["kind"]
    assert_equal "sentry", created["service"]
    assert_equal({"org" => "acme", "scopes" => ["event:read"]}, created["metadata"])
    assert_equal true, created["secret_configured"]
    assert_equal "active", created["status"]
    assert_nil created["revoked_at"]
    refute_includes response.body, raw_secret
    refute_includes response.body, Digest::SHA256.hexdigest(raw_secret)
    refute created.key?("secret")
    refute created.key?("secret_digest")

    post "/v1/connections",
      params: JSON.generate(
        name: "acme-github",
        compartment: "lab",
        kind: "github_app",
        service: "github",
        metadata: {"installation_id" => 42}
      ),
      headers: headers
    assert_response :created
    assert_equal false, response.parsed_body["secret_configured"]

    get "/v1/connections", headers: headers
    assert_response :ok
    assert_equal "no-store", response.headers["Cache-Control"]
    refute_includes response.body, raw_secret
    refute_includes response.body, Digest::SHA256.hexdigest(raw_secret)

    listed = response.parsed_body.fetch("connections")
    assert_equal %w[acme-github acme-sentry], listed.map { |c| c["name"] }
    assert_equal({"org" => "acme", "scopes" => ["event:read"]}, listed.last["metadata"])
  end

  test "enforces compartment isolation across listing, creation, and revocation" do
    Connection.create!(name: "lab-conn", compartment: "lab", kind: "oauth", service: "linear")
    other = Connection.create!(name: "prod-conn", compartment: "prod", kind: "github_app", service: "github", secret: "prod-secret")

    get "/v1/connections", headers: headers
    assert_response :ok
    assert_equal ["lab-conn"], response.parsed_body.fetch("connections").map { |c| c["name"] }
    refute_includes response.body, "prod-conn"
    refute_includes response.body, "prod-secret"

    get "/v1/connections?compartment=lab", headers: headers
    assert_response :ok
    assert_equal ["lab-conn"], response.parsed_body.fetch("connections").map { |c| c["name"] }

    get "/v1/connections?compartment=prod", headers: headers
    assert_error 403, "compartment_not_authorized"

    post "/v1/connections",
      params: JSON.generate(name: "evil-prod", compartment: "prod", kind: "oauth", service: "linear"),
      headers: headers
    assert_error 403, "compartment_not_authorized"
    assert_nil Connection.find_by(name: "evil-prod")

    post "/v1/connections/prod-conn/revoke", headers: headers
    assert_error 404, "unknown_connection"
    assert other.reload.active?
  end

  test "rejects duplicate names, invalid kinds, and malformed requests" do
    Connection.create!(name: "acme-linear", compartment: "lab", kind: "oauth", service: "linear")
    Connection.create!(name: "prod-linear", compartment: "prod", kind: "oauth", service: "linear")

    post "/v1/connections",
      params: JSON.generate(name: "acme-linear", kind: "oauth", service: "linear"),
      headers: headers
    assert_error 409, "connection_exists"

    post "/v1/connections",
      params: JSON.generate(name: "prod-linear", kind: "oauth", service: "linear"),
      headers: headers
    assert_error 409, "connection_exists"

    post "/v1/connections",
      params: JSON.generate(name: "acme-bad-kind", kind: "personal_token", service: "github"),
      headers: headers
    assert_error 422, "invalid_connection"

    post "/v1/connections",
      params: JSON.generate(name: "Bad_Name", kind: "oauth", service: "github"),
      headers: headers
    assert_error 422, "invalid_connection"

    post "/v1/connections",
      params: JSON.generate(name: "acme-empty-secret", kind: "static_token", service: "sentry", secret: ""),
      headers: headers
    assert_error 422, "invalid_connection"

    post "/v1/connections",
      params: JSON.generate(name: "acme-extra", kind: "oauth", service: "linear", extra: true),
      headers: headers
    assert_error 400, "invalid_request"

    post "/v1/connections", params: "{not-json", headers: headers
    assert_error 400, "invalid_request"
  end

  test "revokes connections cleanly and idempotently" do
    Connection.create!(name: "acme-github", compartment: "lab", kind: "github_app", service: "github")

    post "/v1/connections/acme-github/revoke", headers: headers
    assert_response :ok
    first_body = response.parsed_body
    assert_equal "acme-github", first_body["name"]
    assert_equal "revoked", first_body["status"]
    assert first_body["revoked_at"].present?

    assert_raises(Connection::NotFound) do
      Connection.resolve!(name: "acme-github", compartment: "lab")
    end

    travel 5.seconds do
      post "/v1/connections/acme-github/revoke", headers: headers
      assert_response :ok
      assert_equal first_body["revoked_at"], response.parsed_body["revoked_at"]
    end

    post "/v1/connections/nonexistent/revoke", headers: headers
    assert_error 404, "unknown_connection"
  end

  test "supports all allowed connection kinds and enforces model, schema, and resolution invariants" do
    Connection::KINDS.each_with_index do |kind, idx|
      raw_secret = "super-secret-value-#{idx}"
      post "/v1/connections",
        params: JSON.generate(
          name: "acme-#{kind.tr("_", "-")}-#{idx}",
          kind: kind,
          service: "github",
          metadata: {"installation_id" => 100 + idx},
          secret: raw_secret
        ),
        headers: headers
      assert_response :created
      conn = Connection.find_by!(name: "acme-#{kind.tr("_", "-")}-#{idx}")
      assert conn.active?
      refute conn.revoked?
      assert_equal Digest::SHA256.hexdigest(raw_secret), conn.secret_digest
      serialized = JSON.generate(conn.as_json)
      refute_includes serialized, raw_secret
      refute_includes serialized, conn.secret_digest
    end

    ["", "Acme-GitHub", "acme_github", "-acme", "acme-", "acme--github", "acme github", "a" * 65].each do |bad_name|
      post "/v1/connections",
        params: JSON.generate(name: bad_name, kind: "oauth", service: "linear"),
        headers: headers
      assert_error 422, "invalid_connection"
    end

    ["", "api_key", "personal_token", "OAUTH", "basic"].each do |bad_kind|
      post "/v1/connections",
        params: JSON.generate(name: "bad-kind", kind: bad_kind, service: "sentry"),
        headers: headers
      assert_error 422, "invalid_connection"
    end

    ["", "Sentry API!"].each do |bad_service|
      post "/v1/connections",
        params: JSON.generate(name: "acme-sentry", kind: "static_token", service: bad_service),
        headers: headers
      assert_error 422, "invalid_connection"
    end

    post "/v1/connections",
      params: JSON.generate(name: "acme-linear-meta", kind: "oauth", service: "linear", metadata: ["not", "a", "hash"]),
      headers: headers
    assert_error 422, "invalid_connection"

    missing_compartment = Connection.new(name: "acme-sentry", compartment: "  ", kind: "static_token", service: "sentry")
    refute missing_compartment.valid?
    assert_includes missing_compartment.errors.attribute_names, :compartment

    bad_json = Connection.new(name: "acme-linear", compartment: "lab", kind: "oauth", service: "linear", metadata_json: "{broken")
    refute bad_json.valid?
    assert_includes bad_json.errors.attribute_names, :metadata_json

    db_check_conn = Connection.new(name: "db-check-kind", compartment: "lab", kind: "personal_token", service: "sentry")
    assert_raises(ActiveRecord::StatementInvalid) { db_check_conn.save!(validate: false) }

    lab_conn = Connection.create!(name: "resolve-lab", compartment: "lab", kind: "github_app", service: "github")
    other_conn = Connection.create!(name: "resolve-prod", compartment: "prod", kind: "github_app", service: "github")
    assert_equal lab_conn, Connection.resolve!(name: "resolve-lab", compartment: "lab")
    assert_raises(Connection::NotFound) { Connection.resolve!(name: "resolve-lab", compartment: "prod") }
    assert_raises(Connection::NotFound) { Connection.resolve!(name: "resolve-prod", compartment: "lab") }
    assert_raises(Connection::NotFound) { Connection.resolve!(name: "does-not-exist", compartment: "lab") }
    assert_raises(Connection::NotFound) { Connection.resolve!(name: "", compartment: "lab") }
    assert_raises(Connection::NotFound) { Connection.resolve!(name: "resolve-lab", compartment: "") }

    lab_conn.revoke!
    refute_includes Connection.active.to_a, lab_conn
    assert_raises(Connection::NotFound) { Connection.resolve!(name: "resolve-lab", compartment: "lab") }
    assert_equal other_conn, Connection.resolve!(name: "resolve-prod", compartment: "prod")

    post "/v1/connections",
      params: JSON.generate(
        name: "resolve-lab",
        kind: "oauth",
        service: "linear",
        metadata: {"upstream_url" => "https://mcp.linear.app/mcp"}
      ),
      headers: headers
    assert_response :created
    assert_equal "active", response.parsed_body["status"]
    assert_equal "oauth", response.parsed_body["kind"]
    assert_equal "linear", response.parsed_body["service"]
    assert_equal "https://mcp.linear.app/mcp", response.parsed_body.dig("metadata", "upstream_url")
    assert_equal lab_conn.id, Connection.resolve!(name: "resolve-lab", compartment: "lab").id

    post "/v1/connections",
      params: JSON.generate(name: "resolve-lab", kind: "oauth", service: "linear"),
      headers: headers
    assert_error 409, "connection_exists"
  end
end
