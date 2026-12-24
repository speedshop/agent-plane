require "test_helper"
require_relative "../support/harness_lease_fixture"
require_relative "../support/runtime_socket_fixture"

class NomadApiTest < ActionDispatch::IntegrationTest
  include SignedLeaseFixture
  include HarnessLeaseFixture
  include RuntimeSocketFixture

  SANDBOX = "/v1/sandboxes/#{SANDBOX_ID}"
  HARNESS = "/v1/harnesses/#{HARNESS_ID}"
  NOMAD_SANDBOXES = "/v1/nomad/sandboxes"
  NOMAD_HARNESSES = "/v1/nomad/harnesses"

  self.use_transactional_tests = false

  setup do
    SandboxOperation.delete_all
    HarnessOperation.delete_all
    start_runtime_fixture
  end

  teardown do
    stop_runtime_fixture
  end

  test "only operator configuration selects the create surface" do
    ["", "Nomad", "other"].each do |surface|
      error = assert_raises(ArgumentError) { configure(@socket_path, surface: surface) }
      assert_equal "Invalid PROVISIONER_SURFACE", error.message
    end

    [[NOMAD_SANDBOXES, sign(claims)], [NOMAD_HARNESSES, sign_harness]].each do |path, lease|
      submit(path, lease)
      assert_response :not_found
    end

    configure(@socket_path, surface: "nomad")
    [["/v1/sandboxes", sign(claims)], ["/v1/harnesses", sign_harness]].each do |path, lease|
      submit("#{path}?surface=nomad", lease)
      assert_response :not_found
    end
    assert_empty SandboxOperation.all
    assert_empty HarnessOperation.all
    assert_equal :wait_readable, @server.accept_nonblock(exception: false)
  end

  test "rejects unauthorized leases and incorrect resource profiles before reserving or contacting the runtime" do
    configure(@socket_path, surface: "nomad")
    [[NOMAD_SANDBOXES, sign(claims)], [NOMAD_HARNESSES, sign_harness]].each do |path, lease|
      submit(path, lease, token: RUNTIME_TOKEN)
      assert_response :unauthorized
      post path, params: JSON.generate(lease: lease, url: "https://other.invalid"), headers: broker_headers
      assert_response :bad_request
    end

    foreign_key = OpenSSL::PKey.generate_key("ED25519")
    [sign(claims, key: foreign_key), sign(claims.merge("aud" => "other")), sign(claims.merge("sub" => "invalid"))].each do |lease|
      submit(NOMAD_SANDBOXES, lease)
      assert_response :forbidden
    end
    [sign_harness(key: foreign_key), sign_harness(harness_claims.merge("aud" => "other")),
      sign_harness(harness_claims.merge("cpus" => 2)), sign_harness(harness_claims.merge("memory_mib" => 512))].each do |lease|
      submit(NOMAD_HARNESSES, lease)
      assert_response :forbidden
    end
    sandbox_profiles.each do |profile|
      [{"cpus" => 65}, {"memory_mib" => 131_073}].each do |resources|
        submit(NOMAD_SANDBOXES, sign(profile.merge(resources)))
        assert_response :forbidden
      end
    end
    assert_empty SandboxOperation.all
    assert_empty HarnessOperation.all
    assert_equal :wait_readable, @server.accept_nonblock(exception: false)
  end

  test "forwards template-granted sandbox profiles on the Nomad create path and preserves allocated responses" do
    configure(@socket_path, surface: "nomad")
    resource_overrides = [
      {"cpus" => 1, "memory_mib" => 512},
      {"cpus" => 2, "memory_mib" => 2048},
      {"cpus" => 8, "memory_mib" => 16_384}
    ]
    placements = sandbox_profiles.each_with_index.map do |profile, index|
      id = (index + 3).to_s * 32
      resources = resource_overrides[index % resource_overrides.length]
      placement = profile.merge(resources).merge("jti" => id, "sub" => id)
      placement["workspace"] = placement["workspace"].merge("id" => id) if placement.key?("workspace")
      [sign(placement), {sandbox_id: id, status: "running"}]
    end
    serve(*placements.map { |_, running| [200, running] })
    placements.each do |token, running|
      submit(NOMAD_SANDBOXES, token)
      assert_response :ok
      assert_equal running.stringify_keys, response.parsed_body
      assert_runtime(:post, NOMAD_SANDBOXES, token)
    end
    assert_equal 4, SandboxOperation.count
  end

  test "only a confirmed queued command is cancelable and a queued sandbox replay never contacts the runtime" do
    configure(@socket_path, surface: "nomad")
    token = sign(claims)
    grant = claims.slice("aud", "iat", "sub").merge("exp" => Time.now.to_i + 30)
    cancel_type = {alg: "EdDSA", typ: "ap-cancel+jwt"}
    cancel_token = sign(grant, header: cancel_type)
    queued = {"sandbox_id" => SANDBOX_ID, "status" => "queued"}
    exited = queued.merge("status" => "exited")
    terminal = exited.merge("exit_code" => 125, "stdout" => "", "stderr" => "command canceled")
    serve(nil, [202, ""], [202, ""], [200, exited], [200, terminal])

    submit(NOMAD_SANDBOXES, token)
    assert_response :bad_gateway
    assert_runtime(:post, NOMAD_SANDBOXES, token)
    submit("#{SANDBOX}/cancel", cancel_token)
    assert_response :not_found

    submit(NOMAD_SANDBOXES, token)
    assert_response :accepted
    assert_equal queued, response.parsed_body
    assert_equal "no-store", response.headers["Cache-Control"]
    assert_runtime(:post, NOMAD_SANDBOXES, token)

    ActiveRecord::Base.connection_handler.clear_all_connections!
    submit(NOMAD_SANDBOXES, token)
    assert_response :accepted
    assert_equal queued, response.parsed_body
    submit(NOMAD_SANDBOXES, sign(claims.merge("command" => "different")))
    assert_response :conflict
    submit("/v1/sandboxes", token)
    assert_response :not_found

    get SANDBOX, headers: broker_headers
    assert_response :accepted
    assert_equal queued, response.parsed_body
    assert_runtime(:get, SANDBOX)
    submit("#{SANDBOX}/cancel", cancel_token)
    assert_response :ok
    assert_equal exited, response.parsed_body
    assert_runtime(:post, "#{SANDBOX}/cancel", cancel_token)
    get SANDBOX, headers: broker_headers
    assert_response :ok
    assert_equal terminal, response.parsed_body
    assert_runtime(:get, SANDBOX)

    configure(@socket_path, runtime_id: "other-host", surface: "nomad")
    get SANDBOX, headers: broker_headers
    assert_response :service_unavailable
    other_cancel = sign(grant.merge("aud" => "other-host"), header: cancel_type)
    submit("#{SANDBOX}/cancel", other_cancel)
    assert_response :service_unavailable

    configure(@socket_path)
    submit("/v1/sandboxes", token)
    assert_response :conflict
    assert_equal :wait_readable, @server.accept_nonblock(exception: false)
  end

  test "reports an unknown sandbox only for an empty Nomad sandbox lookup 404" do
    configure(@socket_path, surface: "nomad")
    token = sign(claims)
    serve([202, ""], [404, ""], [404, {error: "unknown_sandbox"}], [410, ""], [404, ""], [404, ""])

    submit(NOMAD_SANDBOXES, token)
    assert_response :accepted
    assert_runtime(:post, NOMAD_SANDBOXES, token)

    [[404, "unknown_sandbox"], [404, "runtime_rejected"], [410, "runtime_rejected"]].each do |status, error|
      get SANDBOX, headers: broker_headers
      assert_response status
      assert_equal({"error" => error}, response.parsed_body)
      assert_runtime(:get, SANDBOX)
    end

    next_token = sign(claims.merge("jti" => "a" * 32, "sub" => "b" * 32))
    submit(NOMAD_SANDBOXES, next_token)
    assert_response :not_found
    assert_equal({"error" => "runtime_rejected"}, response.parsed_body)
    assert_runtime(:post, NOMAD_SANDBOXES, next_token)

    configure(@socket_path)
    get SANDBOX, headers: broker_headers
    assert_response :not_found
    assert_empty response.body
    assert_runtime(:get, SANDBOX)
  end

  test "keeps queued harness status on the ordinary show path and makes pending suspend retryable" do
    configure(@socket_path, surface: "nomad")
    token = sign_harness
    suspend_token = sign_harness(suspend_claims, type: "ap-harness-suspend+jwt")
    queued = {"harness_id" => HARNESS_ID, "status" => "queued"}
    suspended = queued.merge("status" => "suspended")
    serve([202, ""], [202, ""], [202, ""], [202, {lease: suspend_token}], [200, suspended], [200, suspended])

    get HARNESS, headers: broker_headers
    assert_response :not_found
    submit(NOMAD_HARNESSES, token)
    assert_response :accepted
    assert_equal queued, response.parsed_body
    assert_runtime(:post, NOMAD_HARNESSES, token)
    submit(NOMAD_HARNESSES, token)
    assert_response :accepted
    assert_equal queued, response.parsed_body
    submit(NOMAD_HARNESSES, sign_harness(harness_claims.merge("model_id" => "other/model")))
    assert_response :conflict

    get HARNESS, headers: broker_headers
    assert_response :accepted
    assert_equal queued, response.parsed_body
    assert_runtime(:get, HARNESS)
    submit("#{HARNESS}/suspend", suspend_token)
    assert_response :service_unavailable
    assert_equal({"error" => "operation_pending"}, response.parsed_body)
    assert_runtime(:post, "#{HARNESS}/suspend", suspend_token)
    submit("#{HARNESS}/suspend", suspend_token)
    assert_invalid_runtime_response
    assert_runtime(:post, "#{HARNESS}/suspend", suspend_token)
    submit("#{HARNESS}/suspend", suspend_token)
    assert_response :ok
    assert_equal suspended, response.parsed_body
    assert_runtime(:post, "#{HARNESS}/suspend", suspend_token)
    get HARNESS, headers: broker_headers
    assert_response :ok
    assert_equal suspended, response.parsed_body
    assert_runtime(:get, HARNESS)
  end

  test "never passes through upstream metadata or falls back to local compute" do
    configure(@socket_path, surface: "nomad")
    token = sign(claims)
    extra = {url: "https://other.invalid", lease: token}
    sandbox = {sandbox_id: SANDBOX_ID, status: "running"}
    harness = {harness_id: HARNESS_ID, status: "running"}
    serve([202, extra], [200, sandbox.merge(extra)], [404, extra], [202, ""], [202, extra], [200, sandbox.merge(extra)],
      [202, extra], [200, harness], [202, extra])

    2.times do
      submit(NOMAD_SANDBOXES, token)
      assert_invalid_runtime_response
      assert_nil SandboxOperation.sole.response_status
      assert_runtime(:post, NOMAD_SANDBOXES, token)
    end
    submit(NOMAD_SANDBOXES, token)
    assert_response :not_found
    assert_equal({"error" => "runtime_rejected"}, response.parsed_body)
    assert_runtime(:post, NOMAD_SANDBOXES, token)

    next_token = sign(claims.merge("jti" => "a" * 32, "sub" => "b" * 32))
    submit(NOMAD_SANDBOXES, next_token)
    assert_response :accepted
    assert_runtime(:post, NOMAD_SANDBOXES, next_token)
    get "/v1/sandboxes/#{"b" * 32}", headers: broker_headers
    assert_invalid_runtime_response
    assert_runtime(:get, "/v1/sandboxes/#{"b" * 32}")
    get "/v1/sandboxes/#{"b" * 32}", headers: broker_headers
    assert_invalid_runtime_response
    assert_runtime(:get, "/v1/sandboxes/#{"b" * 32}")

    harness_token = sign_harness
    submit(NOMAD_HARNESSES, harness_token)
    assert_invalid_runtime_response
    assert_nil HarnessOperation.sole.response_status
    assert_runtime(:post, NOMAD_HARNESSES, harness_token)
    submit(NOMAD_HARNESSES, harness_token)
    assert_response :ok
    assert_equal harness.stringify_keys, response.parsed_body
    assert_runtime(:post, NOMAD_HARNESSES, harness_token)
    get HARNESS, headers: broker_headers
    assert_invalid_runtime_response
    assert_runtime(:get, HARNESS)
    assert_equal :wait_readable, @server.accept_nonblock(exception: false)
  end

  test "does not expose cached direct-mode metadata when replaying in Nomad mode" do
    token = sign(claims)
    next_token = sign(claims.merge("jti" => "a" * 32, "sub" => "b" * 32))
    extra = {url: "https://other.invalid"}
    accepted = {sandbox_id: SANDBOX_ID, status: "running"}.merge(extra)
    serve([200, accepted], [404, extra])
    submit("/v1/sandboxes", token)
    assert_response :ok
    assert_equal accepted.stringify_keys, response.parsed_body
    assert_runtime(:post, "/v1/sandboxes", token)
    submit("/v1/sandboxes", next_token)
    assert_response :not_found
    assert_equal extra.stringify_keys, response.parsed_body
    assert_runtime(:post, "/v1/sandboxes", next_token)

    configure(@socket_path, surface: "nomad")
    submit(NOMAD_SANDBOXES, token)
    assert_invalid_runtime_response
    submit(NOMAD_SANDBOXES, next_token)
    assert_response :not_found
    assert_equal({"error" => "runtime_rejected"}, response.parsed_body)
    assert_equal :wait_readable, @server.accept_nonblock(exception: false)
  end

  test "does not reinterpret empty 202 replies outside Nomad create and show" do
    token = sign(claims)
    serve([202, ""], [202, ""], [202, ""], [202, ""])
    submit("/v1/sandboxes", token)
    assert_invalid_runtime_response
    assert_runtime(:post, "/v1/sandboxes", token)
    get SANDBOX, headers: broker_headers
    assert_invalid_runtime_response
    assert_runtime(:get, SANDBOX)

    configure(@socket_path, surface: "nomad")
    grant = claims.slice("aud", "iat", "sub").merge("exp" => Time.now.to_i + 30)
    %w[suspend archive].each do |action|
      lease = sign(grant, header: {alg: "EdDSA", typ: "ap-#{action}+jwt"})
      submit("#{SANDBOX}/#{action}", lease)
      assert_invalid_runtime_response
      assert_runtime(:post, "#{SANDBOX}/#{action}", lease)
    end
  end

  test "preserves structured 503 capacity_exhausted from runtime without caching it" do
    configure(@socket_path, surface: "nomad")
    sandbox_token = sign(claims)
    harness_token = sign_harness
    serve(
      [503, {error: "capacity_exhausted"}],
      [202, ""],
      [503, {error: "capacity_exhausted"}],
      [503, {error: "other_failure"}]
    )

    submit(NOMAD_SANDBOXES, sandbox_token)
    assert_response :service_unavailable
    assert_equal({"error" => "capacity_exhausted"}, response.parsed_body)
    assert_nil SandboxOperation.sole.response_status

    submit(NOMAD_SANDBOXES, sandbox_token)
    assert_response :accepted
    assert_equal({"sandbox_id" => SANDBOX_ID, "status" => "queued"}, response.parsed_body)

    submit(NOMAD_HARNESSES, harness_token)
    assert_response :service_unavailable
    assert_equal({"error" => "capacity_exhausted"}, response.parsed_body)
    assert_nil HarnessOperation.sole.response_status

    submit(NOMAD_HARNESSES, harness_token)
    assert_response :service_unavailable
    assert_equal({"error" => "runtime_rejected"}, response.parsed_body)
  end

  private

  def sandbox_profiles
    scope = {"project" => "owner/repo", "compartment" => "lab"}
    workspace = scope.merge("id" => SANDBOX_ID, "session_id" => SESSION_ID, "token_sha256" => "e" * 64, "resume_from" => nil)
    [claims, claims.merge("snapshot" => scope.merge("build" => false)),
      claims.except("command").merge("snapshot" => scope.merge("build" => true)), claims.except("command").merge("workspace" => workspace)]
  end

  def submit(path, lease, token: BROKER_TOKEN)
    post path, params: JSON.generate(lease: lease), headers: broker_headers(token)
  end

  def assert_runtime(method, path, lease = nil)
    assert_equal ["#{method.to_s.upcase} #{path} HTTP/1.1", "Bearer #{RUNTIME_TOKEN}", lease ? JSON.generate(lease: lease) : ""], received_request
  end

  def assert_invalid_runtime_response
    assert_response :bad_gateway
    assert_equal({"error" => "invalid_runtime_response"}, response.parsed_body)
  end
end
