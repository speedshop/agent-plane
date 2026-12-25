require "test_helper"
require "tempfile"
require_relative "../support/loopback_provisioner"

class PlacementsTest < ActionDispatch::IntegrationTest
  self.use_transactional_tests = false

  setup do
    SandboxLease.delete_all
    HarnessLease.delete_all
    SessionUsage.delete_all
    PinnedSessionPolicy.delete_all if ActiveRecord::Base.connection.data_source_exists?("pinned_session_policies")
    @operator = OpenSSL::PKey.generate_key("ED25519")
    @broker = OpenSSL::PKey.generate_key("ED25519")
    @runtime_key = OpenSSL::PKey.read(@broker.public_to_pem)
    @operator_pem = Tempfile.create("broker-operator")
    @operator_pem.write(@operator.public_to_pem)
    @operator_pem.flush
    @broker_pem = Tempfile.create("broker-lease")
    @broker_pem.write(@broker.private_to_pem)
    @broker_pem.flush

    @provider = LoopbackProvisioner.new do |request|
      claims = payload(request.body.fetch("lease"))
      ["200 OK", JSON.generate(sandbox_id: claims.fetch("sub"), status: "running")]
    end
    @env = {
      "BROKER_ID" => "lab-broker", "BROKER_PROJECT" => "example", "BROKER_COMPARTMENT" => "lab",
      "BROKER_POLICY_REVISION" => "revision-1", "BROKER_REPOSITORY" => "git/git",
      "BROKER_MAX_LEASE_SECONDS" => "3600",
      "BROKER_DISPATCHER_TOKEN" => SecureRandom.hex(32), "BROKER_PROVISIONER_TOKEN" => SecureRandom.hex(32),
      "BROKER_PROVISIONER_URL" => @provider.origin, "BROKER_RUNTIME_ID" => "lab-runtime",
      "BROKER_OPERATOR_PUBLIC_KEY_FILE" => @operator_pem.path, "BROKER_LEASE_PRIVATE_KEY_FILE" => @broker_pem.path
    }
    configure
  end

  teardown do
    @provider&.stop
    [@operator_pem, @broker_pem].compact.each do |file|
      file.close
      File.unlink(file.path)
    end
    Rails.application.config.x.broker.settings = nil
  end

  private

  def snapshot_claims
    payload(launch).except("command").merge("snapshot" => "build")
  end

  def demand(lease, key, after: "new", issued: Time.now.to_i)
    message = "ap-workspace-demand-v1\n#{lease.harness_id}\n#{after}\n#{issued}"
    proof = "v1.#{issued}.#{after}.#{OpenSSL::HMAC.hexdigest("SHA256", key, message)}"
    post "/v1/harnesses/#{lease.harness_id}/workspace", params: JSON.generate(launch: proof), headers: headers
  end

  def workspace_launch(session, previous = nil)
    claims = payload(launch).except("command").merge("workspace" => {"session_id" => session, "resume_from" => previous})
    CompactJws.sign(claims, @operator)
  end

  def reply(id, state)
    ["200 OK", JSON.generate(sandbox_id: id, status: state)]
  end

  def lifecycle(id, action, session, type: "ap-#{action}+jwt", overrides: {})
    claims = payload(launch).slice("aud", "project", "compartment", "repository", "policy_revision", "iat")
      .merge("exp" => Time.now.to_i + 30, "session_id" => session, "sub" => id).merge(overrides)
    token = CompactJws.sign(claims, @operator, type: type)
    post "/v1/sandboxes/#{id}/#{action}", params: JSON.generate(launch: token), headers: headers
  end

  def configure
    Rails.application.config.x.broker.settings = BrokerSettings.new(@env)
  end

  def launch(overrides = {}, key: @operator)
    now = Time.now.to_i
    sign_payload(JSON.generate({
      "aud" => "lab-broker", "jti" => SecureRandom.hex(16), "project" => "example", "compartment" => "lab",
      "policy_revision" => "revision-1", "iat" => now, "exp" => now + 120,
      "repository" => "git/git", "command" => "printf 'hello\\n'", "cpus" => 1, "memory_mib" => 512, "lease_seconds" => 300
    }.merge(overrides)), key: key)
  end

  def sign_payload(payload, key: @operator)
    content = ['{"alg":"EdDSA","typ":"JWT"}', payload].map { |value| Base64.urlsafe_encode64(value, padding: false) }.join(".")
    "#{content}.#{Base64.urlsafe_encode64(key.sign(nil, content), padding: false)}"
  end

  def submit(token, authorization: @env.fetch("BROKER_DISPATCHER_TOKEN"), extra: {})
    post "/v1/sandboxes", params: JSON.generate({"launch" => token}.merge(extra)), headers: headers(authorization)
  end

  def headers(authorization = @env.fetch("BROKER_DISPATCHER_TOKEN"))
    {"Authorization" => "Bearer #{authorization}", "Content-Type" => "application/json"}
  end

  def issue_stand_in_for_test(sandbox_id:, env_var:, connection_name:, session_id: nil, compartment: "lab", repository: nil, repositories: nil, permissions: nil, ttl_seconds: 600)
    stand_in, raw_token = StandIn.issue!(
      sandbox_id: sandbox_id,
      session_id: session_id,
      compartment: compartment,
      env_var: env_var,
      connection_name: connection_name,
      repository: repository,
      repositories: repositories,
      permissions: permissions,
      ttl_seconds: ttl_seconds,
      max_ttl_seconds: BrokerSettings.current.max_lease_seconds
    )
    attestation = CompactJws.sign(
      {
        "aud" => "egress",
        "sub" => stand_in.sandbox_id,
        "jti" => SecureRandom.hex(16),
        "iat" => Time.now.to_i,
        "exp" => stand_in.expires_at.to_i
      },
      BrokerSettings.current.lease_key,
      type: "ap-egress+jwt"
    )
    [stand_in, raw_token, attestation]
  end

  def payload(token) = decode_json(token.split(".").fetch(1))
  def decode_json(segment) = JSON.parse(Base64.urlsafe_decode64(segment))

  def assert_error(status, error)
    assert_response status
    assert_equal({"error" => error}, response.parsed_body)
  end
end
