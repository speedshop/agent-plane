# frozen_string_literal: true

require_relative "../support/placements_test_case"
require "securerandom"

class SurfaceEnrollmentAndPluginBoundaryTest < PlacementsTest
  setup do
    @prev_enc_key = ENV["BROKER_ENCRYPTION_KEY"]
    ENV["BROKER_ENCRYPTION_KEY"] = SecureRandom.hex(32)
    @env["BROKER_COMPARTMENT"] = "acme"
    configure
    EnrolledSurface.delete_all
  end

  teardown do
    EnrolledSurface.delete_all
    if @prev_enc_key.nil?
      ENV.delete("BROKER_ENCRYPTION_KEY")
    else
      ENV["BROKER_ENCRYPTION_KEY"] = @prev_enc_key
    end
  end

  test "enrolling surfaces stores credentials encrypted in broker only and seals per-operation credentials bound to surface+operation+sandbox" do
    raw_secret = "modal-live-token-very-secret-value-12345"

    post "/v1/surfaces",
      params: JSON.generate({
        name: "modal-us",
        compartment: "acme",
        kind: "elastic",
        provider: "modal",
        tier: "elastic",
        os: "linux",
        arch: "amd64",
        runtimes: %w[cloud],
        features: %w[gpu],
        optional_operations: %w[prepare_image snapshot],
        plugin: {
          protocol: "jsonrpc-2.0",
          path: "/home/op/.agent-plane-appliance/plugins/modal-us",
          sha256: "a" * 64
        },
        credential: raw_secret
      }),
      headers: dispatcher_json_headers
    assert_response :created

    body = response.parsed_body
    assert_equal "modal-us", body["name"]
    assert_equal "elastic", body["tier"]
    assert_equal true, body["credential_configured"]
    refute_includes response.body, raw_secret, "API response must never echo raw credentials"

    record = EnrolledSurface.find_by!(name: "modal-us")
    assert record.encrypted_credential.start_with?(Connection::ENCRYPTION_PREFIX)
    refute_includes record.encrypted_credential, raw_secret

    get "/v1/surfaces", headers: dispatcher_auth_header
    assert_response :ok
    surfaces = response.parsed_body.fetch("surfaces")
    assert_equal 1, surfaces.length
    assert_equal "modal-us", surfaces.first["name"]
    assert_equal %w[prepare_image snapshot], surfaces.first["optional_operations"]
    refute_includes response.body, raw_secret

    post "/v1/surfaces/modal-us/seal_operation",
      params: JSON.generate({
        compartment: "acme",
        operation: "create",
        operation_id: "op-1",
        sandbox_id: "sb-1",
        ttl_seconds: 30
      }),
      headers: dispatcher_json_headers
    assert_response :ok
    refute_includes response.body, raw_secret, "sealed envelope must never expose raw credential in plaintext"

    envelope = response.parsed_body.fetch("sealed_operation_credential")
    assert_equal "modal-us", envelope["surface"]
    assert_equal "create", envelope["operation"]
    assert_equal "op-1", envelope["operation_id"]
    assert_equal "sb-1", envelope["sandbox_id"]

    unsealed = SurfaceOperationCredentialService.unseal!(
      envelope,
      expected_surface: "modal-us",
      expected_operation: "create",
      expected_operation_id: "op-1",
      expected_sandbox_id: "sb-1"
    )
    assert_equal raw_secret, unsealed["credential"]

    assert_raises(SurfaceOperationCredentialService::VerificationError) do
      SurfaceOperationCredentialService.unseal!(
        envelope,
        expected_surface: "modal-us",
        expected_operation: "terminate",
        expected_operation_id: "op-1",
        expected_sandbox_id: "sb-1"
      )
    end

    assert_raises(SurfaceOperationCredentialService::VerificationError) do
      SurfaceOperationCredentialService.unseal!(
        envelope,
        expected_surface: "modal-us",
        expected_operation: "create",
        expected_operation_id: "op-1",
        expected_sandbox_id: "sb-other"
      )
    end

    assert_raises(SurfaceOperationCredentialService::VerificationError) do
      SurfaceOperationCredentialService.unseal!(
        envelope,
        expected_surface: "modal-us",
        expected_operation: "create",
        expected_operation_id: "op-1",
        expected_sandbox_id: "sb-1",
        now: Time.at(envelope["exp"] + 1).utc
      )
    end

    post "/v1/surfaces/modal-us/revoke", headers: dispatcher_auth_header
    assert_response :ok
    assert_equal "revoked", response.parsed_body["status"]

    post "/v1/surfaces/modal-us/seal_operation",
      params: JSON.generate({
        compartment: "acme",
        operation: "create",
        operation_id: "op-2",
        sandbox_id: "sb-2"
      }),
      headers: dispatcher_json_headers
    assert_response :not_found
    assert_equal "unknown_surface", response.parsed_body["error"]
  end

  test "surface credential sealing fails closed outside test and development when sealing env keys are unset" do
    saved_enc = ENV.delete("BROKER_ENCRYPTION_KEY")
    saved_seal = ENV.delete("BROKER_SURFACE_SEAL_KEY")
    saved_env = Rails.env
    begin
      post "/v1/surfaces",
        params: JSON.generate({
          name: "modal-prod-guard",
          compartment: "acme",
          kind: "elastic",
          provider: "modal",
          tier: "elastic",
          os: "linux",
          arch: "amd64",
          runtimes: %w[cloud],
          features: %w[gpu],
          optional_operations: %w[prepare_image snapshot],
          plugin: {
            protocol: "jsonrpc-2.0",
            path: "/home/op/.agent-plane-appliance/plugins/modal-prod-guard",
            sha256: "b" * 64
          },
          credential: "modal-secret-token"
        }),
        headers: dispatcher_json_headers
      assert_response :created

      Rails.env = ActiveSupport::StringInquirer.new("production")
      post "/v1/surfaces/modal-prod-guard/seal_operation",
        params: JSON.generate({
          compartment: "acme",
          operation: "create",
          operation_id: "op-prod-1",
          sandbox_id: "sb-prod-1"
        }),
        headers: dispatcher_json_headers
      assert_response :unprocessable_entity
      assert_equal "invalid_operation_seal_request", response.parsed_body["error"]
    ensure
      Rails.env = saved_env
      ENV["BROKER_ENCRYPTION_KEY"] = saved_enc unless saved_enc.nil?
      ENV["BROKER_SURFACE_SEAL_KEY"] = saved_seal unless saved_seal.nil?
    end
  end

  test "ProvisionerClient seals and attaches sealed_operation_credential for enrolled plugin surfaces" do
    EnrolledSurface.create!(
      name: "exedev-cred-test",
      compartment: "acme",
      kind: "elastic",
      provider: "exedev",
      tier: "elastic",
      os: "linux",
      arch: "amd64",
      runtimes: %w[cloud],
      features: [],
      workloads: %w[sandbox harness],
      optional_operations: %w[place_harness],
      credential: "exedev-api-secret-999"
    )

    lease = Struct.new(:runtime_id, :operation_id, :sandbox_id).new("exedev-cred-test", "op-broker-1", "sb-broker-1")
    settings = Struct.new(:nomad_dispatch, :provisioner_uri, :provisioner_token).new(
      nil,
      URI.parse("http://127.0.0.1:4050/v1/sandboxes"),
      "test-token"
    )
    client = ProvisionerClient.new(settings)
    payload = client.send(:lease_payload, lease, grant: "compact.jwt.token", operation: "create")

    assert_equal "compact.jwt.token", payload[:lease]
    envelope = payload[:sealed_operation_credential]
    assert_kind_of Hash, envelope
    assert_equal "exedev-cred-test", envelope["surface"]
    assert_equal "create", envelope["operation"]
    unsealed = SurfaceOperationCredentialService.unseal!(
      envelope,
      expected_surface: "exedev-cred-test",
      expected_operation: "create",
      expected_operation_id: "op-broker-1",
      expected_sandbox_id: "sb-broker-1"
    )
    assert_equal "exedev-api-secret-999", unsealed["credential"]
  end

  private

  def dispatcher_auth_header
    {"Authorization" => "Bearer #{@env.fetch("BROKER_DISPATCHER_TOKEN")}"}
  end

  def dispatcher_json_headers
    dispatcher_auth_header.merge("Content-Type" => "application/json")
  end
end
