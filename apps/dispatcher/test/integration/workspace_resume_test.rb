require "test_helper"

class WorkspaceResumeTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false

  setup do
    @dir = Dir.mktmpdir("ap-wake-", "/tmp")
    configure("unix://#{@dir}/offline.sock")
    config = Rails.application.config.x.dispatcher
    @scope = config.launch_bindings.except("aud").merge("owner" => "operator", "broker_id" => config.broker_id)
    @placement = HostedPlacement.create!(@scope.merge(session_id: SecureRandom.hex(16),
      operation_id: SecureRandom.hex(16), harness_id: SecureRandom.hex(16), resume_from: SecureRandom.hex(16),
      harness: "pi", interface: "rpc", model_id: "local/model", launch_digest: "host",
      workspace_seconds: 600, status: "running"))
  end

  teardown do
    [SessionEvent, SessionInvocation, SandboxOperation, HostedPlacement].each do |model|
      model.where(session_id: @placement.session_id).delete_all
    end
    FileUtils.rm_rf(@dir)
  end

  test "resumed session adopts its confirmed operator wake after a catalog revision change" do
    prior = @placement.record_workspace_demand!(receipt("suspended"), @scope)
    wake = operator_wake(prior.fetch("sandbox_id"))
    recorded = @placement.record_workspace_demand!(wake, @scope)
    assert_equal wake.slice("status", "sandbox_id"), recorded
    assert_equal recorded, @placement.record_workspace_demand!(wake, @scope)
    assert_equal wake.fetch("sandbox_id"), @placement.reload.effective_sandbox_id
    assert_equal 2, SandboxOperation.where(session_id: @placement.session_id).count
  end

  test "a different revision does not excuse an unlinked wake or a scope mismatch" do
    prior = @placement.record_workspace_demand!(receipt("suspended"), @scope)
    wake = operator_wake(prior.fetch("sandbox_id"))
    operation = SandboxOperation.find_by!(operation_id: wake.fetch("operation_id"))
    %w[owner project compartment repository].each do |field|
      operation.update!(field => "different")
      assert_raises(BrokerClient::Unconfirmed) { @placement.record_workspace_demand!(wake, @scope) }
      operation.update!(field => @scope.fetch(field))
    end
    assert_raises(BrokerClient::Unconfirmed) do
      @placement.record_workspace_demand!(wake.merge("sandbox_id" => SecureRandom.hex(16)), @scope)
    end
    SandboxOperation.find_by!(sandbox_id: prior.fetch("sandbox_id")).destroy!
    assert_raises(BrokerClient::Unconfirmed) { @placement.record_workspace_demand!(wake, @scope) }
  end

  test "every intervening wake must be an earlier signed primary in this workspace" do
    prior = @placement.record_workspace_demand!(receipt("suspended"), @scope)
    intermediate = operator_wake(prior.fetch("sandbox_id"))
    current = operator_wake(intermediate.fetch("sandbox_id"))
    assert_equal current.slice("status", "sandbox_id"), @placement.record_workspace_demand!(current, @scope)
    parent = SandboxOperation.find_by!(sandbox_id: intermediate.fetch("sandbox_id"))
    {role: "additional", launch_digest: "workspace_demand", snapshot_build: true,
     resume_from: current.fetch("sandbox_id"), session_id: SecureRandom.hex(16)}.each do |field, value|
      original = parent[field]
      parent.update!(field => value)
      assert_raises(BrokerClient::Unconfirmed) { @placement.record_workspace_demand!(current, @scope) }
      parent.update!(field => original)
    end
    assert_raises(BrokerClient::Unconfirmed) do
      @placement.record_workspace_demand!(current.merge("resume_from" => prior.fetch("sandbox_id")), @scope)
    end
  end

  test "a broker outage during one invocation reports one failed sandbox boot across retries" do
    invocation = SessionInvocation.submit!(placement: @placement, prompt: "read a file")
    [:bad_gateway, :unprocessable_entity].each do |expected|
      post "/v1/harnesses/#{@placement.harness_id}/workspace", params: "{}",
        headers: {"Authorization" => "Bearer v1.123.new.#{'f' * 64}", "Content-Type" => "application/json"}
      assert_response expected
    end
    assert_equal "workspace_startup_failed", response.parsed_body.fetch("error")
    assert_includes response.parsed_body.fetch("detail"), "Broker"
    phases = SessionEvent.where(invocation_id: invocation.invocation_id).order(:sequence).map { |event| event.payload["phase"] }
    assert_equal %w[starting_sandbox sandbox_failed], phases
  end

  private

  def receipt(status)
    {"operation_id" => SecureRandom.hex(16), "sandbox_id" => SecureRandom.hex(16), "resume_from" => nil, "status" => status}
  end

  def operator_wake(parent)
    wake = receipt("running").merge("resume_from" => parent)
    SandboxOperation.create!(@scope.merge(wake).merge(session_id: @placement.session_id,
      launch_digest: SecureRandom.hex(32), role: "primary", policy_revision: "new-revision"))
    wake
  end
end
