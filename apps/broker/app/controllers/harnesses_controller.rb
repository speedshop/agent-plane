class HarnessesController < PlacementsController
  before_action :load_lease, except: :create

  def create
    lease = HarnessLaunch.new(settings).call(@launch)
    AuditLog.record!(
      event_type: "launch",
      session_id: lease.session_id,
      actor: "dispatcher",
      capability: "harness",
      action: "create",
      outcome: "allowed",
      details: {
        harness_id: lease.harness_id,
        operation_id: lease.operation_id,
        project: lease.project,
        compartment: lease.compartment,
        policy_revision: lease.policy_revision,
        template: lease.template,
        status: lease.status
      }
    )
    report(lease)
  end

  def suspend
    lease = HarnessLaunch.new(settings).suspend(@lease, @launch)
    AuditLog.record!(
      event_type: "revoke",
      session_id: lease.session_id,
      actor: "dispatcher",
      capability: "harness",
      action: "suspend",
      outcome: "allowed",
      details: {harness_id: lease.harness_id, status: lease.status}
    )
    report(lease)
  end

  def workspace
    lease = WorkspaceDemand.new(settings, @lease, @launch).call
    AuditLog.record!(
      event_type: "request",
      session_id: @lease.session_id,
      actor: "dispatcher",
      capability: "workspace",
      action: "demand",
      outcome: "allowed",
      details: {harness_id: @lease.harness_id, sandbox_id: lease.sandbox_id, status: lease.status}
    )
    payload = lease.slice(:operation_id, :sandbox_id, :resume_from, :status)
    if lease.status == "exited" && lease.workspace_ready == false && lease.failure_detail.present?
      payload["failure_detail"] = lease.failure_detail
    end
    render json: payload
  rescue WorkspaceDemand::StartupFailed => error
    AuditLog.record!(
      event_type: "refusal",
      session_id: @lease.session_id,
      actor: "dispatcher",
      capability: "workspace",
      action: "demand",
      outcome: "refused",
      details: {harness_id: @lease.harness_id, error: "workspace_startup_failed", detail: error.detail}
    )
    render json: {error: "workspace_startup_failed", detail: error.detail}, status: 422
  end

  def show
    if HarnessLease::ACTIVE.include?(@lease.status)
      @lease.confirm!(ProvisionerClient.new(settings).inspect_harness(@lease))
    end
    report(@lease)
  end

  private

  def settings = BrokerSettings.current

  def load_lease
    HarnessLease.expire_due!
    @lease = HarnessLease.authorized(settings).find_by(harness_id: request.path_parameters.fetch(:id))
    refuse("unknown_harness", 404) unless @lease
  end

  def report(lease)
    raise ProvisionerClient::Unconfirmed if lease.status == "reserved"
    Rails.logger.info("hosted harness operation_id=#{lease.operation_id} session_id=#{lease.session_id} status=#{lease.status}")
    result = {harness_id: lease.harness_id, status: lease.status}
    if lease.status == "running" && lease.expires_at > Time.now.to_i
      result[:pane_token] = lease.token(settings, "pane")
    end
    render json: result
  end
end
