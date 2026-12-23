class HarnessesController < PlacementsController
  skip_before_action :load_launch, only: :model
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
    suspend_workspace = request.headers["X-Agent-Plane-Suspend-Workspace"].to_s == "1"
    lease = HarnessLaunch.new(settings).suspend(@lease, @launch, suspend_workspace: suspend_workspace)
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
    PlacementMetadata.forward(response, lease)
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
      begin
        @lease.confirm!(ProvisionerClient.new(settings).inspect_harness(@lease))
      rescue ProvisionerClient::Absent
        @lease.confirm!(@lease.status == "stopping" ? "suspended" : "exited")
      end
    end
    report(@lease)
  end

  def model
    return refuse("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?

    body = request.body.read(4096)
    payload = JSON.parse(body.to_s)
    model_id = payload.is_a?(Hash) && payload.keys == ["model_id"] ? payload["model_id"] : nil
    unless model_id.is_a?(String) && ModelRouteResolver::MODEL_ID_PATTERN.match?(model_id)
      return refuse("invalid_request", 400)
    end
    unless HarnessLease::ACTIVE.include?(@lease.status)
      return refuse("operation_conflict", 409)
    end
    unless settings.catalog
      return refuse("model_not_allowed", 403) unless @lease.model_id == model_id
      return render json: {harness_id: @lease.harness_id, model_id: @lease.model_id}
    end
    unless InferenceCall.switch_model_authorized?(settings, @lease, model_id)
      return refuse("model_not_allowed", 403)
    end

    previous_model = @lease.model_id
    @lease.update!(model_id: model_id) if previous_model != model_id
    AuditLog.record!(
      event_type: "decision",
      session_id: @lease.session_id,
      actor: "dispatcher",
      capability: "inference",
      action: "switch_model",
      outcome: "allowed",
      details: {harness_id: @lease.harness_id, previous_model: previous_model, model_id: model_id}
    )
    render json: {harness_id: @lease.harness_id, model_id: @lease.model_id}
  rescue JSON::ParserError
    refuse("invalid_request", 400)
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
    result[:lease_elapsed] = true if action_name == "show" && lease.status == "exited" && lease.expires_at <= Time.now.to_i
    if lease.status == "running"
      result[:pane_token] = lease.token(settings, "pane")
    end
    PlacementMetadata.forward(response, lease)
    render json: result
  end
end
