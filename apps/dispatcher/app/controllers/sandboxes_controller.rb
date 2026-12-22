class SandboxesController < OperatorController
  WORKSPACE_PAGE_SIZE = 100

  before_action :load_launch_token, only: %i[create suspend archive cancel]

  rescue_from BrokerClient::Unconfirmed do
    Rails.logger.warn("Broker did not confirm sandbox request")
    render_error("broker_unconfirmed", 502)
  end

  def create
    launch = SandboxLaunch.new(@launch_token, configuration)
    operation = operations.find_by(operation_id: launch.operation_id)
    unless operation
      raise OperatorJws::Invalid unless launch.fresh?

      placement = launch.placement
      if launch.resume_from
        prior_op = if configuration.catalog
          operations.confirmed.find_by(sandbox_id: launch.resume_from, session_id: launch.session_id)
        else
          operations.confirmed.find_by(placement.merge(sandbox_id: launch.resume_from, session_id: launch.session_id))
        end
        raise OperatorJws::Invalid unless prior_op

        if configuration.catalog
          placement = prior_op.slice(*SandboxOperation::PLACEMENT_BINDINGS).merge(
            "policy_revision" => placement["policy_revision"]
          )
        end
      end

      operation = operations.create_or_find_by!(operation_id: launch.operation_id) do |record|
        record.assign_attributes(placement.merge(
          launch_digest: launch.digest,
          session_id: launch.session_id,
          resume_from: launch.resume_from,
          snapshot_build: launch.snapshot_build,
          repositories_json: resolved_repositories_json(project: placement["project"], repository: placement["repository"]),
          sandbox_runtime: configuration.sandbox_runtime,
          compute_surface: configuration.compute_surface,
          started_by_type: launch.session_id ? "session" : "operator",
          started_by_id: launch.session_id || @owner,
          started_by_client: request_client_name,
          role: launch.session_id ? "primary" : "standalone",
          identity_state: "open"
        ))
      end
    end
    return render_error("operation_conflict", 409) unless operation.launch_digest == launch.digest

    begin
      result = broker.launch(@launch_token, workspace: operation.workspace?)
    rescue BrokerClient::Unconfirmed, BrokerClient::RequestRejected
      operation.update_columns(identity_state: "closed", identity_closed_at: Time.current, updated_at: Time.current) if operation.persisted?
      raise
    end
    render json: operation.record_result!(result).slice("sandbox_id", "status")
  end

  def show
    operation = find_sandbox
    return render_error("unknown_sandbox", 404) unless operation
    return render json: operation.snapshot if operation.status == "archived"

    result = broker.show(operation.sandbox_id, workspace: operation.workspace?)
    recovery = result["recover_from"]
    raise BrokerClient::Unconfirmed if recovery && recovery != operation.resume_from
    snapshot = operation.record_result!(result)
    snapshot["recover_from"] = recovery if recovery && snapshot["status"] == result["status"]
    raise BrokerClient::Unconfirmed if snapshot["status"] == "exited" && !snapshot.key?("exit_code")

    render json: snapshot
  end

  def suspend
    lifecycle("suspend")
  end

  def archive
    lifecycle("archive")
  end

  def cancel
    operation = find_sandbox
    return render_error("unknown_sandbox", 404) unless operation

    SandboxLifecycle.verify_cancel!(@launch_token, configuration, operation)
    result = broker.cancel(operation.sandbox_id, @launch_token)
    snapshot = operation.record_result!(result)
    raise BrokerClient::Unconfirmed unless BrokerClient::CANCEL_STATUSES.include?(snapshot["status"])
    operation.update_columns(identity_state: "closed", identity_closed_at: Time.current, updated_at: Time.current)

    render json: snapshot.slice("sandbox_id", "status")
  end

  def index
    records = operations.confirmed.order(:id).to_a
    SandboxOperation.reconcile_active!(records, broker: broker)
    render json: {sandboxes: records.map(&:snapshot)}
  end

  def workspaces
    after = request.query_parameters.fetch("after", "0")
    return render_error("invalid_request", 400) unless after.is_a?(String) && /\A[0-9]+\z/.match?(after)

    page = operations.confirmed.workspaces.where("id > ?", after.to_i).order(:id).limit(WORKSPACE_PAGE_SIZE + 1).to_a
    if page.size > WORKSPACE_PAGE_SIZE
      page.pop
      next_after = page.last.id
    end
    SandboxOperation.reconcile_active!(page, broker: broker)
    render json: {workspaces: page.map(&:sandbox_metadata), next_after: next_after}
  end

  private

  def lifecycle(action)
    operation = find_sandbox
    return render_error("unknown_sandbox", 404) unless operation

    SandboxLifecycle.verify!(
      @launch_token,
      configuration.operator_public_key,
      action: action,
      operation: operation,
      configuration: configuration
    )
    result = broker.lifecycle(action, operation.sandbox_id, @launch_token)
    snapshot = operation.record_result!(result)
    raise BrokerClient::Unconfirmed unless BrokerClient::LIFECYCLE_STATUSES.fetch(action).include?(snapshot["status"])
    operation.update_columns(identity_state: "closed", identity_closed_at: Time.current, updated_at: Time.current)

    render json: snapshot.slice("sandbox_id", "status")
  end

  def find_sandbox
    operations.confirmed.find_by(sandbox_id: request.path_parameters.fetch(:id))
  end

  def operations
    SandboxOperation.where(owner: @owner, broker_id: configuration.broker_id)
  end
end
