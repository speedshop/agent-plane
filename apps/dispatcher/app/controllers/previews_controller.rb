class PreviewsController < OperatorController
  REQUEST = %w[aud audience compartment exp iat jti lease_seconds policy_revision port project repository session_id sub].freeze
  REVOKE = %w[aud compartment exp iat policy_revision project repository session_id sub].freeze
  BROKER_PREVIEW_LIMIT = 8

  before_action :load_launch_token, only: %i[create revoke]

  rescue_from BrokerClient::Unconfirmed do
    render_error("broker_unconfirmed", 502)
  end

  rescue_from PreviewOperation::Conflict do
    render_error("operation_conflict", 409)
  end

  def index
    return render_error("invalid_request", 400) unless request.query_string.empty?

    session_id, sandbox_id = request.path_parameters.values_at(:session_id, :sandbox_id)
    workspace = running_workspace(session_id, sandbox_id)
    return render_error("unknown_sandbox", 404) unless workspace

    receipts = PreviewOperation.where(sandbox_operation: workspace, revoked_at: nil).where("expires_at > ?", Time.now.to_i)
      .order(:preview_id).limit(BROKER_PREVIEW_LIMIT + 1).pluck(:preview_id, :port, :expires_at)
    return render_error("broker_unconfirmed", 502) if receipts.size > BROKER_PREVIEW_LIMIT

    previews = receipts.map { |preview_id, port, expires_at| {preview_id: preview_id, port: port, expires_at: expires_at} }
    render json: {session_id: session_id, sandbox_id: sandbox_id, previews: previews}
  end

  def create
    claims = OperatorJws.verify_session!(@launch_token, configuration, "ap-preview-request+jwt", REQUEST, 60)
    port, duration = claims.values_at("port", "lease_seconds")
    unless OperatorJws.id?(claims["sub"]) && OperatorJws.id?(claims["jti"]) && port.is_a?(Integer) && port.between?(1024, 65535) &&
        duration.is_a?(Integer) && duration.between?(1, 3600) && claims["audience"] == "operator"
      raise OperatorJws::Invalid
    end
    workspace = running_workspace(claims["session_id"], claims["sub"])
    raise OperatorJws::Invalid unless workspace
    operation = PreviewOperation.reserve!(workspace, claims, @launch_token)
    render json: operation.confirm!(broker.preview(@launch_token), duration, claims.fetch("exp"))
  end

  def revoke
    claims = OperatorJws.verify_session!(@launch_token, configuration, "ap-preview-revoke+jwt", REVOKE, 60)
    now = Time.now.to_i
    raise OperatorJws::Invalid unless claims["iat"] <= now && now < claims["exp"]
    id = request.path_parameters.fetch(:id)
    raise OperatorJws::Invalid unless id == claims["sub"]
    operation = PreviewOperation.find_by(preview_id: id, sandbox_operation: workspaces(claims["session_id"]))
    raise OperatorJws::Invalid unless operation
    render json: operation.confirm_revoked!(broker.preview(@launch_token, revoke_id: id))
  end

  private

  def running_workspace(session_id, sandbox_id)
    workspaces(session_id).find_by(sandbox_id: sandbox_id, status: "running")
  end

  def workspaces(session_id)
    scope = SandboxOperation.confirmed.where(owner: @owner, broker_id: configuration.broker_id, session_id: session_id)
    if configuration.catalog
      scope.where(policy_revision: configuration.catalog.accepted_revisions)
    else
      scope.where(configuration.launch_bindings.except("aud"))
    end
  end
end
