class ManagedSandboxesController < ActionController::API
  before_action :authenticate_provisioner

  def suspend
    sandbox = find_sandbox!
    return unless sandbox

    SandboxLifecycleService.suspend!(sandbox)
    render json: sandbox.to_api_hash, status: :ok
  rescue SandboxLifecycleService::InvalidState => e
    render json: {error: "invalid_state", message: e.message}, status: :conflict
  end

  def wake
    sandbox = find_sandbox!
    return unless sandbox

    SandboxLifecycleService.wake!(sandbox)
    render json: sandbox.to_api_hash, status: :ok
  rescue SandboxLifecycleService::InvalidState => e
    render json: {error: "invalid_state", message: e.message}, status: :conflict
  rescue SandboxLifecycleService::WorkspaceMissing => e
    render json: {error: "workspace_missing", message: e.message}, status: :gone
  end

  def archive
    sandbox = find_sandbox!
    return unless sandbox

    SandboxLifecycleService.archive!(sandbox)
    render json: sandbox.to_api_hash, status: :ok
  end

  def reap_idle
    threshold = parse_idle_threshold
    suspended_ids = SandboxLifecycleService.reap_idle!(idle_threshold_seconds: threshold)
    render json: {
      suspended_sandboxes: suspended_ids,
      count: suspended_ids.length
    }, status: :ok
  end

  private

  def find_sandbox!
    sandbox_id = request.path_parameters.fetch(:sandbox_id)
    sandbox = ManagedSandbox.find_by(sandbox_id: sandbox_id)
    unless sandbox
      render json: {error: "not_found", message: "Sandbox not found: #{sandbox_id}"}, status: :not_found
      return nil
    end
    sandbox
  end

  def parse_idle_threshold
    raw_body = request.raw_post.to_s
    if raw_body.present?
      parsed = JSON.parse(raw_body)
      if parsed.is_a?(Hash) && parsed["idle_threshold_seconds"].present?
        return parsed["idle_threshold_seconds"].to_i
      end
    end
    if params[:idle_threshold_seconds].present?
      return params[:idle_threshold_seconds].to_i
    end
    SandboxLifecycleService::DEFAULT_IDLE_THRESHOLD_SECONDS
  rescue JSON::ParserError
    SandboxLifecycleService::DEFAULT_IDLE_THRESHOLD_SECONDS
  end

  def authenticate_provisioner
    response.headers["Cache-Control"] = "no-store"
    provided = request.authorization.to_s

    authorized = expected_authorizations.any? do |expected|
      ActiveSupport::SecurityUtils.secure_compare(provided, expected)
    end
    return if authorized

    response.headers["WWW-Authenticate"] = "Bearer"
    render json: {error: "unauthorized"}, status: :unauthorized
  end

  def expected_authorizations
    tokens = []
    if ENV["PROVISIONER_TOKEN"].present?
      tokens << "Bearer #{ENV["PROVISIONER_TOKEN"]}"
    end
    if ENV["PROVISIONER_BROKER_TOKEN"].present?
      tokens << "Bearer #{ENV["PROVISIONER_BROKER_TOKEN"]}"
    end
    config = Rails.application.config.x.provisioner
    if config.respond_to?(:broker_authorization) && config.broker_authorization.present?
      tokens << config.broker_authorization
    end
    tokens.uniq
  end
end
