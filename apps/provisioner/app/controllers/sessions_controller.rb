class SessionsController < ActionController::API
  before_action :authenticate_provisioner

  def revoke
    session_id = request.path_parameters.fetch(:session_id)
    cancelled = SandboxMcpService.revoke_session!(session_id)
    render json: {
      session_id: session_id,
      cancelled_sandboxes: cancelled,
      scratch_git_cleaned: true
    }, status: :ok
  end

  private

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
