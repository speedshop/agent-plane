class SessionsController < ActionController::API
  before_action :set_no_store
  before_action :authenticate_dispatcher

  def usage
    return refuse("invalid_request", 400) unless request.query_string.empty?

    session_id = request.path_parameters.fetch(:session_id)
    lease = HarnessLease.where(session_id: session_id).order(:id).last
    usage_record = SessionUsage.find_by(session_id: session_id)
    return refuse("unknown_session", 404) unless lease || usage_record

    record = usage_record || SessionUsage.for_session(session_id)
    effective_token_budget = [lease&.token_budget, @settings.token_budget].compact.min
    effective_spend_budget = [lease&.spend_budget_usd_micros, @settings.spend_budget_usd_micros].compact.min
    limits = {
      "request_limit" => lease&.request_limit || @settings.request_limit,
      "token_budget" => effective_token_budget,
      "spend_budget_usd_micros" => effective_spend_budget,
      "spend_budget_usd" => effective_spend_budget ? (effective_spend_budget / 1_000_000.0).round(6) : nil
    }.compact

    render json: record.as_api_json(limits: limits)
  end

  def revoke
    return refuse("invalid_request", 400) unless request.query_string.empty?

    session_id = request.path_parameters.fetch(:session_id)
    result = SessionIdentityRevocation.revoke!(
      session_id: session_id,
      settings: @settings,
      compartment: @settings.compartment,
      stop_harnesses: true,
      notify_provisioner: true
    )

    render json: {
      session_id: session_id,
      compartment: @settings.compartment,
      status: "revoked",
      revoked_mcp_tokens: result[:revoked_mcp_tokens],
      revoked_stand_ins: result[:revoked_stand_ins],
      cancelled_sandbox_ids: result[:cancelled_sandbox_ids],
      stopped_harness_ids: result[:stopped_harness_ids]
    }
  end

  private

  def set_no_store
    response.headers["Cache-Control"] = "no-store"
    @settings = BrokerSettings.current
  end

  def authenticate_dispatcher
    candidate = /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
    return if candidate && ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def refuse(error, status)
    Rails.logger.info("session request refused error=#{error}")
    render json: {error: error}, status: status
  end
end
