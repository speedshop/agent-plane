require "json"

class GrantsController < ActionController::API
  MAX_BODY_BYTES = 32_768
  CREATE_KEYS = %w[
    identity_type identity_id session_id compartment capability scope source
    expires_at ttl_seconds template_sandbox_grants
  ].freeze
  SANDBOX_ISSUE_KEYS = %w[
    sandbox_id session_id compartment template_sandbox_grants requested_grants
    expires_at ttl_seconds
  ].freeze
  AUTHORIZE_KEYS = %w[identity_type identity_id session_id compartment capability target].freeze
  TRANSFER_KEYS = %w[identity_type from_identity_id to_identity_id session_id compartment].freeze
  REPLACE_SANDBOX_KEYS = %w[to_sandbox_id to_identity_id session_id compartment].freeze
  INDEX_QUERY_KEYS = %w[identity_type identity_id session_id capability active_only].freeze

  before_action :set_no_store
  before_action :authenticate_dispatcher, only: %i[index create issue_sandbox transfer replace_sandbox]
  before_action :authenticate_dispatcher_or_service, only: %i[authorize]

  def index
    unknown_keys = request.query_parameters.keys - INDEX_QUERY_KEYS
    return refuse("invalid_request", 400) unless unknown_keys.empty?

    scope = CapabilityGrant.where(compartment: @settings.compartment).order(:id)
    scope = scope.where(identity_type: params[:identity_type]) if params[:identity_type].present?
    scope = scope.where(identity_id: params[:identity_id]) if params[:identity_id].present?
    scope = scope.where(session_id: params[:session_id]) if params[:session_id].present?
    scope = scope.where(capability: params[:capability]) if params[:capability].present?
    scope = scope.active if params[:active_only] == "true"

    render json: {
      grants: scope.map(&:to_api_hash)
    }
  end

  def create
    payload = read_required_json
    return if performed?
    return refuse("invalid_request", 400) unless (payload.keys - CREATE_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless compartment == @settings.compartment

    grant = CapabilityGrantService.issue!(
      identity_type: payload["identity_type"],
      identity_id: payload["identity_id"],
      session_id: payload["session_id"],
      compartment: compartment,
      capability: payload["capability"],
      scope: payload["scope"],
      source: payload["source"],
      expires_at: payload["expires_at"],
      ttl_seconds: payload["ttl_seconds"],
      template_sandbox_grants: payload["template_sandbox_grants"]
    )

    render json: grant.to_api_hash, status: :created
  rescue CapabilityGrantService::Error => e
    refuse(e.code, e.http_status, detail: e.message, reason: e.reason)
  end

  def issue_sandbox
    payload = read_required_json
    return if performed?
    return refuse("invalid_request", 400) unless (payload.keys - SANDBOX_ISSUE_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless compartment == @settings.compartment

    grants = CapabilityGrantService.issue_sandbox_grants!(
      sandbox_id: payload["sandbox_id"],
      session_id: payload["session_id"],
      compartment: compartment,
      template_sandbox_grants: payload["template_sandbox_grants"],
      requested_grants: payload["requested_grants"],
      expires_at: payload["expires_at"],
      ttl_seconds: payload["ttl_seconds"]
    )

    render json: {
      sandbox_id: payload["sandbox_id"],
      session_id: payload["session_id"].presence,
      standalone: payload["session_id"].blank?,
      compartment: compartment,
      grants: grants.map(&:to_api_hash)
    }, status: :created
  rescue CapabilityGrantService::Error => e
    refuse(e.code, e.http_status, detail: e.message, reason: e.reason)
  end

  def authorize
    payload = read_required_json
    return if performed?
    return refuse("invalid_request", 400) unless (payload.keys - AUTHORIZE_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless compartment == @settings.compartment

    result = CapabilityGrantService.authorize!(
      identity_type: payload["identity_type"],
      identity_id: payload["identity_id"],
      session_id: payload["session_id"],
      compartment: compartment,
      capability: payload["capability"],
      target: payload["target"]
    )

    render json: {
      authorized: true,
      grant: result[:grant].to_api_hash
    }
  rescue CapabilityGrantService::Error => e
    refuse(e.code, e.http_status, detail: e.message, reason: e.reason)
  end

  def transfer
    payload = read_required_json
    return if performed?
    return refuse("invalid_request", 400) unless (payload.keys - TRANSFER_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless compartment == @settings.compartment

    result = CapabilityGrantService.transfer!(
      identity_type: payload["identity_type"],
      from_identity_id: payload["from_identity_id"],
      to_identity_id: payload["to_identity_id"],
      session_id: payload["session_id"],
      compartment: compartment
    )

    render json: {
      identity_type: result[:identity_type],
      from_identity_id: result[:from_identity_id],
      to_identity_id: result[:to_identity_id],
      transferred_count: result[:transferred_count],
      transferred_grants: result[:transferred_grants].map(&:to_api_hash),
      revoked_identity_tokens: result[:revoked_identity_tokens],
      revoked_stand_ins: result[:revoked_stand_ins]
    }
  rescue CapabilityGrantService::Error => e
    refuse(e.code, e.http_status, detail: e.message, reason: e.reason)
  end

  def replace_sandbox
    payload = read_required_json
    return if performed?
    return refuse("invalid_request", 400) unless (payload.keys - REPLACE_SANDBOX_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless compartment == @settings.compartment

    from_sandbox_id = request.path_parameters.fetch(:sandbox_id)
    to_sandbox_id = payload["to_sandbox_id"].presence || payload["to_identity_id"].presence

    result = CapabilityGrantService.transfer!(
      identity_type: "sandbox",
      from_identity_id: from_sandbox_id,
      to_identity_id: to_sandbox_id,
      session_id: payload["session_id"],
      compartment: compartment
    )

    render json: {
      status: "replaced",
      identity_type: "sandbox",
      from_sandbox_id: from_sandbox_id,
      to_sandbox_id: to_sandbox_id,
      transferred_count: result[:transferred_count],
      transferred_grants: result[:transferred_grants].map(&:to_api_hash),
      revoked_identity_tokens: result[:revoked_identity_tokens],
      revoked_stand_ins: result[:revoked_stand_ins]
    }
  rescue CapabilityGrantService::Error => e
    refuse(e.code, e.http_status, detail: e.message, reason: e.reason)
  end

  private

  def set_no_store
    response.headers["Cache-Control"] = "no-store"
    @settings = BrokerSettings.current
  end

  def bearer_token
    /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
  end

  def authenticate_dispatcher
    candidate = bearer_token
    return if candidate && ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def authenticate_dispatcher_or_service
    candidate = bearer_token
    if candidate && ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)
      return
    end
    if candidate&.start_with?(ServiceIdentity::TOKEN_PREFIX)
      svc = ServiceIdentity.authenticate(candidate)
      return if svc&.active?
    end

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def read_required_json
    unless request.media_type == "application/json" && request.query_string.empty?
      refuse("invalid_request", 400)
      return {}
    end

    body = request.body.read(MAX_BODY_BYTES + 1)
    if body.nil? || body.bytesize > MAX_BODY_BYTES || body.strip.empty?
      refuse("invalid_request", 400)
      return {}
    end

    data = JSON.parse(body, allow_duplicate_key: false, max_nesting: 16)
    unless data.is_a?(Hash)
      refuse("invalid_request", 400)
      return {}
    end
    data
  rescue JSON::ParserError
    refuse("invalid_request", 400)
    {}
  end

  def refuse(error, status, detail: nil, reason: nil)
    Rails.logger.info("grants request refused action=#{action_name} error=#{error}")
    body = {error: error}
    body[:reason] = reason if reason
    body[:detail] = detail if detail
    render json: body, status: status
  end
end
