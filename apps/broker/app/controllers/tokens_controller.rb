require "json"

class TokensController < ActionController::API
  MAX_BODY_BYTES = 32_768
  CREATE_KEYS = %w[identity_type identity_id session_id audience ttl_seconds compartment].freeze
  VERIFY_KEYS = %w[token expected_audience].freeze
  RENEW_KEYS = %w[token ttl_seconds].freeze
  EXCHANGE_KEYS = %w[session_token target_audience ttl_seconds].freeze
  CREATE_SERVICE_KEYS = %w[service_id service_kind allowed_audiences compartment].freeze

  before_action :set_no_store
  before_action :authenticate_dispatcher, only: %i[create close_identity create_service revoke_service]
  before_action :authenticate_dispatcher_or_service, only: %i[verify]

  def create
    payload = read_required_json
    return if performed?
    return refuse("invalid_request", 400) unless (payload.keys - CREATE_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless compartment == @settings.compartment

    token_record, raw_token = IdentityTokenService.issue!(
      identity_type: payload["identity_type"],
      identity_id: payload["identity_id"],
      session_id: payload["session_id"],
      audience: payload["audience"],
      ttl_seconds: payload["ttl_seconds"],
      compartment: compartment
    )

    render json: token_record.to_api_hash.merge("token" => raw_token), status: :created
  rescue IdentityTokenService::Error => e
    refuse(e.code, e.http_status, detail: e.message)
  end

  def verify
    payload = read_required_json
    return if performed?
    return refuse("invalid_request", 400) unless (payload.keys - VERIFY_KEYS).empty?

    token = IdentityTokenService.verify!(
      payload["token"],
      expected_audience: payload["expected_audience"]
    )

    render json: {
      valid: true,
      token: token.to_api_hash
    }
  rescue IdentityTokenService::Error => e
    refuse(e.code, e.http_status, detail: e.message)
  end

  def renew
    payload = read_optional_json
    return if performed?
    return refuse("invalid_request", 400) unless (payload.keys - RENEW_KEYS).empty?

    raw_token = bearer_token || payload["token"]
    unless raw_token.is_a?(String) && !raw_token.empty?
      response.headers["WWW-Authenticate"] = "Bearer"
      return refuse("unauthorized", 401)
    end

    new_record, raw_new_token = IdentityTokenService.renew!(
      raw_token,
      ttl_seconds: payload["ttl_seconds"]
    )

    render json: new_record.to_api_hash.merge("token" => raw_new_token)
  rescue IdentityTokenService::Error => e
    response.headers["WWW-Authenticate"] = "Bearer" if e.http_status == 401
    refuse(e.code, e.http_status, detail: e.message)
  end

  def exchange
    gateway_token = bearer_token
    unless gateway_token.is_a?(String) && !gateway_token.empty?
      response.headers["WWW-Authenticate"] = "Bearer"
      return refuse("unauthorized", 401)
    end

    payload = read_required_json
    return if performed?
    return refuse("invalid_request", 400) unless (payload.keys - EXCHANGE_KEYS).empty?

    target_audience = payload["target_audience"].presence || "broker"
    exchanged_record, raw_exchanged_token = IdentityTokenService.exchange!(
      gateway_token: gateway_token,
      session_token: payload["session_token"],
      target_audience: target_audience,
      ttl_seconds: payload["ttl_seconds"]
    )

    render json: exchanged_record.to_api_hash.merge("token" => raw_exchanged_token), status: :created
  rescue IdentityTokenService::Error => e
    response.headers["WWW-Authenticate"] = "Bearer" if e.http_status == 401
    refuse(e.code, e.http_status, detail: e.message)
  end

  def close_identity
    return refuse("invalid_request", 400) unless request.query_string.empty?

    identity_type = request.path_parameters.fetch(:identity_type)
    identity_id = request.path_parameters.fetch(:identity_id)

    result = IdentityTokenService.close_identity!(
      identity_type: identity_type,
      identity_id: identity_id,
      compartment: @settings.compartment,
      settings: @settings
    )

    render json: result
  rescue IdentityTokenService::Error => e
    refuse(e.code, e.http_status, detail: e.message)
  end

  def create_service
    payload = read_required_json
    return if performed?
    return refuse("invalid_request", 400) unless (payload.keys - CREATE_SERVICE_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless compartment == @settings.compartment

    service, raw_token = ServiceIdentity.register!(
      service_id: payload["service_id"],
      service_kind: payload["service_kind"],
      compartment: compartment,
      allowed_audiences: payload["allowed_audiences"]
    )

    AuditLog.record!(
      event_type: "request",
      actor: "dispatcher",
      capability: "identity",
      action: "create_service",
      outcome: "allowed",
      details: {
        service_id: service.service_id,
        service_kind: service.service_kind,
        allowed_audiences: service.allowed_audiences,
        compartment: service.compartment
      }
    )

    render json: service.to_api_hash.merge("token" => raw_token), status: :created
  rescue ActiveRecord::RecordInvalid => e
    refuse("invalid_service_identity", 422, detail: e.message)
  rescue ActiveRecord::RecordNotUnique
    refuse("service_already_exists", 409)
  end

  def revoke_service
    return refuse("invalid_request", 400) unless request.query_string.empty?

    service_id = request.path_parameters.fetch(:service_id)
    service = ServiceIdentity.find_by(service_id: service_id)
    return refuse("unknown_service", 404) unless service

    result = IdentityTokenService.close_identity!(
      identity_type: "gateway",
      identity_id: service_id,
      compartment: @settings.compartment,
      settings: @settings
    )

    render json: result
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

  def read_optional_json
    unless request.query_string.empty?
      refuse("invalid_request", 400)
      return {}
    end

    body = request.body.read(MAX_BODY_BYTES + 1)
    return {} if body.nil? || body.strip.empty?

    if body.bytesize > MAX_BODY_BYTES || request.media_type != "application/json"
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

  def refuse(error, status, detail: nil)
    Rails.logger.info("tokens request refused action=#{action_name} error=#{error}")
    AuditLog.record!(
      event_type: "refusal",
      actor: "broker",
      capability: "identity",
      action: action_name,
      outcome: "refused",
      details: {error: error, detail: detail, status: status}.compact
    )
    body = {error: error}
    body[:detail] = detail if detail
    render json: body, status: status
  end
end
