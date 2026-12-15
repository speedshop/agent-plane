# frozen_string_literal: true

require "json"

class AccessRequestsController < ActionController::API
  MAX_BODY_BYTES = 65_536
  CREATE_KEYS = %w[
    identity_type identity_id session_id project compartment capability tool_name
    arguments requested_scope grant_mode ttl_seconds expires_in_seconds
    explanation agent_explanation reason
  ].freeze
  DECIDE_KEYS = %w[
    decision assertion hardware_proof provider_signature request_id
    arguments_sha256 external_challenge_id operator_id authenticator_id credential_id
  ].freeze
  INDEX_QUERY_KEYS = %w[session_id status].freeze

  before_action :set_no_store
  before_action :authenticate_filer, only: %i[create]
  before_action :authenticate_reader, only: %i[index show]
  before_action :authenticate_decider, only: %i[decide]
  before_action :authenticate_dispatcher_or_operator, only: %i[expire]

  def index
    unknown_keys = request.query_parameters.keys - INDEX_QUERY_KEYS
    return refuse("invalid_request", 400) unless unknown_keys.empty?

    AccessRequestService.expire_pending!

    scope = AccessRequest.where(compartment: @settings.compartment).order(:id)
    if @session_token
      scope = scope.where(session_id: @session_token.session_id)
    elsif params[:session_id].present?
      scope = scope.where(session_id: params[:session_id])
    end
    scope = scope.where(status: params[:status]) if params[:status].present?

    render json: {
      access_requests: scope.map(&:to_api_hash)
    }
  end

  def show
    AccessRequestService.expire_pending!

    req = AccessRequest.find_by(request_id: request.path_parameters.fetch(:request_id))
    return refuse("unknown_access_request", 404) unless req
    if @session_token && req.session_id != @session_token.session_id
      return refuse("unknown_access_request", 404)
    end

    render json: req.to_api_hash
  end

  def create
    payload = read_required_json
    return if performed?
    return refuse("invalid_request", 400) unless (payload.keys - CREATE_KEYS).empty?

    if @session_token
      identity_type = @session_token.identity_type
      identity_id = @session_token.identity_id
      session_id = @session_token.session_id
      compartment = @session_token.compartment
    else
      identity_type = payload["identity_type"].presence || "session"
      identity_id = payload["identity_id"]
      session_id = payload["session_id"]
      compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    end

    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless @settings.authorized_compartment?(compartment)

    # Note: explanation / agent_explanation / reason are intentionally ignored and never stored or displayed as fact.
    req = AccessRequestService.file!(
      identity_type: identity_type,
      identity_id: identity_id,
      session_id: session_id,
      project: payload["project"],
      compartment: compartment,
      capability: payload["capability"],
      tool_name: payload["tool_name"],
      arguments: payload["arguments"] || {},
      requested_scope: payload["requested_scope"],
      grant_mode: payload["grant_mode"],
      ttl_seconds: payload["ttl_seconds"],
      expires_in_seconds: payload["expires_in_seconds"]
    )

    render json: req.to_api_hash, status: :created
  rescue AccessRequestService::Error, ApprovalProviders::Base::Error => e
    refuse(e.code, e.http_status, detail: e.message)
  end

  def decide
    payload = read_required_json
    return if performed?
    return refuse("invalid_request", 400) unless (payload.keys - DECIDE_KEYS).empty?

    result = AccessRequestService.decide!(
      request_id: request.path_parameters.fetch(:request_id),
      payload: payload
    )

    body = {
      access_request: result[:access_request].to_api_hash
    }
    body[:grant] = result[:grant].to_api_hash if result[:grant]
    render json: body, status: :ok
  rescue AccessRequestService::Error, ApprovalProviders::Base::Error, CapabilityGrantService::Error => e
    refuse(e.code, e.http_status, detail: e.message)
  end

  def expire
    expired_ids = AccessRequestService.expire_pending!
    render json: {expired_request_ids: expired_ids, count: expired_ids.size}
  end

  private

  def set_no_store
    response.headers["Cache-Control"] = "no-store"
    @settings = BrokerSettings.current
  end

  def bearer_token
    /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
  end

  def authenticate_filer
    candidate = bearer_token
    if candidate.nil?
      response.headers["WWW-Authenticate"] = "Bearer"
      return refuse("unauthorized", 401)
    end

    if candidate.start_with?(IdentityToken::TOKEN_PREFIX)
      begin
        token = IdentityTokenService.verify!(candidate, expected_audience: "broker")
      rescue IdentityTokenService::Error => e
        return refuse(e.code, e.http_status, detail: e.message)
      end

      if token.identity_type == "sandbox"
        return refuse("sandbox_cannot_request", 403, detail: "sandbox identities cannot file access requests")
      end
      if token.dual_principal? || token.identity_type != "session"
        return refuse("gateway_cannot_file_access_request", 403, detail: "only a session identity may file an access request")
      end

      @session_token = token
      return
    end

    if candidate.start_with?(ServiceIdentity::TOKEN_PREFIX) ||
        (@settings.gateway_token && ActiveSupport::SecurityUtils.secure_compare(@settings.gateway_token, candidate))
      return refuse("gateway_cannot_file_access_request", 403, detail: "gateways cannot file or decide access requests")
    end

    if ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)
      return
    end

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def authenticate_reader
    candidate = bearer_token
    if candidate.nil?
      response.headers["WWW-Authenticate"] = "Bearer"
      return refuse("unauthorized", 401)
    end

    return if valid_operator_token?(candidate)
    return if ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)

    if candidate.start_with?(IdentityToken::TOKEN_PREFIX)
      begin
        token = IdentityTokenService.verify!(candidate, expected_audience: "broker")
        if token.identity_type == "session" && !token.dual_principal?
          @session_token = token
          return
        end
      rescue IdentityTokenService::Error
        # fall through to 401
      end
    end

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def authenticate_decider
    candidate = bearer_token
    if candidate.present?
      if candidate.start_with?(IdentityToken::TOKEN_PREFIX) ||
          candidate.start_with?(ServiceIdentity::TOKEN_PREFIX) ||
          (@settings.gateway_token && ActiveSupport::SecurityUtils.secure_compare(@settings.gateway_token, candidate))
        return refuse("caller_cannot_decide_approval", 403, detail: "sessions and gateways cannot decide access requests")
      end
      if ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)
        return refuse("dispatcher_cannot_decide_approval", 403, detail: "the dispatcher cannot decide access requests")
      end
    end
    # Approval decisions are authenticated cryptographically by the configured ApprovalProvider
    # (WebAuthn hardware authenticator assertion or signed external provider callback + hardware proof).
  end

  def authenticate_dispatcher_or_operator
    candidate = bearer_token
    return if valid_operator_token?(candidate)
    return if candidate && ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def valid_operator_token?(candidate)
    return false unless candidate.is_a?(String) && !candidate.empty?
    return false unless @settings.operator_token.present?

    ActiveSupport::SecurityUtils.secure_compare(@settings.operator_token, candidate)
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

  def refuse(error, status, detail: nil)
    Rails.logger.info("access_requests refused action=#{action_name} error=#{error}")
    body = {error: error}
    body[:detail] = detail if detail
    render json: body, status: status
  end
end
