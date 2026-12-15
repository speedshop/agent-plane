# frozen_string_literal: true

require "json"

class AuthenticatorsController < ActionController::API
  MAX_BODY_BYTES = 16_384
  CREATE_KEYS = %w[credential_id operator_id label public_key_pem aaguid sign_count].freeze

  before_action :set_no_store
  before_action :authenticate_operator_or_dispatcher

  def index
    authenticators = HardwareAuthenticator.order(:id).to_a
    render json: {
      authenticators: authenticators.map(&:to_api_hash)
    }
  end

  def create
    payload = read_required_json
    return if performed?
    return refuse("invalid_request", 400) unless (payload.keys - CREATE_KEYS).empty?

    auth = HardwareAuthenticator.create!(
      credential_id: payload["credential_id"],
      operator_id: payload["operator_id"],
      label: payload["label"],
      public_key_pem: payload["public_key_pem"],
      aaguid: payload["aaguid"],
      sign_count: payload.key?("sign_count") ? payload["sign_count"] : 0
    )

    AuditLog.record!(
      event_type: "request",
      actor: auth.operator_id,
      capability: "authenticator",
      action: "enroll",
      outcome: "allowed",
      details: {
        credential_id: auth.credential_id,
        label: auth.label,
        algorithm: auth.key_algorithm,
        aaguid: auth.aaguid
      }.compact
    )

    render json: auth.to_api_hash, status: :created
  rescue ActiveRecord::RecordInvalid => e
    refuse("invalid_authenticator", 422, detail: e.message)
  end

  def revoke
    return refuse("invalid_request", 400) unless request.query_string.empty?

    credential_id = request.path_parameters.fetch(:credential_id)
    auth = HardwareAuthenticator.find_by(credential_id: credential_id)
    return refuse("unknown_authenticator", 404) unless auth

    auth.revoke!

    AuditLog.record!(
      event_type: "revoke",
      actor: auth.operator_id,
      capability: "authenticator",
      action: "revoke",
      outcome: "allowed",
      details: {credential_id: auth.credential_id}
    )

    render json: auth.to_api_hash
  end

  private

  def set_no_store
    response.headers["Cache-Control"] = "no-store"
    @settings = BrokerSettings.current
  end

  def bearer_token
    /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
  end

  def authenticate_operator_or_dispatcher
    candidate = bearer_token
    if candidate.present?
      if @settings.operator_token.present? && ActiveSupport::SecurityUtils.secure_compare(@settings.operator_token, candidate)
        return
      end
      if ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)
        return
      end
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

    data = JSON.parse(body, allow_duplicate_key: false, max_nesting: 8)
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
    body = {error: error}
    body[:detail] = detail if detail
    render json: body, status: status
  end
end
