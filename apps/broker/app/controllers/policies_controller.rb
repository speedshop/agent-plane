class PoliciesController < ApplicationController
  MAX_BODY_BYTES = 65_536
  VALIDATE_SCOPE_KEYS = %w[capability scope action_scope resource_scope credential_name underlying_credential delivery].freeze

  before_action :authenticate_dispatcher

  def validate_scope
    payload = read_json
    return unless payload

    return refuse("invalid_request", 400) unless (payload.keys - VALIDATE_SCOPE_KEYS).empty?
    return refuse("invalid_request", 400) unless payload["capability"].is_a?(String) && payload["scope"].is_a?(Hash)

    credential = payload["underlying_credential"]
    if credential.nil? && payload["credential_name"].is_a?(String) && !payload["credential_name"].empty?
      credential = RegisteredCredential.active.find_by(name: payload["credential_name"])
      return refuse("unknown_credential", 404) unless credential
    end

    normalized = NativeScopeValidator.validate!(
      capability: payload["capability"],
      scope: payload["scope"],
      action_scope: payload["action_scope"],
      resource_scope: payload["resource_scope"],
      underlying_credential: credential,
      delivery: payload["delivery"] || "stand_in"
    )

    render json: {
      valid: true,
      capability: payload["capability"],
      normalized_scope: normalized
    }
  rescue NativeScopeValidator::Error => e
    refuse(e.error_code, 422, detail: e.message)
  end

  private

  def refuse(error, status, detail: nil, session_id: nil)
    Rails.logger.info("policy request refused error=#{error}")
    AuditLog.record!(
      event_type: "refusal",
      session_id: session_id,
      actor: "dispatcher",
      capability: "policy",
      action: action_name,
      outcome: "refused",
      details: {error: error, detail: detail}.compact
    )
    super(error, status, detail: detail)
  end
end
