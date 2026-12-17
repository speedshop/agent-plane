# frozen_string_literal: true

require "json"

class AuthenticatorsController < ApplicationController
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
end
