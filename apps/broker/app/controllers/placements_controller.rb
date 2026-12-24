class PlacementsController < ApplicationController
  MAX_BODY_BYTES = CompactJws::MAX_LAUNCH_BYTES + 128

  before_action :authenticate_dispatcher

  before_action :load_launch, except: :show

  rescue_from SurfacePlacementAuthorizer::NoMatch do
    refuse("no_qualifying_surface", 422)
  end

  rescue_from LaunchAuthorization::Invalid do
    refuse("launch_not_authorized", 403)
  end

  rescue_from TemplateCatalog::SupersededRevision do
    refuse("catalog_revision_superseded", 409)
  end

  rescue_from TemplateCatalog::PolicyViolation do |error|
    refuse(
      "policy_violation",
      422,
      detail: error.message,
      extra: {rule: error.rule, template: error.template, field: error.field}.compact
    )
  end

  rescue_from SandboxLaunch::CapacityExhausted do
    refuse("capacity_exhausted", 409)
  end

  rescue_from NomadDispatch::CapacityExhausted, ProvisionerClient::CapacityExhausted do
    refuse("capacity_exhausted", 503)
  end

  rescue_from SandboxLaunch::OperationConflict do
    refuse("operation_conflict", 409)
  end

  rescue_from ProvisionerClient::Unconfirmed do
    refuse("provisioner_unconfirmed", 502)
  end

  private

  def load_launch
    return refuse("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?

    body = request.body.read(MAX_BODY_BYTES + 1)
    return refuse("invalid_request", 400) if body.nil? || body.bytesize > MAX_BODY_BYTES
    payload = CompactJws.parse_json(body, allow_comments: action_name != "cancel")
    return refuse("invalid_request", 400) unless payload.is_a?(Hash) && payload.keys == ["launch"] && payload["launch"].is_a?(String)
    @launch = payload.fetch("launch")
  rescue JSON::ParserError
    refuse("invalid_request", 400)
  end

  def authenticated?(settings)
    secure_token_match?(settings.dispatcher_token, bearer_token)
  end

  def refuse(error, status, detail: nil, extra: {})
    Rails.logger.info("placement request refused error=#{error}")
    AuditLog.record!(
      event_type: "refusal",
      session_id: @audit_session_id,
      actor: "dispatcher",
      capability: controller_name,
      action: action_name,
      outcome: "refused",
      details: {error: error, detail: detail, status: status}.merge(extra).compact
    )
    body = {error: error}.merge(extra)
    body[:detail] = detail if detail
    render json: body, status: status
  end
end
