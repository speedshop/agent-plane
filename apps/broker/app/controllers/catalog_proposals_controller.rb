require "json"

class CatalogProposalsController < ActionController::API
  MAX_BODY_BYTES = 131_072
  CREATE_KEYS = %w[session_id compartment project template target_kind changes reason].freeze

  before_action :set_no_store
  before_action :authenticate_dispatcher, only: %i[index approve reject]
  before_action :authenticate_dispatcher_or_session, only: %i[create]

  def index
    status_filter = nil
    if request.query_string.present?
      params_hash = Rack::Utils.parse_nested_query(request.query_string)
      return refuse("invalid_request", 400) unless (params_hash.keys - ["status"]).empty?
      if params_hash.key?("status")
        status_filter = params_hash["status"]
        unless status_filter.is_a?(String) && CatalogProposal::STATUSES.include?(status_filter)
          return refuse("invalid_request", 400)
        end
      end
    end

    scope = CatalogProposal.recent_first
    scope = scope.with_status(status_filter) if status_filter
    render json: {proposals: scope.map(&:to_api_hash)}
  end

  def create
    payload = read_json
    return unless payload

    return refuse("invalid_request", 400) unless (payload.keys - CREATE_KEYS).empty?

    if @session_grant
      session_id = @session_grant["session_id"]
      compartment = @session_grant["compartment"]
      project = @session_grant["project"]
      template = @session_grant["template"]

      if payload.key?("session_id") && payload["session_id"] != session_id
        return refuse("forbidden", 403)
      end
      if payload.key?("compartment") && payload["compartment"] != compartment
        return refuse("forbidden", 403)
      end
      if payload.key?("project") && payload["project"] != project
        return refuse("forbidden", 403)
      end
      if payload.key?("template") && payload["template"] != template
        return refuse("forbidden", 403)
      end
    else
      session_id = payload["session_id"]
      compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
      project = payload["project"]
      template = payload["template"]
    end

    proposal = CatalogProposalService.propose!(
      session_id: session_id,
      compartment: compartment,
      project: project,
      template: template,
      target_kind: payload["target_kind"],
      changes: payload["changes"],
      reason: payload["reason"],
      settings: @settings
    )

    Rails.logger.info(
      "catalog proposal created proposal_id=#{proposal.proposal_id} session_id=#{proposal.session_id} target=#{proposal.target_path}"
    )
    AuditLog.record!(
      event_type: "access_request",
      session_id: proposal.session_id,
      actor: @session_grant ? "session" : "dispatcher",
      capability: "catalog_proposal",
      action: "propose",
      outcome: "recorded",
      details: {
        proposal_id: proposal.proposal_id,
        target_kind: proposal.target_kind,
        target_path: proposal.target_path,
        compartment: proposal.compartment,
        project: proposal.project
      }
    )
    render json: proposal.to_api_hash, status: :created
  rescue CatalogProposalService::Forbidden => e
    refuse("forbidden", 403, detail: e.message)
  rescue CatalogProposalService::PolicyViolation => e
    refuse("policy_violation", 422, detail: e.message, extra: {rule: e.rule, template: e.template, field: e.field}.compact)
  rescue CatalogProposalService::InvalidProposal => e
    refuse("invalid_proposal", 422, detail: e.message)
  rescue ActiveRecord::RecordInvalid => e
    refuse("invalid_proposal", 422, detail: e.message)
  end

  def approve
    return refuse("invalid_request", 400) unless request.query_string.empty?

    proposal_id = request.path_parameters.fetch(:proposal_id)
    proposal = CatalogProposalService.approve!(proposal_id: proposal_id, settings: @settings)

    Rails.logger.info(
      "catalog proposal approved proposal_id=#{proposal.proposal_id} commit_sha=#{proposal.commit_sha} snapshot_rebuild_queued=#{proposal.snapshot_rebuild_queued}"
    )
    AuditLog.record!(
      event_type: "approval",
      session_id: proposal.session_id,
      actor: "dispatcher",
      capability: "catalog_proposal",
      action: "approve",
      outcome: "approved",
      details: {
        proposal_id: proposal.proposal_id,
        commit_sha: proposal.commit_sha,
        target_path: proposal.target_path
      }
    )
    render json: proposal.to_api_hash.merge("policy_revision" => @settings.policy_revision), status: :ok
  rescue CatalogProposalService::NotFound => e
    refuse("not_found", 404, detail: e.message)
  rescue CatalogProposalService::Conflict => e
    refuse("conflict", 409, detail: e.message)
  rescue CatalogProposalService::Forbidden => e
    refuse("forbidden", 403, detail: e.message)
  rescue CatalogProposalService::PolicyViolation => e
    refuse("policy_violation", 422, detail: e.message, extra: {rule: e.rule, template: e.template, field: e.field}.compact)
  rescue CatalogProposalService::InvalidProposal, TemplateCatalog::Error => e
    refuse("invalid_proposal", 422, detail: e.message)
  end

  def reject
    return refuse("invalid_request", 400) unless request.query_string.empty?

    proposal_id = request.path_parameters.fetch(:proposal_id)
    proposal = CatalogProposalService.reject!(proposal_id: proposal_id, settings: @settings)

    Rails.logger.info("catalog proposal rejected proposal_id=#{proposal.proposal_id}")
    AuditLog.record!(
      event_type: "decision",
      session_id: proposal.session_id,
      actor: "dispatcher",
      capability: "catalog_proposal",
      action: "reject",
      outcome: "rejected",
      details: {proposal_id: proposal.proposal_id, target_path: proposal.target_path}
    )
    render json: proposal.to_api_hash, status: :ok
  rescue CatalogProposalService::NotFound => e
    refuse("not_found", 404, detail: e.message)
  rescue CatalogProposalService::Conflict => e
    refuse("conflict", 409, detail: e.message)
  end

  private

  def set_no_store
    response.headers["Cache-Control"] = "no-store"
    @settings = BrokerSettings.current
  end

  def authenticate_dispatcher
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

  def authenticate_dispatcher_or_session
    candidate = bearer_token
    if candidate && ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)
      return
    end

    if candidate
      mcp_token = McpToken.authenticate(candidate)
      if mcp_token && mcp_token.active? && mcp_token.toolkit == McpToken::CATALOG_TOOLKIT && @settings.authorized_compartment?(mcp_token.compartment)
        meta = mcp_token.metadata
        @session_grant = {
          "session_id" => mcp_token.session_id,
          "compartment" => meta["compartment"].presence || mcp_token.compartment,
          "project" => meta["project"].presence || @settings.project,
          "template" => meta["template"].presence
        }
        return
      end

      cap = SandboxCapabilityToken.verify(candidate)
      if cap && cap["session_id"].is_a?(String)
        @session_grant = cap
        return
      end
    end

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def bearer_token
    /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
  end

  def read_json
    unless request.media_type == "application/json" && request.query_string.empty?
      refuse("invalid_request", 400)
      return nil
    end

    body = request.body.read(MAX_BODY_BYTES + 1)
    if body.nil? || body.bytesize > MAX_BODY_BYTES
      refuse("invalid_request", 400)
      return nil
    end

    data = JSON.parse(body, allow_duplicate_key: false, max_nesting: 16)
    unless data.is_a?(Hash)
      refuse("invalid_request", 400)
      return nil
    end
    data
  rescue JSON::ParserError
    refuse("invalid_request", 400)
    nil
  end

  def refuse(error, status, detail: nil, extra: {})
    AuditLog.record!(
      event_type: "refusal",
      session_id: @session_grant&.fetch("session_id", nil),
      actor: @session_grant ? "session" : "dispatcher",
      capability: "catalog_proposal",
      action: action_name,
      outcome: "refused",
      details: {error: error, detail: detail, status: status}.merge(extra).compact
    )
    body = {error: error}.merge(extra)
    body[:detail] = detail if detail
    render json: body, status: status
  end
end
