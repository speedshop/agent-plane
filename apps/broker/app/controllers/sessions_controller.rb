require "json"

class SessionsController < ApplicationController
  MAX_BODY_BYTES = 32_768
  MAX_SCRATCH_BUNDLE_BYTES = 32 * 1024 * 1024
  WAKE_OR_REPLACE_KEYS = %w[sandbox_grants].freeze
  REPLACE_KEYS = %w[sandbox_grants from_identity_id to_identity_id].freeze
  SPEND_APPROVAL_KEYS = %w[approval_id metadata].freeze
  RESERVATION_KEYS = %w[reservations].freeze

  before_action :set_no_store
  before_action :authenticate_dispatcher

  def usage
    return refuse("invalid_request", 400) unless request.query_string.empty?

    session_id = request.path_parameters.fetch(:session_id)
    lease = HarnessLease.where(session_id: session_id).order(:id).last
    usage_record = SessionUsage.find_by(session_id: session_id)
    return refuse("unknown_session", 404, session_id: session_id) unless lease || usage_record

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

  def inference_calls
    query_keys = request.query_parameters.keys
    return refuse("invalid_request", 400) unless (query_keys - ["after_number"]).empty?

    after_number = 0
    if request.query_parameters.key?("after_number")
      raw_after = request.query_parameters["after_number"].to_s
      return refuse("invalid_request", 400) unless /\A\d{1,9}\z/.match?(raw_after)
      after_number = raw_after.to_i
    end

    session_id = request.path_parameters.fetch(:session_id)
    lease = HarnessLease.where(session_id: session_id).order(:id).last
    usage_record = SessionUsage.find_by(session_id: session_id)
    has_calls = InferenceCall.where(session_id: session_id).exists?
    return refuse("unknown_session", 404, session_id: session_id) unless lease || usage_record || has_calls

    calls = InferenceCall.where(session_id: session_id)
      .where("number > ?", after_number)
      .where.not(finished_at: nil)
      .order(:number)
      .filter_map do |call|
        in_tok = call.input_tokens.to_i
        out_tok = call.output_tokens.to_i
        cache_tok = call.cache_read_tokens.to_i
        cache_create_tok = call.cache_creation_tokens.to_i
        next if in_tok <= 0 && out_tok <= 0 && cache_tok <= 0 && cache_create_tok <= 0 && call.cost_usd_micros.to_i <= 0

        {
          "number" => call.number,
          "route" => call.route,
          "model_id" => call.model_id,
          "input_tokens" => in_tok,
          "output_tokens" => out_tok,
          "cache_read_tokens" => cache_tok,
          "cache_creation_tokens" => cache_create_tok,
          "input_includes_cache_read" => call.route != "messages",
          "cost_usd_micros" => call.cost_usd_micros.to_i,
          "outcome" => call.outcome,
          "finished_at" => call.finished_at&.utc&.iso8601(3)
        }
      end

    render json: {"session_id" => session_id, "calls" => calls}
  end

  def policy
    return refuse("invalid_request", 400) unless request.query_string.empty?

    session_id = request.path_parameters.fetch(:session_id)
    pinned = PinnedSessionPolicy.find_by(session_id: session_id)
    return refuse("unknown_session", 404, session_id: session_id) unless pinned

    render json: pinned.to_api_hash
  end

  def wake
    return refuse("invalid_request", 400) unless request.query_string.empty?

    session_id = request.path_parameters.fetch(:session_id)
    pinned = PinnedSessionPolicy.find_by(session_id: session_id)
    return refuse("unknown_session", 404, session_id: session_id) unless pinned

    payload = read_optional_json
    return if performed?
    return refuse("invalid_request", 400, session_id: session_id) unless (payload.keys - WAKE_OR_REPLACE_KEYS).empty?

    assigned_sandbox_grants = pinned.narrow_sandbox_grants(payload["sandbox_grants"])

    AuditLog.record!(
      event_type: "request",
      session_id: session_id,
      actor: "dispatcher",
      capability: "session",
      action: "wake",
      outcome: "allowed",
      details: {
        policy_revision: pinned.policy_revision,
        template_name: pinned.template_name,
        spent_approvals_count: pinned.spent_approvals.size,
        reservations: pinned.reservations
      }
    )

    render json: {
      session_id: session_id,
      status: "awake",
      policy_revision: pinned.policy_revision,
      template_name: pinned.template_name,
      granted_scope: pinned.granted_scope,
      resolved_grants: pinned.resolved_grants,
      sandbox_grants: assigned_sandbox_grants,
      spent_approvals: pinned.spent_approvals,
      reservations: pinned.reservations
    }
  rescue PinnedSessionPolicy::GrantEscalation => e
    refuse("sandbox_grant_escalation", 403, session_id: session_id, detail: e.message)
  end

  def replace
    return refuse("invalid_request", 400) unless request.query_string.empty?

    session_id = request.path_parameters.fetch(:session_id)
    pinned = PinnedSessionPolicy.find_by(session_id: session_id)
    return refuse("unknown_session", 404, session_id: session_id) unless pinned

    payload = read_optional_json
    return if performed?
    return refuse("invalid_request", 400, session_id: session_id) unless (payload.keys - REPLACE_KEYS).empty?

    assigned_sandbox_grants = pinned.narrow_sandbox_grants(payload["sandbox_grants"])

    transfer_result = nil
    if payload["to_identity_id"].present?
      from_id = payload["from_identity_id"].presence || session_id
      transfer_result = CapabilityGrantService.transfer!(
        identity_type: "session",
        from_identity_id: from_id,
        to_identity_id: payload["to_identity_id"],
        session_id: session_id,
        compartment: pinned.compartment
      )
    end

    revoked_mcp = ActiveRecord::Base.connection.data_source_exists?("mcp_tokens") ?
      McpToken.revoke_session!(session_id: session_id, compartment: pinned.compartment) : 0
    if ActiveRecord::Base.connection.data_source_exists?("stand_ins")
      StandIn.revoke_session!(session_id, compartment: pinned.compartment)
    end

    reissued_toolkits = reissue_pinned_mcp_tokens(pinned)

    AuditLog.record!(
      event_type: "request",
      session_id: session_id,
      actor: "dispatcher",
      capability: "session",
      action: "replace",
      outcome: "allowed",
      details: {
        policy_revision: pinned.policy_revision,
        template_name: pinned.template_name,
        revoked_mcp_tokens: revoked_mcp,
        reissued_mcp_toolkits: reissued_toolkits,
        transferred_grants_count: transfer_result ? transfer_result[:transferred_count] : 0,
        spent_approvals_count: pinned.spent_approvals.size,
        reservations: pinned.reservations
      }
    )

    response_payload = {
      session_id: session_id,
      status: "replaced",
      policy_revision: pinned.policy_revision,
      template_name: pinned.template_name,
      granted_scope: pinned.granted_scope,
      resolved_grants: pinned.resolved_grants,
      sandbox_grants: assigned_sandbox_grants,
      spent_approvals: pinned.spent_approvals,
      reservations: pinned.reservations,
      revoked_mcp_tokens: revoked_mcp,
      reissued_mcp_toolkits: reissued_toolkits
    }
    if transfer_result
      response_payload[:from_identity_id] = transfer_result[:from_identity_id]
      response_payload[:to_identity_id] = transfer_result[:to_identity_id]
      response_payload[:transferred_grants_count] = transfer_result[:transferred_count]
      response_payload[:transferred_grants] = transfer_result[:transferred_grants].map(&:to_api_hash)
    end

    render json: response_payload
  rescue CapabilityGrantService::Error => e
    refuse(e.code, e.http_status, session_id: session_id, detail: e.message)
  rescue PinnedSessionPolicy::GrantEscalation => e
    refuse("sandbox_grant_escalation", 403, session_id: session_id, detail: e.message)
  end

  def spend_approval
    return refuse("invalid_request", 400) unless request.query_string.empty?

    session_id = request.path_parameters.fetch(:session_id)
    pinned = PinnedSessionPolicy.find_by(session_id: session_id)
    return refuse("unknown_session", 404, session_id: session_id) unless pinned

    payload = read_required_json
    return if performed?
    return refuse("invalid_request", 400, session_id: session_id) unless (payload.keys - SPEND_APPROVAL_KEYS).empty?

    approval_id = payload["approval_id"]
    unless approval_id.is_a?(String) && !approval_id.strip.empty?
      return refuse("invalid_request", 400, session_id: session_id)
    end

    entry = pinned.record_spent_approval!(approval_id, metadata: payload["metadata"] || {})

    AuditLog.record!(
      event_type: "approval",
      session_id: session_id,
      actor: "dispatcher",
      capability: "session",
      action: "spend_approval",
      outcome: "approved",
      details: {approval_id: approval_id, metadata: payload["metadata"] || {}}
    )

    render json: {
      session_id: session_id,
      approval: entry,
      spent_approvals: pinned.spent_approvals
    }
  rescue PinnedSessionPolicy::ApprovalAlreadySpent
    refuse("approval_already_spent", 409, session_id: session_id)
  end

  def update_reservations
    return refuse("invalid_request", 400) unless request.query_string.empty?

    session_id = request.path_parameters.fetch(:session_id)
    pinned = PinnedSessionPolicy.find_by(session_id: session_id)
    return refuse("unknown_session", 404, session_id: session_id) unless pinned

    payload = read_required_json
    return if performed?
    return refuse("invalid_request", 400, session_id: session_id) unless (payload.keys - RESERVATION_KEYS).empty?
    return refuse("invalid_request", 400, session_id: session_id) unless payload["reservations"].is_a?(Hash)

    merged = pinned.update_reservations!(payload["reservations"])

    AuditLog.record!(
      event_type: "request",
      session_id: session_id,
      actor: "dispatcher",
      capability: "session",
      action: "update_reservations",
      outcome: "allowed",
      details: {reservations: merged}
    )

    render json: {
      session_id: session_id,
      reservations: merged
    }
  end

  def evict
    payload = read_required_json
    return if performed?

    ids = payload["session_ids"]
    unless ids.is_a?(Array) && ids.length <= 512 && ids.all? { |id| id.is_a?(String) && /\A[a-f0-9]{32}\z/.match?(id) }
      return refuse("invalid_request", 400)
    end

    result = WorkspaceOperation.new(@settings).evict(ids)
    return refuse("disk_pressure_disabled", 409) unless result

    render json: result
  rescue ProvisionerClient::Unconfirmed
    refuse("provisioner_unconfirmed", 502)
  end

  def renew
    session_id = request.path_parameters.fetch(:session_id)
    harness_id = request.path_parameters.fetch(:harness_id)
    lease = HarnessLease.authorized(@settings).find_by(session_id: session_id, harness_id: harness_id, status: "running")
    return refuse("unknown_harness", 404, session_id: session_id) unless lease

    HostedLeaseRenewal.new(@settings).call(lease)
    render json: {harness_id: harness_id, expires_at: lease.reload.expires_at}
  rescue ProvisionerClient::Unconfirmed
    refuse("provisioner_unconfirmed", 502)
  end

  def revoke
    return refuse("invalid_request", 400) unless request.query_string.empty?

    session_id = request.path_parameters.fetch(:session_id)
    result = SessionIdentityRevocation.revoke!(
      session_id: session_id,
      settings: @settings,
      compartment: @settings.catalog ? nil : @settings.compartment,
      stop_harnesses: true,
      notify_provisioner: true
    )

    AuditLog.record!(
      event_type: "revoke",
      session_id: session_id,
      actor: "dispatcher",
      capability: "session",
      action: "revoke",
      outcome: "allowed",
      details: {
        compartment: @settings.compartment,
        max_propagation_seconds: result[:max_propagation_seconds],
        revoked_identity_tokens: result[:revoked_identity_tokens],
        revoked_grants: result[:revoked_grants],
        revoked_mcp_tokens: result[:revoked_mcp_tokens],
        revoked_stand_ins: result[:revoked_stand_ins],
        revoked_dynamic_secrets: result[:revoked_dynamic_secrets],
        cancelled_sandbox_ids: result[:cancelled_sandbox_ids],
        stopped_harness_ids: result[:stopped_harness_ids]
      }
    )

    render json: {
      session_id: session_id,
      compartment: @settings.compartment,
      status: "revoked",
      max_propagation_seconds: result[:max_propagation_seconds],
      revoked_identity_tokens: result[:revoked_identity_tokens],
      revoked_grants: result[:revoked_grants],
      revoked_mcp_tokens: result[:revoked_mcp_tokens],
      revoked_stand_ins: result[:revoked_stand_ins],
      revoked_dynamic_secrets: result[:revoked_dynamic_secrets],
      cancelled_sandbox_ids: result[:cancelled_sandbox_ids],
      stopped_harness_ids: result[:stopped_harness_ids]
    }
  end

  def scratch_snapshot
    return refuse("invalid_request", 400) unless request.query_string.empty?
    return refuse("invalid_request", 400) unless request.media_type == "application/octet-stream"

    session_id = request.path_parameters.fetch(:session_id)
    raw_body = request.body.read(MAX_SCRATCH_BUNDLE_BYTES + 1)
    return refuse("invalid_request", 400, session_id: session_id) if raw_body.nil? || raw_body.empty?
    return refuse("payload_too_large", 413, session_id: session_id) if raw_body.bytesize > MAX_SCRATCH_BUNDLE_BYTES

    branch = request.headers["X-Agent-Plane-Scratch-Branch"].presence&.to_s
    result = ProvisionerClient.new(@settings).upload_scratch_snapshot(session_id, raw_body, branch: branch)

    ScratchSnapshot.create!(
      session_id: session_id,
      git_ref: result.fetch("ref"),
      scratch_git_url: result.fetch("scratch_git_url"),
      branch: branch
    )

    AuditLog.record!(
      event_type: "request",
      session_id: session_id,
      actor: "dispatcher",
      capability: "scratch_git",
      action: "upload",
      outcome: "allowed",
      details: {git_ref: result.fetch("ref"), branch: branch}.compact
    )

    render json: {
      session_id: session_id,
      ref: result.fetch("ref")
    }, status: :created
  rescue ProvisionerClient::Rejected => error
    refuse(error.error_code || "invalid_scratch_bundle", error.status, session_id: session_id)
  rescue ProvisionerClient::Unconfirmed
    refuse("provisioner_unconfirmed", 502, session_id: session_id)
  end

  private

  def reissue_pinned_mcp_tokens(pinned)
    mcp_grants = pinned.resolved_grants.dig("mcp")
    return [] unless mcp_grants.is_a?(Hash) && !mcp_grants.empty?
    return [] unless ActiveRecord::Base.connection.data_source_exists?("mcp_tokens") &&
      ActiveRecord::Base.connection.data_source_exists?("connections")

    reissued = []
    mcp_grants.each do |toolkit, entry|
      next if toolkit == "sandbox" || !entry.is_a?(Hash)

      connection_name = entry["connection"]
      next unless connection_name.is_a?(String) && !connection_name.strip.empty?

      connection = Connection.active.find_by(name: connection_name, compartment: pinned.compartment)
      next unless connection

      upstream_url = entry["upstream_url"].presence || connection.metadata["upstream_url"].presence
      next if upstream_url.blank?

      allowed_tools = entry["granted"]
      next unless allowed_tools.is_a?(Array) && !allowed_tools.empty?

      forbidden_tools = entry["forbidden"] if entry["forbidden"].is_a?(Array)
      token_metadata = {}
      if entry["exposure"].is_a?(String) && !entry["exposure"].strip.empty?
        token_metadata["exposure"] = entry["exposure"].strip.downcase
      elsif entry["direct"] == true
        token_metadata["exposure"] = "direct"
      elsif entry["direct"] == false
        token_metadata["exposure"] = "progressive"
      end
      if entry["upstream_headers"].is_a?(Hash) && !entry["upstream_headers"].empty?
        token_metadata["upstream_headers"] = entry["upstream_headers"]
      end
      McpToken.issue!(
        session_id: pinned.session_id,
        compartment: pinned.compartment,
        toolkit: toolkit,
        connection_name: connection.name,
        upstream_url: upstream_url,
        allowed_tools: allowed_tools,
        forbidden_tools: forbidden_tools,
        metadata: token_metadata.empty? ? nil : token_metadata,
        ttl_seconds: @settings.max_lease_seconds,
        max_ttl_seconds: @settings.max_lease_seconds
      )
      reissued << toolkit
    end
    reissued.sort
  end

  def read_optional_json
    read_json(allow_empty: true, check_query_string: false) || {}
  end

  def read_required_json
    read_json(check_query_string: false) || {}
  end

  def refuse(error, status, session_id: nil, detail: nil)
    Rails.logger.info("session request refused error=#{error}")
    AuditLog.record!(
      event_type: "refusal",
      session_id: session_id || request.path_parameters[:session_id],
      actor: "dispatcher",
      capability: "session",
      action: action_name,
      outcome: "refused",
      details: {error: error, detail: detail}.compact
    )
    super(error, status, detail: detail)
  end
end
