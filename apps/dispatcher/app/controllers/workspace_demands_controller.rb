class WorkspaceDemandsController < ActionController::API
  DEMAND_BEARER = /\ABearer (v1\.[0-9]{1,12}\.(?:new|[0-9a-f]{32})\.[0-9a-f]{64})\z/
  MAX_BODY_BYTES = 128

  rescue_from BrokerClient::RequestRejected do |error|
    render_error(error.message, error.status, detail: error.detail)
  end

  rescue_from BrokerClient::Unconfirmed do
    Rails.logger.warn("Broker did not confirm workspace demand")
    render_error("broker_unconfirmed", 502)
  end

  rescue_from HostedPlacement::Conflict do
    render_error("operation_conflict", 409)
  end

  def create
    response.headers["Cache-Control"] = "no-store"
    proof = DEMAND_BEARER.match(request.get_header("HTTP_AUTHORIZATION").to_s.b)&.[](1)
    unless proof
      response.headers["WWW-Authenticate"] = "Bearer"
      return render_error("unauthorized", 401)
    end
    return render_error("invalid_request", 400) unless empty_json_body?

    configuration = Rails.application.config.x.dispatcher
    harness_id = request.path_parameters.fetch(:id)
    if configuration.catalog
      placement = HostedPlacement.find_by(
        broker_id: configuration.broker_id,
        owner: DispatcherConfiguration::OPERATOR_OWNER,
        harness_id: harness_id
      )
      if placement && configuration.catalog.accepted_revisions.include?(placement.policy_revision)
        bindings = placement.slice(*HostedPlacement::SCOPE_FIELDS)
      else
        placement = nil
        bindings = nil
      end
    else
      bindings = configuration.launch_bindings.except("aud").merge("broker_id" => configuration.broker_id,
        "owner" => DispatcherConfiguration::OPERATOR_OWNER)
      placement = HostedPlacement.find_by(bindings.merge("harness_id" => harness_id))
    end
    return render_error("launch_not_authorized", 403) unless placement&.workspace_demand_allowed?(bindings)

    active_invocation = active_invocation_for(placement)
    emitted_boot = emit_sandbox_boot_started(placement, active_invocation)
    begin
      result = BrokerClient.new(configuration).demand_workspace(harness_id, proof)
      recorded = placement.record_workspace_demand!(result, bindings)
    rescue BrokerClient::RequestRejected, BrokerClient::Unconfirmed, HostedPlacement::Conflict
      emit_sandbox_boot_failed(placement, active_invocation) if emitted_boot
      raise
    end
    emit_sandbox_boot_ready(placement, active_invocation, recorded)
    render json: recorded
  end

  private

  SANDBOX_BOOT_PHASES = %w[starting_sandbox waking_sandbox sandbox_ready sandbox_failed].freeze

  def active_invocation_for(placement)
    SessionInvocation.where(
      owner: placement.owner,
      broker_id: placement.broker_id,
      session_id: placement.session_id,
      status: SessionInvocation::ACTIVE_STATUSES
    ).order(:id).last
  end

  def last_sandbox_phase_for(placement, invocation)
    return nil unless invocation

    SessionEvent.where(
      owner: placement.owner,
      broker_id: placement.broker_id,
      session_id: placement.session_id,
      invocation_id: invocation.invocation_id,
      event_type: "state_change"
    ).order(sequence: :desc).each do |event|
      phase = event.payload["phase"]
      return phase if SANDBOX_BOOT_PHASES.include?(phase)
    end
    nil
  end

  def emit_sandbox_boot_started(placement, invocation)
    return false unless invocation

    last_phase = last_sandbox_phase_for(placement, invocation)
    return false if last_phase == "starting_sandbox" || last_phase == "waking_sandbox"

    resuming = placement.sandbox_id.present?
    SessionEvent.append!(
      placement: placement,
      event_type: "state_change",
      invocation_id: invocation.invocation_id,
      payload: {
        "state" => "waking",
        "phase" => resuming ? "waking_sandbox" : "starting_sandbox",
        "message" => resuming ? "Waking sandbox…" : "Booting sandbox…"
      }
    )
    true
  end

  def emit_sandbox_boot_ready(placement, invocation, recorded)
    return unless invocation && recorded["status"] == "running"
    return if last_sandbox_phase_for(placement, invocation) == "sandbox_ready"

    SessionEvent.append!(
      placement: placement,
      event_type: "state_change",
      invocation_id: invocation.invocation_id,
      payload: {
        "state" => "running",
        "phase" => "sandbox_ready",
        "message" => "Sandbox ready",
        "sandbox_id" => recorded["sandbox_id"]
      }.compact
    )
  end

  def emit_sandbox_boot_failed(placement, invocation)
    return unless invocation

    SessionEvent.append!(
      placement: placement,
      event_type: "state_change",
      invocation_id: invocation.invocation_id,
      payload: {
        "state" => "running",
        "phase" => "sandbox_failed",
        "message" => "Sandbox boot failed"
      }
    )
  end

  def empty_json_body?
    return false unless request.media_type == "application/json" && request.query_string.empty?

    bytes = request.body.read(MAX_BODY_BYTES + 1)
    bytes && bytes.bytesize <= MAX_BODY_BYTES &&
      JSON.parse(bytes, allow_comments: false, allow_duplicate_key: false, max_nesting: 1) == {}
  rescue JSON::ParserError
    false
  end

  def render_error(error, status, detail: nil)
    body = {error: error}
    body[:detail] = detail if detail.present?
    render json: body, status: status
  end
end
