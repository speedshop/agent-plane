class SessionsController < OperatorController
  PAGE_SIZE = 100
  INDEX_QUERY_KEYS = %w[after compartment project].freeze
  HANDOFF_BODY_KEYS = %w[target_harness model thinking_level confirm_broker_closure].freeze
  RECOVER_BODY_KEYS = %w[target_harness model thinking_level reason confirm_broker_closure].freeze
  SANDBOX_RECOVER_BODY_KEYS = %w[reason interrupted_command needs_workspace preserved_disk_session_id snapshot_id confirm_broker_closure].freeze
  SANDBOX_SUSPEND_BODY_KEYS = %w[reason confirm_broker_closure].freeze
  SANDBOX_INSPECT_BODY_KEYS = %w[action path].freeze
  SANDBOX_INSPECT_ACTIONS = %w[tree read git_status git_diff].freeze
  HARNESS_SUSPEND_BODY_KEYS = %w[reason confirm_broker_closure].freeze
  ATTACH_BODY_KEYS = %w[reason confirm_broker_closure resume_launch].freeze
  END_BODY_KEYS = %w[ended_by reason transcript_entries confirm_broker_closure].freeze
  SWEEP_BODY_KEYS = %w[now confirm_broker_closure].freeze
  FORK_BODY_KEYS = %w[harness model thinking_level launch].freeze
  ARCHIVE_BODY_KEYS = %w[reason transcript_entries].freeze
  MAX_CONTROL_BODY_BYTES = 16_384
  MAX_SCRATCH_BUNDLE_BYTES = 32 * 1024 * 1024

  before_action :load_launch_token, only: %i[create suspend]
  before_action :load_placement, only: %i[
    show suspend archive pane handoff fork destroy end_session
    recover sandbox_recover sandbox_suspend sandbox_wake sandbox_activity sandbox_inspect
    harness_suspend attach_client detach_client
  ]

  rescue_from BrokerClient::Unconfirmed do
    Rails.logger.warn("Broker did not confirm hosted session request")
    render_error("broker_unconfirmed", 502)
  end

  rescue_from HostedPlacement::Conflict do
    render_error("operation_conflict", 409)
  end

  rescue_from HostedPlacement::ResumeLaunchRequired do
    render json: {
      error: "resume_launch_required",
      message: ErrorPresenter.message_for("resume_launch_required")
    }, status: :conflict
  end

  rescue_from SessionLifecycleService::CrossSessionDiskError do |error|
    render json: {error: "cross_session_disk_forbidden", reason: error.message}, status: :forbidden
  end

  rescue_from SessionLifecycleService::ClientAttachedError do |error|
    render json: {error: "client_attached", reason: error.message}, status: :conflict
  end

  rescue_from SessionLifecycleService::ActiveInvocationError do |error|
    render json: {error: "active_invocation", reason: error.message}, status: :conflict
  end

  rescue_from TemplateCatalog::InvalidModelSelection do |error|
    render json: {error: error.code, reason: error.message}, status: 422
  end

  def create
    launch = HostedLaunch.new(@launch_token, configuration)
    scope_bindings = launch.scope_bindings
    registry = {
      "repositories_json" => resolved_repositories_json(project: scope_bindings["project"], repository: scope_bindings["repository"]),
      "harness_host" => configuration.harness_host,
      "sandbox_runtime" => configuration.sandbox_runtime,
      "compute_surface" => configuration.compute_surface,
      "started_by_type" => "operator",
      "started_by_id" => @owner,
      "started_by_client" => request_client_name
    }
    render json: HostedLaunch.start_with_rollback!(
      launch: launch,
      launch_token: @launch_token,
      bindings: bindings.merge(scope_bindings),
      registry: registry,
      broker: broker
    )
  end

  def scratch_snapshot
    return render_error("invalid_request", 400) unless request.query_string.empty?
    return render_error("invalid_request", 400) unless request.media_type == "application/octet-stream"

    session_id = request.path_parameters.fetch(:id)
    raw_body = request.body.read(MAX_SCRATCH_BUNDLE_BYTES + 1)
    return render_error("invalid_request", 400) if raw_body.nil? || raw_body.empty?
    return render_error("payload_too_large", 413) if raw_body.bytesize > MAX_SCRATCH_BUNDLE_BYTES

    branch = request.headers["X-Agent-Plane-Scratch-Branch"].presence&.to_s
    result = broker.upload_scratch_snapshot(session_id, raw_body, branch: branch)
    render json: result, status: :created
  rescue BrokerClient::RequestRejected => error
    body = {error: error.message}
    body[:detail] = error.detail if error.detail
    render json: body, status: error.status
  end

  def show
    return render json: @placement.metadata if @placement.archived? || @placement.ended?

    result = @placement.record_result!(broker.show_harness(@placement.harness_id))
    if HostedPlacement::TERMINAL_STATUSES.include?(@placement.status)
      active_workspaces = SandboxOperation.confirmed.workspaces.where(
        owner: @owner,
        broker_id: configuration.broker_id,
        session_id: @placement.session_id,
        status: SandboxOperation::RECONCILABLE_STATUSES
      ).to_a
      SandboxOperation.reconcile_active!(active_workspaces, broker: broker, force_running: true) unless active_workspaces.empty?
    end
    render json: result
  end

  def suspend
    HostedLaunch.verify_suspend!(@launch_token, configuration, @placement)
    if HostedPlacement::TERMINAL_STATUSES.include?(@placement.status) || @placement.archived? || @placement.ended?
      return render json: @placement.metadata
    end

    result = @placement.record_result!(broker.suspend_harness(@placement.harness_id, @launch_token))
    SessionLifecycleService.close_all_session_sandboxes!(
      placement: @placement,
      broker: broker,
      reason: "session_suspended",
      require_broker_confirmation: false
    )
    render json: result
  end

  def archive
    return render_error("invalid_request", 400) unless request.query_string.empty?

    body = parse_control_body(ARCHIVE_BODY_KEYS, allow_empty: true)
    return render_error("invalid_request", 400) unless body

    reason = body["reason"].is_a?(String) && !body["reason"].strip.empty? ? body["reason"].strip : "explicit"

    if body["transcript_entries"].is_a?(Array)
      body["transcript_entries"].each do |entry|
        next unless entry.is_a?(Hash) && entry["content"].present?

        role = SessionTranscript::ROLES.include?(entry["role"]) ? entry["role"] : "event"
        SessionTranscript.append!(
          placement: @placement,
          role: role,
          content: entry["content"],
          harness: entry["harness"] || @placement.harness
        )
      end
    end

    previous_sandbox_id = @placement.sandbox_id
    unless @placement.archived?
      begin
        broker.revoke_session(@placement.session_id)
      rescue BrokerClient::Unconfirmed, BrokerClient::RequestRejected
        nil
      end
    end

    was_archived = @placement.archived?
    @placement.archive!(reason: reason)

    unless was_archived
      SessionEvent.append!(
        placement: @placement,
        event_type: "state_change",
        payload: {
          "state" => "archived",
          "reason" => reason,
          "harness_id" => @placement.harness_id,
          "previous_sandbox_id" => previous_sandbox_id
        }
      )
    end

    transcript_count = SessionTranscript.where(
      session_id: @placement.session_id,
      owner: @owner,
      broker_id: configuration.broker_id
    ).count

    render json: @placement.metadata.merge(
      "archived" => true,
      "transcript_entries" => transcript_count
    ), status: :ok
  end

  def pane
    return render_error("pane_unavailable", 503) unless configuration.pane_configured?
    return render_error("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?

    frame = PaneExchange.new(request.body)
    unless frame.harness_id == @placement.harness_id && @placement.status == "running"
      return render_error("operation_conflict", 409)
    end
    token = broker.pane_token(@placement.harness_id)
    render json: frame.call(configuration.pane_socket, token, pane_url: configuration.pane_url)
  rescue PaneExchange::Invalid
    render_error("invalid_request", 400)
  rescue PaneExchange::Unavailable
    render_error("pane_unavailable", 502)
  end

  def index
    query = request.query_parameters
    return render_error("invalid_request", 400) unless (query.keys - INDEX_QUERY_KEYS).empty?

    after = query.fetch("after", "0")
    return render_error("invalid_request", 400) unless after.is_a?(String) && /\A[0-9]+\z/.match?(after)

    scope = placements
    %w[compartment project].each do |filter|
      next unless query.key?(filter)

      value = query[filter]
      return render_error("invalid_request", 400) unless value.is_a?(String) && !value.strip.empty?
      scope = scope.where(filter => value)
    end

    first_id = Arel.sql("MIN(id)")
    latest_id = Arel.sql("MAX(id)")
    page = scope.group(:session_id).having("MIN(id) > ?", after.to_i).order(first_id).limit(PAGE_SIZE + 1)
      .pluck(first_id, latest_id)
    if page.size > PAGE_SIZE
      page.pop
      next_after = page.last.first
    end
    records = scope.find(page.map(&:last))
    HostedPlacement.reconcile_transitional!(records, broker: broker)
    session_ids = records.map(&:session_id)
    usages = SessionUsage.where(owner: @owner, broker_id: configuration.broker_id, session_id: session_ids)
      .index_by(&:session_id)
    states = SessionState.where(owner: @owner, broker_id: configuration.broker_id, session_id: session_ids)
      .order(:id).each_with_object({}) { |st, acc| acc[st.session_id] = st }
    pending_access_requests = if ActiveRecord::Base.connection.data_source_exists?("session_access_requests")
      SessionAccessRequest.where(
        owner: @owner,
        broker_id: configuration.broker_id,
        session_id: session_ids,
        status: "pending"
      ).order(:id).group_by(&:session_id)
    else
      {}
    end
    active_sandboxes = if ActiveRecord::Base.connection.data_source_exists?("sandbox_operations")
      SandboxOperation.confirmed
        .where(owner: @owner, broker_id: configuration.broker_id, session_id: session_ids)
        .where.not(status: "archived")
        .order(:id)
        .each_with_object({}) { |op, acc| acc[op.session_id] = op.sandbox_id }
    else
      {}
    end
    render json: {
      sessions: records.map do |rec|
        rec.metadata(
          usage_record: usages[rec.session_id],
          state_record: states[rec.session_id],
          pending_access_requests: pending_access_requests[rec.session_id] || [],
          active_sandbox_id: active_sandboxes[rec.session_id]
        )
      end,
      next_after: next_after
    }
  end

  def handoff
    return render_error("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?

    body = parse_control_body(HANDOFF_BODY_KEYS)
    return render_error("invalid_request", 400) unless body

    target_harness = body["target_harness"]
    unless target_harness.is_a?(String) && TemplateCatalog::SUPPORTED_HARNESSES.include?(target_harness)
      return render json: {error: "invalid_harness", reason: "Unsupported target harness: #{target_harness.inspect}"}, status: 422
    end

    resolved_model_id = validate_target_policy!(
      target_harness: target_harness,
      requested_model: body["model"],
      thinking_level: body["thinking_level"]
    )

    confirm_closure = body.key?("confirm_broker_closure") ? (body["confirm_broker_closure"] == true) : true
    result = SessionLifecycleService.recover_or_handoff_harness!(
      placement: @placement,
      broker: confirm_closure ? broker : nil,
      target_harness: target_harness,
      model_id: resolved_model_id,
      mode: :handoff,
      require_broker_confirmation: confirm_closure
    )

    render json: result.fetch("response")
  end

  def recover
    return render_error("invalid_request", 400) unless request.query_string.empty?

    body = parse_control_body(RECOVER_BODY_KEYS, allow_empty: true)
    return render_error("invalid_request", 400) unless body

    target_harness = body["target_harness"] || @placement.harness
    unless target_harness.is_a?(String) && TemplateCatalog::SUPPORTED_HARNESSES.include?(target_harness)
      return render json: {error: "invalid_harness", reason: "Unsupported target harness: #{target_harness.inspect}"}, status: 422
    end

    resolved_model_id = validate_target_policy!(
      target_harness: target_harness,
      requested_model: body["model"],
      thinking_level: body["thinking_level"]
    )

    require_confirmation = body.key?("confirm_broker_closure") ? (body["confirm_broker_closure"] == true) : true
    result = SessionLifecycleService.recover_or_handoff_harness!(
      placement: @placement,
      broker: broker,
      target_harness: target_harness,
      model_id: resolved_model_id,
      mode: :recover,
      reason: body["reason"].presence || "harness_lost",
      require_broker_confirmation: require_confirmation
    )

    render json: result.fetch("response")
  end

  def sandbox_recover
    return render_error("invalid_request", 400) unless request.query_string.empty?

    body = parse_control_body(SANDBOX_RECOVER_BODY_KEYS, allow_empty: true)
    return render_error("invalid_request", 400) unless body

    needs_workspace = body.key?("needs_workspace") ? (body["needs_workspace"] == true) : true
    require_confirmation = body.key?("confirm_broker_closure") ? (body["confirm_broker_closure"] == true) : true

    result = SessionLifecycleService.recover_sandbox!(
      placement: @placement,
      broker: broker,
      reason: body["reason"].presence || "sandbox_lost",
      interrupted_command: body["interrupted_command"],
      needs_workspace: needs_workspace,
      preserved_disk_session_id: body["preserved_disk_session_id"],
      snapshot_id: body["snapshot_id"],
      require_broker_confirmation: require_confirmation
    )

    render json: result
  end

  def sandbox_suspend
    return render_error("invalid_request", 400) unless request.query_string.empty?

    body = parse_control_body(SANDBOX_SUSPEND_BODY_KEYS, allow_empty: true)
    return render_error("invalid_request", 400) unless body

    require_confirmation = body.key?("confirm_broker_closure") ? (body["confirm_broker_closure"] == true) : true
    placement = SessionLifecycleService.suspend_sandbox!(
      placement: @placement,
      broker: broker,
      reason: body["reason"].presence || "idle_threshold",
      require_broker_confirmation: require_confirmation
    )

    render json: placement.metadata
  end

  def sandbox_wake
    return render_error("invalid_request", 400) unless request.query_string.empty?

    body = parse_control_body(SANDBOX_SUSPEND_BODY_KEYS, allow_empty: true)
    return render_error("invalid_request", 400) unless body

    require_confirmation = body.key?("confirm_broker_closure") ? (body["confirm_broker_closure"] == true) : false
    placement = SessionLifecycleService.wake_sandbox!(
      placement: @placement,
      reason: body["reason"].presence || "tool_call",
      broker: broker,
      require_broker_confirmation: require_confirmation
    )
    render json: placement.metadata
  end

  def sandbox_inspect
    return render_error("invalid_request", 400) unless request.query_string.empty?

    body = parse_control_body(SANDBOX_INSPECT_BODY_KEYS)
    return render_error("invalid_request", 400) unless body && SANDBOX_INSPECT_ACTIONS.include?(body["action"])
    return render_error("invalid_request", 400) if body.key?("path") && !body["path"].nil? && !body["path"].is_a?(String)
    sandbox_id = @placement.effective_sandbox_id
    return render_error("no_sandbox", 409) unless sandbox_id.present?

    result = broker.inspect_sandbox(sandbox_id, body.compact)
    render json: result.merge("sandbox_id" => sandbox_id)
  rescue BrokerClient::RequestRejected => error
    render_error(error.message, error.status)
  rescue BrokerClient::NotFound
    render_error("unknown_sandbox", 404)
  end

  def sandbox_activity
    return render_error("invalid_request", 400) unless request.query_string.empty?

    woken = false
    if @placement.sandbox_suspended?
      SessionLifecycleService.wake_sandbox!(placement: @placement, reason: "tool_call")
      woken = true
    else
      @placement.touch_activity!(sandbox: true)
    end
    render json: @placement.metadata.merge("sandbox_woken" => woken)
  end

  def harness_suspend
    return render_error("invalid_request", 400) unless request.query_string.empty?

    body = parse_control_body(HARNESS_SUSPEND_BODY_KEYS, allow_empty: true)
    return render_error("invalid_request", 400) unless body

    require_confirmation = body.key?("confirm_broker_closure") ? (body["confirm_broker_closure"] == true) : true
    placement = SessionLifecycleService.suspend_harness!(
      placement: @placement,
      broker: broker,
      reason: body["reason"].presence || "idle_threshold",
      require_broker_confirmation: require_confirmation
    )

    render json: placement.metadata
  end

  def attach_client
    return render_error("invalid_request", 400) unless request.query_string.empty?

    body = parse_control_body(ATTACH_BODY_KEYS, allow_empty: true)
    return render_error("invalid_request", 400) unless body

    require_confirmation = body.key?("confirm_broker_closure") ? (body["confirm_broker_closure"] == true) : false
    result = SessionLifecycleService.wake_harness!(
      placement: @placement,
      trigger: "attach",
      attach: true,
      broker: broker,
      require_broker_confirmation: require_confirmation,
      resume_launch: body["resume_launch"],
      configuration: configuration,
      bindings: bindings
    )

    placed = result.fetch("placement")
    render json: placed.metadata.merge(
      "harness_woken" => result.fetch("woken"),
      "resumed_from" => result.fetch("resumed_from"),
      "transcript_entries" => result.fetch("transcript_entries"),
      "attach_handle" => {
        "session_id" => placed.session_id,
        "harness_id" => placed.harness_id,
        "pane_path" => "/v1/sessions/#{placed.session_id}/pane",
        "interface" => placed.interface
      }
    )
  end

  def detach_client
    return render_error("invalid_request", 400) unless request.query_string.empty?

    @placement.detach_client!
    render json: @placement.metadata.merge("attached_clients_count" => @placement.attached_clients_count)
  end

  def sweep_lifecycle
    return render_error("invalid_request", 400) unless request.query_string.empty?

    body = parse_control_body(SWEEP_BODY_KEYS, allow_empty: true)
    return render_error("invalid_request", 400) unless body

    now = body["now"].present? ? Time.iso8601(body["now"].to_s) : Time.current
    require_confirmation = body.key?("confirm_broker_closure") ? (body["confirm_broker_closure"] == true) : false

    result = SessionLifecycleService.sweep_idle!(
      scope: placements,
      broker: broker,
      configuration: configuration,
      now: now,
      require_broker_confirmation: require_confirmation
    )
    render json: result
  rescue ArgumentError
    render_error("invalid_request", 400)
  end

  def destroy
    perform_end_session!(default_ended_by: "client")
  end

  def end_session
    perform_end_session!(default_ended_by: "client")
  end

  def fork
    return render_error("invalid_request", 400) unless request.query_string.empty?

    body = parse_control_body(FORK_BODY_KEYS, allow_empty: true)
    return render_error("invalid_request", 400) unless body

    target_harness = body["harness"] || @placement.harness
    unless target_harness.is_a?(String) && TemplateCatalog::SUPPORTED_HARNESSES.include?(target_harness)
      return render json: {error: "invalid_harness", reason: "Unsupported harness: #{target_harness.inspect}"}, status: 422
    end

    resolved_model_id = validate_target_policy!(
      target_harness: target_harness,
      requested_model: body["model"],
      thinking_level: body["thinking_level"]
    )

    forked = if body["launch"].is_a?(String) && !body["launch"].strip.empty?
      launch = HostedLaunch.new(body["launch"], configuration)
      scope_bindings = launch.scope_bindings
      registry = {
        "repositories_json" => resolved_repositories_json(project: scope_bindings["project"], repository: scope_bindings["repository"]),
        "harness_host" => configuration.harness_host,
        "sandbox_runtime" => configuration.sandbox_runtime,
        "compute_surface" => configuration.compute_surface,
        "started_by_type" => "session",
        "started_by_id" => @placement.session_id,
        "started_by_client" => request_client_name,
        "forked_from_session_id" => @placement.session_id
      }
      HostedLaunch.start_with_rollback!(
        launch: launch,
        launch_token: body["launch"],
        bindings: bindings.merge(scope_bindings),
        registry: registry,
        broker: broker
      )
      HostedPlacement.confirmed.where(owner: @owner, broker_id: configuration.broker_id, session_id: launch.placement.fetch("session_id")).order(:id).last!
    else
      @placement.fork_session!(harness: target_harness, model_id: resolved_model_id)
    end
    seeded = SessionTranscript.copy_to_fork!(source_session_id: @placement.session_id, target_placement: forked)

    SessionEvent.append!(
      placement: forked,
      event_type: "state_change",
      payload: {
        "state" => "forked",
        "forked_from_session_id" => @placement.session_id,
        "harness" => forked.harness,
        "harness_id" => forked.harness_id
      }
    )

    render json: {
      session_id: forked.session_id,
      forked_from_session_id: @placement.session_id,
      harness: forked.harness,
      harness_id: forked.harness_id,
      model_id: forked.model_id,
      sandbox_endpoint_id: forked.sandbox_endpoint_id,
      seeded_entries: seeded
    }, status: :created
  end

  private

  def perform_end_session!(default_ended_by:)
    return render_error("invalid_request", 400) unless request.query_string.empty?

    body = parse_control_body(END_BODY_KEYS, allow_empty: true)
    return render_error("invalid_request", 400) unless body

    ended_by = body["ended_by"].presence || default_ended_by
    unless SessionLifecycleService::ALLOWED_ENDED_BY.include?(ended_by.to_s)
      return render_error("invalid_request", 400)
    end

    require_confirmation = body.key?("confirm_broker_closure") ? (body["confirm_broker_closure"] == true) : true
    result = SessionLifecycleService.end_session!(
      placement: @placement,
      broker: broker,
      ended_by: ended_by,
      reason: body["reason"].presence || "session_ended",
      transcript_entries: body["transcript_entries"],
      require_broker_confirmation: require_confirmation
    )

    render json: result, status: :ok
  end

  def parse_control_body(allowed_keys, allow_empty: false)
    bytes = request.body.read(MAX_CONTROL_BODY_BYTES + 1)
    if bytes.nil? || bytes.empty?
      return allow_empty ? {} : nil
    end
    return nil if bytes.bytesize > MAX_CONTROL_BODY_BYTES
    return nil unless request.media_type == "application/json"

    parsed = JSON.parse(bytes, allow_comments: false, allow_duplicate_key: false, max_nesting: 8)
    return nil unless parsed.is_a?(Hash) && (parsed.keys - allowed_keys).empty?

    if parsed.key?("model") && !parsed["model"].nil?
      return nil unless parsed["model"].is_a?(String) && HostedLaunch::MODEL_ID.match?(parsed["model"])
    end

    if parsed.key?("thinking_level") && !parsed["thinking_level"].nil?
      return nil unless parsed["thinking_level"].is_a?(String) && SessionInvocation::THINKING_LEVEL_PATTERN.match?(parsed["thinking_level"])
    end

    parsed
  rescue JSON::ParserError
    nil
  end

  def validate_target_policy!(target_harness:, requested_model:, thinking_level:)
    if configuration.catalog
      resolved = begin
        configuration.catalog.verify_binding!(
          project: @placement.project,
          compartment: @placement.compartment,
          repository: @placement.repository
        )
      rescue TemplateCatalog::InvalidBinding => error
        raise TemplateCatalog::InvalidModelSelection.new(error.message, code: "policy_not_allowed")
      end

      unless resolved.template.allows_harness?(target_harness)
        raise TemplateCatalog::InvalidModelSelection.new(
          "Harness #{target_harness} is not allowed in template #{resolved.template.name}",
          code: "harness_not_in_template"
        )
      end

      candidate_model = requested_model
      if candidate_model.nil?
        begin
          result = validate_model_with_live_fallback(
            resolved: resolved,
            harness: target_harness,
            model_id: @placement.model_id,
            thinking_level: thinking_level
          )
          return result["model"]
        rescue TemplateCatalog::InvalidModelSelection => error
          raise if error.code == "harness_not_in_template" || error.code == "invalid_thinking_level"

          discovered = configuration.catalog.discover_models(resolved: resolved, harness: target_harness)
          fallback_model = discovered.dig("default", "model")
          raise unless fallback_model

          candidate_model = fallback_model
        end
      end

      result = validate_model_with_live_fallback(
        resolved: resolved,
        harness: target_harness,
        model_id: candidate_model,
        thinking_level: thinking_level
      )
      result["model"]
    else
      if thinking_level && !TemplateCatalog::DEFAULT_THINKING_LEVELS.include?(thinking_level)
        raise TemplateCatalog::InvalidModelSelection.new(
          "Thinking level #{thinking_level.inspect} is not supported",
          code: "invalid_thinking_level"
        )
      end
      requested_model || @placement.model_id
    end
  end

  def load_placement
    @placement = placements.where(session_id: request.path_parameters.fetch(:id)).order(:id).last
    render_error("unknown_session", 404) unless @placement
  end

  def validate_model_with_live_fallback(resolved:, harness:, model_id:, thinking_level:)
    configuration.catalog.validate_model_selection(
      resolved: resolved,
      harness: harness,
      model_id: model_id,
      thinking_level: thinking_level,
      models_dev: ModelsDevCatalog.default
    )
  rescue TemplateCatalog::InvalidModelSelection => error
    retryable = error.code == "unknown_model" ||
      (error.code == "invalid_thinking_level" && configuration.catalog.models.empty?)
    raise unless retryable

    discovery = broker.discover_models(compartment: resolved.compartment)
    raise unless discovery

    configuration.catalog.validate_model_selection(
      resolved: resolved,
      harness: harness,
      model_id: model_id,
      thinking_level: thinking_level,
      active_routes: discovery["routes"],
      discovered_models: discovery["models"],
      models_dev: ModelsDevCatalog.default
    )
  end

  def placements
    confirmed_placements
  end

  def bindings
    configuration.launch_bindings.except("aud").merge("broker_id" => configuration.broker_id, "owner" => @owner)
  end
end
