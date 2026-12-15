class SessionsController < OperatorController
  PAGE_SIZE = 100
  INDEX_QUERY_KEYS = %w[after compartment project].freeze
  HANDOFF_BODY_KEYS = %w[target_harness model thinking_level].freeze
  FORK_BODY_KEYS = %w[harness model thinking_level].freeze
  ARCHIVE_BODY_KEYS = %w[reason transcript_entries].freeze
  MAX_CONTROL_BODY_BYTES = 16_384

  before_action :load_launch_token, only: %i[create suspend]
  before_action :load_placement, only: %i[show suspend archive pane handoff fork]

  rescue_from BrokerClient::Unconfirmed do
    Rails.logger.warn("Broker did not confirm hosted session request")
    render_error("broker_unconfirmed", 502)
  end

  rescue_from HostedPlacement::Conflict do
    render_error("operation_conflict", 409)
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
    placement = HostedPlacement.reserve!(launch, bindings.merge(scope_bindings), registry: registry)
    render json: placement.record_result!(broker.launch_harness(@launch_token))
  end

  def show
    return render json: @placement.metadata if @placement.archived?

    render json: @placement.record_result!(broker.show_harness(@placement.harness_id))
  end

  def suspend
    HostedLaunch.verify_suspend!(@launch_token, configuration, @placement)
    render json: @placement.record_result!(broker.suspend_harness(@placement.harness_id, @launch_token))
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
    notify_provisioner_archive!(previous_sandbox_id, reason: reason) if previous_sandbox_id.present?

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
    session_ids = records.map(&:session_id)
    usages = SessionUsage.where(owner: @owner, broker_id: configuration.broker_id, session_id: session_ids)
      .index_by(&:session_id)
    states = SessionState.where(owner: @owner, broker_id: configuration.broker_id, session_id: session_ids)
      .order(:id).each_with_object({}) { |st, acc| acc[st.session_id] = st }
    render json: {
      sessions: records.map { |rec| rec.metadata(usage_record: usages[rec.session_id], state_record: states[rec.session_id]) },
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

    previous_harness = @placement.harness
    handed_off = @placement.handoff!(target_harness: target_harness, model_id: resolved_model_id)

    SessionTranscript.append!(
      placement: handed_off,
      role: "system",
      content: "Handed off session from #{previous_harness} to #{target_harness}",
      harness: target_harness
    )

    SessionEvent.append!(
      placement: handed_off,
      event_type: "state_change",
      payload: {
        "state" => "handed_off",
        "from_harness" => previous_harness,
        "to_harness" => target_harness,
        "harness_id" => handed_off.harness_id
      }
    )

    transcript_count = SessionTranscript.where(
      session_id: handed_off.session_id,
      owner: @owner,
      broker_id: configuration.broker_id
    ).count

    render json: {
      session_id: handed_off.session_id,
      harness: handed_off.harness,
      previous_harness: previous_harness,
      harness_id: handed_off.harness_id,
      sandbox_endpoint_id: handed_off.sandbox_endpoint_id,
      transcript_entries: transcript_count
    }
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

    forked = @placement.fork_session!(harness: target_harness, model_id: resolved_model_id)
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
      sandbox_endpoint_id: forked.sandbox_endpoint_id,
      seeded_entries: seeded
    }, status: :created
  end

  private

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
          result = configuration.catalog.validate_model_selection(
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

      result = configuration.catalog.validate_model_selection(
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

  def notify_provisioner_archive!(sandbox_id, reason:)
    base_url = ENV["DISPATCHER_PROVISIONER_URL"]
    token = ENV["DISPATCHER_PROVISIONER_TOKEN"]
    return if base_url.blank? || token.blank?

    uri = URI.parse("#{base_url.chomp("/")}/v1/managed_sandboxes/#{sandbox_id}/archive")
    session = HTTPX.with(
      timeout: {connect_timeout: 2, total_request_timeout: 5},
      headers: {
        "Authorization" => "Bearer #{token}",
        "Content-Type" => "application/json",
        "Accept" => "application/json"
      }
    )
    session.post(uri, json: {"reason" => reason})
  rescue StandardError => e
    Rails.logger.warn("Provisioner archive notification failed for #{sandbox_id}: #{e.class}: #{e.message}")
  ensure
    session&.close
  end

  def load_placement
    @placement = placements.where(session_id: request.path_parameters.fetch(:id)).order(:id).last
    render_error("unknown_session", 404) unless @placement
  end

  def placements
    confirmed_placements
  end

  def bindings
    configuration.launch_bindings.except("aud").merge("broker_id" => configuration.broker_id, "owner" => @owner)
  end
end
