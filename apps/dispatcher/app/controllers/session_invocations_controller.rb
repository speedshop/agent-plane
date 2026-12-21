require "json"

class SessionInvocationsController < SessionResourcesController
  MAX_INVOCATION_BYTES = 1_048_576
  MAX_ATTACHMENTS = 20
  ALLOWED_KEYS = %w[prompt attachments model thinking_level resume_launch].freeze

  before_action :load_placement

  rescue_from BrokerClient::Unconfirmed do
    Rails.logger.warn("Broker did not confirm hosted session wake request")
    render_error("broker_unconfirmed", 502)
  end

  rescue_from HostedPlacement::Conflict, SessionInvocation::Conflict do
    render_error("operation_conflict", 409)
  end

  rescue_from HostedPlacement::ResumeLaunchRequired do
    render json: {
      error: "resume_launch_required",
      message: ErrorPresenter.message_for("resume_launch_required")
    }, status: :conflict
  end

  def index
    render json: {
      session_id: @placement.session_id,
      invocations: scoped_invocations.order(:id).map(&:as_api_json)
    }
  end

  def create
    return render_error("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?

    body = parse_invocation_body
    return render_error("invalid_request", 400) unless body

    if @placement.ended?
      return render json: {
        error: "session_ended",
        reason: "Session has ended and cannot accept new invocations"
      }, status: :conflict
    end

    if @placement.archived?
      policy = resolve_archived_reinvocation_policy
      unless policy == "resume"
        return render json: {
          error: "session_archived",
          reason: "Session is archived and re-invocation is disabled"
        }, status: :conflict
      end

      resumed_from_archive = true
      durable_transcript = SessionTranscript.read_for(
        session_id: @placement.session_id,
        owner: @owner,
        broker_id: configuration.broker_id
      )
      previous_harness_id = @placement.harness_id
      if body["resume_launch"]
        launch = HostedLaunch.new(body["resume_launch"], configuration)
        replacement = HostedPlacement.reserve!(launch, bindings.merge(launch.scope_bindings))
        replacement.record_result!(broker.launch_harness(body["resume_launch"]))
        @placement = replacement
      else
        @placement = @placement.resume_from_archive!(@placement.slice(*HostedPlacement::SCOPE_FIELDS))
      end
    else
      resumed_from_archive = false
      durable_transcript = nil
      previous_harness_id = wake_if_suspended!(body["resume_launch"])
    end

    sandbox_woken = false
    if @placement.sandbox_suspended?
      SessionEvent.append!(
        placement: @placement,
        event_type: "state_change",
        payload: {
          "state" => "waking",
          "phase" => "waking_sandbox",
          "message" => "Waking sandbox…"
        }
      )
      SessionLifecycleService.wake_sandbox!(placement: @placement, reason: "invocation")
      sandbox_woken = true
    end

    if @placement.interface == "tui"
      return render json: {
        error: "interface_mismatch",
        current_interface: @placement.interface,
        reason: "Session is running in TUI mode; suspend and resume with a structured interface before submitting invocations."
      }, status: :conflict
    end

    @placement.touch_activity!(harness: true, sandbox: @placement.sandbox_id.present?)

    previous_model_id = @placement.model_id
    if body["model"].present? && @placement.harness_id.present? && body["model"] != @placement.model_id
      begin
        broker.switch_harness_model(@placement.harness_id, model_id: body["model"])
        @placement.update!(model_id: body["model"])
      rescue BrokerClient::RequestRejected => error
        return render json: {
          error: error.message,
          message: "Model '#{body["model"]}' is not allowed for this session."
        }, status: error.status
      end
    end

    invocation = InvocationBridge.submit do
      invocation = SessionInvocation.submit!(
        placement: @placement,
        prompt: body.fetch("prompt"),
        attachments: body["attachments"] || [],
        model: body["model"],
        thinking_level: body["thinking_level"],
        resumed_from: previous_harness_id
      )

      SessionTranscript.append!(
        placement: @placement,
        role: "user",
        content: invocation.prompt,
        invocation_id: invocation.invocation_id,
        harness: @placement.harness
      )

      if previous_harness_id || sandbox_woken
        event_payload = {
          "state" => "running",
          "phase" => "running",
          "resumed" => previous_harness_id.present?,
          "sandbox_woken" => sandbox_woken,
          "harness_id" => @placement.harness_id
        }
        event_payload["resumed_from"] = previous_harness_id if previous_harness_id
        if resumed_from_archive
          event_payload["resumed_from_archive"] = true
          event_payload["sandbox_id"] = @placement.sandbox_id
          event_payload["sandbox_endpoint_id"] = @placement.sandbox_endpoint_id
          event_payload["transcript_entries"] = durable_transcript.size
        end
        SessionEvent.append!(
          placement: @placement,
          event_type: "state_change",
          invocation_id: invocation.invocation_id,
          payload: event_payload
        )
      end

      if InvocationBridge.enabled?(configuration)
        InvocationBridge.dispatch!(
          placement: @placement,
          invocation: invocation,
          configuration: configuration,
          previous_model_id: previous_model_id
        )
      end

      invocation
    end

    response_payload = invocation.as_api_json
    if resumed_from_archive
      response_payload = response_payload.merge(
        "resumed_from_archive" => true,
        "sandbox_id" => @placement.sandbox_id,
        "sandbox_endpoint_id" => @placement.sandbox_endpoint_id,
        "transcript_entries" => durable_transcript.size
      )
    end
    if sandbox_woken
      response_payload = response_payload.merge(
        "sandbox_woken" => true,
        "sandbox_id" => @placement.sandbox_id,
        "sandbox_endpoint_id" => @placement.sandbox_endpoint_id
      )
    end
    render json: response_payload, status: :created
  end

  def cancel
    invocation = scoped_invocations.find_by(invocation_id: request.path_parameters.fetch(:invocation_id))
    return render_error("unknown_invocation", 404) unless invocation

    was_cancelled = invocation.status == "cancelled"
    invocation.cancel!
    InvocationBridge.cancel!(invocation.invocation_id)

    unless was_cancelled
      SessionTranscript.append!(
        placement: @placement,
        role: "event",
        content: "Invocation #{invocation.invocation_id} cancelled",
        invocation_id: invocation.invocation_id,
        harness: @placement.harness
      )
      SessionEvent.append!(
        placement: @placement,
        event_type: "state_change",
        invocation_id: invocation.invocation_id,
        payload: {
          "state" => "cancelled",
          "invocation_id" => invocation.invocation_id
        }
      )
    end

    render json: invocation.as_api_json
  end

  private

  def resolve_archived_reinvocation_policy
    template = if configuration.catalog
      begin
        resolved = configuration.catalog.verify_binding!(
          project: @placement.project,
          compartment: @placement.compartment,
          repository: @placement.repository,
          template: @placement.template_name
        )
        resolved.template
      rescue TemplateCatalog::Error
        nil
      end
    end

    LifecycleThresholds.resolve(template: template)[:archived_session_reinvocation_policy]
  end

  def wake_if_suspended!(resume_launch)
    if %w[starting running stopping].include?(@placement.status) && resume_launch && @placement.harness_id.present?
      begin
        live = broker.show_harness(@placement.harness_id)
        @placement.record_result!(live) if live["status"] && live["status"] != @placement.status
      rescue BrokerClient::Unconfirmed, HostedPlacement::Conflict
        nil
      end
      if @placement.status == "stopping"
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5.0
        while @placement.status == "stopping" && Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
          sleep 0.4
          begin
            live = broker.show_harness(@placement.harness_id)
            @placement.record_result!(live) if live["status"] && live["status"] != @placement.status
          rescue BrokerClient::Unconfirmed, HostedPlacement::Conflict
            break
          end
        end
      end
    end

    if HostedPlacement::TERMINAL_STATUSES.include?(@placement.status) || @placement.harness_id.blank?
      previous_harness_id = @placement.harness_id
      if resume_launch
        launch = HostedLaunch.new(resume_launch, configuration)
        replacement = HostedPlacement.reserve!(launch, bindings.merge(launch.scope_bindings))
        SessionEvent.append!(
          placement: @placement,
          event_type: "state_change",
          payload: {
            "state" => "waking",
            "phase" => "waking_harness",
            "message" => "Waking harness…"
          }
        )
        begin
          replacement.record_result!(broker.launch_harness(resume_launch))
        rescue BrokerClient::Unconfirmed, BrokerClient::RequestRejected, HostedPlacement::Conflict
          replacement.destroy if replacement.persisted? && replacement.harness_id.blank?
          raise
        end
        @placement = replacement
      else
        @placement = @placement.resume_for_invocation!(@placement.slice(*HostedPlacement::SCOPE_FIELDS))
      end
      previous_harness_id
    elsif @placement.status == "stopping"
      raise HostedPlacement::Conflict
    end
  end

  def scoped_invocations
    SessionInvocation.where(owner: @owner, broker_id: configuration.broker_id, session_id: @placement.session_id)
  end

  def parse_invocation_body
    bytes = request.body.read(MAX_INVOCATION_BYTES + 1)
    return nil if bytes.nil? || bytes.bytesize > MAX_INVOCATION_BYTES

    parsed = JSON.parse(bytes, allow_comments: false, allow_duplicate_key: false, max_nesting: 16)
    return nil unless parsed.is_a?(Hash) && (parsed.keys - ALLOWED_KEYS).empty?

    prompt = parsed["prompt"]
    return nil unless prompt.is_a?(String) && !prompt.strip.empty?

    if parsed.key?("attachments") && !parsed["attachments"].nil?
      attachments = parsed["attachments"]
      return nil unless attachments.is_a?(Array) && attachments.size <= MAX_ATTACHMENTS && attachments.all? { |item| item.is_a?(Hash) }
    end

    if parsed.key?("model") && !parsed["model"].nil?
      return nil unless parsed["model"].is_a?(String) && HostedLaunch::MODEL_ID.match?(parsed["model"])
    end

    if parsed.key?("thinking_level") && !parsed["thinking_level"].nil?
      return nil unless parsed["thinking_level"].is_a?(String) && SessionInvocation::THINKING_LEVEL_PATTERN.match?(parsed["thinking_level"])
    end

    if parsed.key?("resume_launch") && !parsed["resume_launch"].nil?
      return nil unless parsed["resume_launch"].is_a?(String) && !parsed["resume_launch"].empty?
    end

    parsed
  rescue JSON::ParserError
    nil
  end
end
