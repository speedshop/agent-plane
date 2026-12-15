require "json"

class SessionInvocationsController < OperatorController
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

    previous_harness_id = wake_if_suspended!(body["resume_launch"])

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

    if previous_harness_id
      SessionEvent.append!(
        placement: @placement,
        event_type: "state_change",
        invocation_id: invocation.invocation_id,
        payload: {
          "state" => "running",
          "resumed" => true,
          "resumed_from" => previous_harness_id,
          "harness_id" => @placement.harness_id
        }
      )
    end

    if InvocationBridge.enabled?(configuration)
      InvocationBridge.dispatch!(
        placement: @placement,
        invocation: invocation,
        configuration: configuration
      )
    end

    render json: invocation.as_api_json, status: :created
  end

  def cancel
    invocation = scoped_invocations.find_by(invocation_id: request.path_parameters.fetch(:invocation_id))
    return render_error("unknown_invocation", 404) unless invocation

    was_cancelled = invocation.status == "cancelled"
    invocation.cancel!
    InvocationBridge.cancel!(invocation.invocation_id)

    unless was_cancelled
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

  def wake_if_suspended!(resume_launch)
    if HostedPlacement::TERMINAL_STATUSES.include?(@placement.status)
      previous_harness_id = @placement.harness_id
      if resume_launch
        launch = HostedLaunch.new(resume_launch, configuration)
        replacement = HostedPlacement.reserve!(launch, bindings.merge(launch.scope_bindings))
        replacement.record_result!(broker.launch_harness(resume_launch))
        @placement = replacement
      else
        @placement = @placement.resume_for_invocation!(@placement.slice(*HostedPlacement::SCOPE_FIELDS))
      end
      previous_harness_id
    elsif @placement.status == "stopping" || resume_launch
      raise HostedPlacement::Conflict
    end
  end

  def load_placement
    @placement = placements.where(session_id: request.path_parameters.fetch(:session_id)).order(:id).last
    render_error("unknown_session", 404) unless @placement
  end

  def placements
    confirmed_placements
  end

  def scoped_invocations
    SessionInvocation.where(owner: @owner, broker_id: configuration.broker_id, session_id: @placement.session_id)
  end

  def bindings
    configuration.launch_bindings.except("aud").merge("broker_id" => configuration.broker_id, "owner" => @owner)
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
