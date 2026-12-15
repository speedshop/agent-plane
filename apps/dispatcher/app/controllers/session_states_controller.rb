require "json"

class SessionStatesController < OperatorController
  MAX_BODY_BYTES = 16 * 1024
  MAX_INVOCATION_ID_BYTES = 128
  MAX_REASON_BYTES = 2048
  ALLOWED_KEYS = %w[state invocation_id reason].freeze

  def create
    placement = confirmed_placements.where(session_id: session_id).order(:id).last
    return render_error("unknown_session", 404) unless placement
    return render_error("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?

    body = parse_body
    return render_error("invalid_request", 400) unless body

    state = body["state"]
    return render_error("invalid_state", 422) unless SessionState::ALLOWED_STATES.include?(state)

    result = StateHookService.ingest!(
      placement: placement,
      state: state,
      invocation_id: body["invocation_id"],
      reason: body["reason"]
    )
    render json: {session_id: session_id, current: result.fetch("state").as_api_json}, status: :created
  end

  def show
    return render_error("invalid_request", 400) unless request.query_string.empty?

    scope = scoped_states
    return render_error("unknown_session", 404) unless session_readable?(session_id, has_records: scope.exists?)

    records = scope.order(:id).to_a
    render json: {
      session_id: session_id,
      current: records.last&.as_api_json,
      history: records.map(&:as_api_json)
    }
  end

  private

  def session_id
    request.path_parameters.fetch(:session_id)
  end

  def session_exists?
    confirmed_placements.exists?(session_id: session_id)
  end

  def scoped_states
    SessionState.where(owner: @owner, broker_id: configuration.broker_id, session_id: session_id)
  end

  def bindings
    configuration.launch_bindings.except("aud").merge("broker_id" => configuration.broker_id, "owner" => @owner)
  end

  def parse_body
    bytes = request.body.read(MAX_BODY_BYTES + 1)
    return nil if bytes.nil? || bytes.bytesize > MAX_BODY_BYTES

    parsed = JSON.parse(bytes, allow_comments: false, allow_duplicate_key: false, max_nesting: 4)
    return nil unless parsed.is_a?(Hash)
    return nil unless (parsed.keys - ALLOWED_KEYS).empty?
    return nil unless parsed["state"].is_a?(String)

    invocation_id = parsed["invocation_id"]
    if !invocation_id.nil? && !(invocation_id.is_a?(String) && !invocation_id.empty? && invocation_id.bytesize <= MAX_INVOCATION_ID_BYTES)
      return nil
    end

    reason = parsed["reason"]
    if !reason.nil? && !(reason.is_a?(String) && reason.bytesize <= MAX_REASON_BYTES)
      return nil
    end

    parsed
  rescue JSON::ParserError
    nil
  end
end
