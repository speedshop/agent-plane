require "json"

class SessionUsagesController < OperatorController
  MAX_BODY_BYTES = 4 * 1024

  def create
    return render_error("unknown_session", 404) unless session_exists?
    return render_error("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?

    deltas = parse_body
    return render_error("invalid_request", 400) unless deltas

    record = SessionUsage.record_delta!(
      owner: @owner,
      broker_id: configuration.broker_id,
      session_id: session_id,
      deltas: deltas
    )
    render json: record.as_api_json
  end

  def show
    return render_error("invalid_request", 400) unless request.query_string.empty?

    record = SessionUsage.find_by(owner: @owner, broker_id: configuration.broker_id, session_id: session_id)
    return render_error("unknown_session", 404) unless record || session_exists?

    render json: record ? record.as_api_json : SessionUsage.empty_json(session_id)
  end

  private

  def session_id
    request.path_parameters.fetch(:session_id)
  end

  def session_exists?
    confirmed_placements.exists?(session_id: session_id)
  end

  def bindings
    configuration.launch_bindings.except("aud").merge("broker_id" => configuration.broker_id, "owner" => @owner)
  end

  def parse_body
    bytes = request.body.read(MAX_BODY_BYTES + 1)
    return nil if bytes.nil? || bytes.bytesize > MAX_BODY_BYTES

    parsed = JSON.parse(bytes, allow_comments: false, allow_duplicate_key: false, max_nesting: 4)
    return nil unless parsed.is_a?(Hash) && !parsed.empty?
    return nil unless (parsed.keys - SessionUsage::COUNTERS).empty?
    return nil unless parsed.values.all? { |value| value.is_a?(Integer) && value >= 0 }

    parsed
  rescue JSON::ParserError
    nil
  end
end
