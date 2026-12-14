require "json"

class SessionEventsController < OperatorController
  MAX_EVENT_BYTES = 1_048_576
  MAX_BATCH_SIZE = 100
  DEFAULT_LIMIT = 200
  MAX_LIMIT = 1000
  ALLOWED_EVENT_KEYS = %w[type event_type payload invocation_id].freeze

  before_action :load_placement

  def index
    after = parse_cursor
    return render_error("invalid_request", 400) unless after

    limit = parse_limit
    return render_error("invalid_request", 400) unless limit

    invocation_id = parse_invocation_id
    return render_error("invalid_request", 400) if invocation_id == :invalid

    relation = scoped_events.where("sequence > ?", after)
    if invocation_id
      relation = relation.where("invocation_id = ? OR invocation_id IS NULL", invocation_id)
    end

    if sse_request?
      events = relation.order(:sequence).limit(limit)
      response.headers["X-Accel-Buffering"] = "no"
      render plain: events.map(&:to_sse_frame).join, content_type: "text/event-stream; charset=utf-8"
    else
      events = relation.order(:sequence).limit(limit + 1).to_a
      has_more = events.size > limit
      events.pop if has_more
      render json: {
        session_id: @placement.session_id,
        events: events.map(&:as_api_json),
        last_sequence: events.last&.sequence || after,
        has_more: has_more
      }
    end
  end

  def create
    return render_error("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?

    parsed = parse_events_body
    return render_error("invalid_request", 400) unless parsed

    batch, entries = parsed
    created = SessionEvent.append_batch!(placement: @placement, entries: entries)

    if batch
      render json: {
        session_id: @placement.session_id,
        events: created.map(&:as_api_json),
        last_sequence: created.last.sequence
      }, status: :created
    else
      render json: created.first.as_api_json, status: :created
    end
  end

  private

  def load_placement
    @placement = placements.where(session_id: request.path_parameters.fetch(:session_id)).order(:id).last
    render_error("unknown_session", 404) unless @placement
  end

  def placements
    confirmed_placements
  end

  def scoped_events
    SessionEvent.where(owner: @owner, broker_id: configuration.broker_id, session_id: @placement.session_id)
  end

  def bindings
    configuration.launch_bindings.except("aud").merge("broker_id" => configuration.broker_id, "owner" => @owner)
  end

  def parse_cursor
    raw = request.query_parameters.key?("after") ? request.query_parameters["after"] : request.headers["Last-Event-ID"]
    return 0 if raw.nil? || raw == ""
    return nil unless raw.is_a?(String) && /\A[0-9]+\z/.match?(raw)

    raw.to_i
  end

  def parse_limit
    return DEFAULT_LIMIT unless request.query_parameters.key?("limit")

    raw = request.query_parameters["limit"]
    return nil unless raw.is_a?(String) && /\A[1-9][0-9]*\z/.match?(raw)

    value = raw.to_i
    value <= MAX_LIMIT ? value : nil
  end

  def parse_invocation_id
    return nil unless request.query_parameters.key?("invocation_id")

    raw = request.query_parameters["invocation_id"]
    return nil if raw.nil? || raw == ""
    return raw if raw.is_a?(String) && OperatorJws.id?(raw)

    :invalid
  end

  def sse_request?
    request.headers["Accept"].to_s.split(",").any? do |part|
      part.split(";").first.to_s.strip.casecmp?("text/event-stream")
    end
  end

  def parse_events_body
    bytes = request.body.read(MAX_EVENT_BYTES + 1)
    return nil if bytes.nil? || bytes.bytesize > MAX_EVENT_BYTES

    parsed = JSON.parse(bytes, allow_comments: false, allow_duplicate_key: false, max_nesting: 32)
    return nil unless parsed.is_a?(Hash)

    if parsed.keys == ["events"]
      list = parsed["events"]
      return nil unless list.is_a?(Array) && !list.empty? && list.size <= MAX_BATCH_SIZE

      entries = list.map { |item| normalize_event_entry(item) }
      return nil if entries.any?(&:nil?)

      [true, entries]
    else
      entry = normalize_event_entry(parsed)
      return nil unless entry

      [false, [entry]]
    end
  rescue JSON::ParserError
    nil
  end

  def normalize_event_entry(entry)
    return nil unless entry.is_a?(Hash) && (entry.keys - ALLOWED_EVENT_KEYS).empty?

    event_type = entry["type"] || entry["event_type"]
    return nil unless event_type.is_a?(String) && SessionEvent::EVENT_TYPES.include?(event_type)

    payload = entry.key?("payload") && !entry["payload"].nil? ? entry["payload"] : {}
    return nil unless payload.is_a?(Hash)

    invocation_id = entry["invocation_id"]
    return nil unless invocation_id.nil? || OperatorJws.id?(invocation_id)

    {event_type: event_type, payload: payload, invocation_id: invocation_id}
  end
end
