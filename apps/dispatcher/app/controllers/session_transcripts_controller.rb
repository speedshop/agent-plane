require "json"

class SessionTranscriptsController < OperatorController
  PAGE_SIZE = 100
  MAX_BODY_BYTES = 512 * 1024
  ALLOWED_KEYS = %w[kind payload sequence].freeze

  rescue_from TranscriptEntry::Conflict do
    render_error("operation_conflict", 409)
  end

  def create
    return render_error("unknown_session", 404) unless session_exists?
    return render_error("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?

    body = parse_body
    return render_error("invalid_request", 400) unless body

    entry = TranscriptEntry.append!(
      owner: @owner,
      broker_id: configuration.broker_id,
      session_id: session_id,
      kind: body.fetch("kind"),
      payload: body.fetch("payload"),
      sequence: body["sequence"]
    )
    render json: entry.as_api_json, status: :created
  end

  def show
    return render_error("invalid_request", 400) unless (request.query_parameters.keys - ["after"]).empty?

    after = request.query_parameters["after"]
    if !after.nil? && !(after.is_a?(String) && /\A[0-9]+\z/.match?(after))
      return render_error("invalid_request", 400)
    end

    scope = scoped_entries
    durable_scope = scoped_durable_entries
    has_entries = scope.exists?
    has_durable = durable_scope.exists?
    return render_error("unknown_session", 404) unless session_readable?(session_id, has_records: has_entries || has_durable)

    active_scope = has_entries ? scope : durable_scope
    query = after ? active_scope.where("sequence > ?", after.to_i) : active_scope
    entries = query.order(:sequence).limit(PAGE_SIZE + 1).to_a
    if entries.size > PAGE_SIZE
      entries.pop
      next_after = entries.last.sequence
    end

    render json: {
      session_id: session_id,
      entries: entries.map(&:as_api_json),
      next_after: next_after
    }
  end

  def export
    return render_error("invalid_request", 400) unless request.query_string.empty?

    has_records = scoped_entries.exists? || scoped_durable_entries.exists?
    return render_error("unknown_session", 404) unless session_readable?(session_id, has_records: has_records)

    render json: TranscriptExporter.export(
      owner: @owner,
      broker_id: configuration.broker_id,
      session_id: session_id,
      configuration: configuration
    )
  end

  private

  def session_id
    request.path_parameters.fetch(:session_id)
  end

  def session_exists?
    confirmed_placements.exists?(session_id: session_id)
  end

  def scoped_entries
    TranscriptEntry.where(owner: @owner, broker_id: configuration.broker_id, session_id: session_id)
  end

  def scoped_durable_entries
    SessionTranscript.where(owner: @owner, broker_id: configuration.broker_id, session_id: session_id)
  end

  def bindings
    configuration.launch_bindings.except("aud").merge("broker_id" => configuration.broker_id, "owner" => @owner)
  end

  def parse_body
    bytes = request.body.read(MAX_BODY_BYTES + 1)
    return nil if bytes.nil? || bytes.bytesize > MAX_BODY_BYTES

    parsed = JSON.parse(bytes, allow_comments: false, allow_duplicate_key: false, max_nesting: 16)
    return nil unless parsed.is_a?(Hash)
    return nil unless (parsed.keys - ALLOWED_KEYS).empty?

    kind = parsed["kind"]
    return nil unless kind.is_a?(String) && TranscriptEntry::KIND_PATTERN.match?(kind)
    return nil unless parsed.key?("payload") && !parsed["payload"].nil?

    sequence = parsed["sequence"]
    return nil if !sequence.nil? && !(sequence.is_a?(Integer) && sequence >= 0)

    parsed
  rescue JSON::ParserError
    nil
  end
end
