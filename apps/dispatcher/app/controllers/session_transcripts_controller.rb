require "json"

class SessionTranscriptsController < SessionResourcesController
  PAGE_SIZE = 100
  MESSAGE_PAGE_BYTES = 1024 * 1024
  MESSAGE_ROLES = {
    "user_prompt" => "user", "user_message" => "user",
    "assistant_message" => "assistant", "assistant_text" => "assistant"
  }.freeze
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
    view = request.query_parameters["view"]
    unless (request.query_parameters.keys - %w[after view]).empty? && [nil, "messages"].include?(view)
      return render_error("invalid_request", 400)
    end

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
    return render_messages(query) if view == "messages"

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

  def render_messages(query)
    scope = if query.klass == TranscriptEntry
      query.where(kind: MESSAGE_ROLES.keys)
    else
      query.where(role: %w[user assistant])
    end
    entries = []
    bytes = 0
    rows = scope.order(:sequence).limit(PAGE_SIZE + 1).to_a
    next_after = rows[PAGE_SIZE - 1].sequence if rows.size > PAGE_SIZE
    rows.first(PAGE_SIZE).each_with_index do |entry, index|
      message = transcript_message(entry)
      next unless message

      bytes += message.to_json.bytesize
      if bytes > MESSAGE_PAGE_BYTES && entries.any?
        next_after = rows[index - 1].sequence
        break
      end
      entries << message
    end
    render json: {session_id: session_id, entries: entries, next_after: next_after}
  end

  def transcript_message(entry)
    if entry.is_a?(TranscriptEntry)
      payload = entry.decrypted_payload
      return unless payload.is_a?(Hash)

      role = MESSAGE_ROLES.fetch(entry.kind)
      text = payload["prompt"] || payload["text"] || payload["content"]
    else
      role = entry.role
      text = entry.decrypted_content
    end
    {sequence: entry.sequence, role: role, content: text} if text.is_a?(String) && !text.empty?
  end

  def scoped_entries
    TranscriptEntry.where(owner: @owner, broker_id: configuration.broker_id, session_id: session_id)
  end

  def scoped_durable_entries
    SessionTranscript.where(owner: @owner, broker_id: configuration.broker_id, session_id: session_id)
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
