require "json"

class TranscriptExporter
  SCHEMA = "agent-plane.transcript.v1".freeze

  def self.export(owner:, broker_id:, session_id:, configuration: nil)
    new(owner: owner, broker_id: broker_id, session_id: session_id, configuration: configuration).export
  end

  def initialize(owner:, broker_id:, session_id:, configuration: nil)
    @owner = owner
    @broker_id = broker_id
    @session_id = session_id
    @configuration = configuration
  end

  def export
    placement = HostedPlacement.where(owner: @owner, broker_id: @broker_id, session_id: @session_id).order(:id).last
    usage_record = SessionUsage.find_by(owner: @owner, broker_id: @broker_id, session_id: @session_id)
    events = SessionEvent.where(owner: @owner, broker_id: @broker_id, session_id: @session_id).order(:sequence).to_a
    events_by_invocation = events.group_by(&:invocation_id)

    raw_entries = load_raw_entries
    title = extract_title(events)
    exported_entries = build_entries(raw_entries, events_by_invocation)
    unless exported_entries.any? { |e| e["kind"] == "system_context" }
      reconstructed_ctx = SystemContextSnapshot.build(placement: placement, configuration: @configuration, require_catalog: false)
      if reconstructed_ctx.present?
        exported_entries.unshift(
          {
            "seq" => -1,
            "kind" => "system_context",
            "created_at" => placement&.created_at&.utc&.iso8601(6),
            "context" => reconstructed_ctx.merge("reconstructed" => true)
          }.compact
        )
      end
    end

    {
      "schema" => SCHEMA,
      "exported_at" => Time.current.utc.iso8601(6),
      "session" => build_session_metadata(placement, usage_record, raw_entries, exported_entries, title),
      "entries" => exported_entries
    }
  end

  private

  def load_raw_entries
    entries = TranscriptEntry.where(owner: @owner, broker_id: @broker_id, session_id: @session_id).order(:sequence).to_a
    return entries.map(&:as_api_json) if entries.any?

    SessionTranscript.where(owner: @owner, broker_id: @broker_id, session_id: @session_id).order(:sequence).map(&:as_api_json)
  end

  def extract_title(events)
    title_event = events.reverse.find { |e| e.event_type == "thread_title" }
    return nil unless title_event

    payload = parse_event_payload(title_event)
    title = payload["title"]
    title.is_a?(String) && !title.strip.empty? ? title.strip : nil
  end

  def build_session_metadata(placement, usage_record, raw_entries, exported_entries, title)
    first_prompt = raw_entries.find { |e| e["kind"] == "user_prompt" }
    first_assistant = raw_entries.find { |e| e["kind"] == "assistant_message" }
    sys_ctx = exported_entries.find { |e| e["kind"] == "system_context" }
    usage_json = usage_record ? usage_record.as_api_json.except("session_id") : nil

    {
      "id" => @session_id,
      "title" => title,
      "project" => placement&.project,
      "repository" => placement&.repository,
      "repositories" => placement&.repositories&.presence,
      "template" => sys_ctx&.dig("context", "template", "name"),
      "harness" => placement&.harness || first_assistant&.dig("payload", "harness"),
      "model" => placement&.model_id || first_prompt&.dig("payload", "model") || first_assistant&.dig("payload", "model"),
      "thinking_level" => first_prompt&.dig("payload", "thinking_level"),
      "created_at" => (placement&.created_at&.utc&.iso8601(6) || raw_entries.first&.dig("created_at")),
      "usage" => usage_json
    }.compact
  end

  def build_entries(raw_entries, events_by_invocation)
    raw_entries.map do |entry|
      seq = entry["sequence"]
      kind = entry["kind"]
      payload = entry["payload"].is_a?(Hash) ? entry["payload"] : {}
      created_at = entry["created_at"]

      case kind
      when "system_context"
        {
          "seq" => seq,
          "kind" => "system_context",
          "created_at" => created_at,
          "context" => payload
        }.compact
      when "user_prompt"
        {
          "seq" => seq,
          "kind" => "user_prompt",
          "invocation_id" => payload["invocation_id"],
          "created_at" => created_at,
          "prompt" => payload["prompt"],
          "attachments" => payload["attachments"]&.presence,
          "model" => payload["model"],
          "thinking_level" => payload["thinking_level"]
        }.compact
      when "assistant_message"
        inv_id = payload["invocation_id"]
        inv_events = inv_id ? (events_by_invocation[inv_id] || []) : []
        blocks = resolve_blocks(payload, inv_events)
        turn_usage = payload["usage"] || extract_turn_usage(inv_events)

        {
          "seq" => seq,
          "kind" => "assistant_turn",
          "invocation_id" => inv_id,
          "created_at" => created_at,
          "blocks" => blocks,
          "usage" => turn_usage,
          "model" => payload["model"],
          "harness" => payload["harness"]
        }.compact
      else
        {
          "seq" => seq,
          "kind" => kind,
          "created_at" => created_at,
          "payload" => payload
        }.compact
      end
    end
  end

  def resolve_blocks(payload, inv_events)
    if payload["blocks"].is_a?(Array)
      return payload["blocks"]
    end

    reconstructed = reconstruct_blocks_from_events(inv_events)
    return reconstructed if reconstructed.any?

    fallback = []
    text = payload["text"]
    fallback << {"type" => "text", "text" => text} if text.is_a?(String) && !text.empty?
    if payload["tool_calls"].is_a?(Array)
      payload["tool_calls"].each do |tc|
        next unless tc.is_a?(Hash)

        fallback << {
          "type" => "tool_call",
          "call_id" => tc["call_id"],
          "tool" => tc["tool"],
          "toolkit" => tc["toolkit"],
          "args" => tc["args"]
        }.compact
      end
    end
    fallback
  end

  def reconstruct_blocks_from_events(events)
    blocks = []
    events.each do |event|
      payload = parse_event_payload(event)
      case event.event_type
      when "thinking_delta"
        append_text_block(blocks, "thinking", payload["text"])
      when "text_delta"
        append_text_block(blocks, "text", payload["text"])
      when "tool_call"
        blocks << {
          "type" => "tool_call",
          "call_id" => payload["call_id"],
          "tool" => payload["tool"],
          "toolkit" => payload["toolkit"],
          "args" => payload["args"]
        }.compact
      when "tool_result"
        blocks << {
          "type" => "tool_result",
          "call_id" => payload["call_id"],
          "tool" => payload["tool"],
          "toolkit" => payload["toolkit"],
          "output" => payload["output"],
          "is_error" => payload["is_error"]
        }.compact
      when "error"
        blocks << {
          "type" => "error",
          "message" => payload["message"]
        }.compact
      end
    end
    blocks
  end

  def append_text_block(blocks, type, chunk)
    return unless chunk.is_a?(String) && !chunk.empty?

    if blocks.last && blocks.last["type"] == type
      blocks.last["text"] = +"#{blocks.last["text"]}#{chunk}"
    else
      blocks << {"type" => type, "text" => chunk.dup}
    end
  end

  def extract_turn_usage(events)
    complete = events.reverse.find { |e| e.event_type == "invocation_complete" }
    return nil unless complete

    usage = parse_event_payload(complete)["usage"]
    usage.is_a?(Hash) && usage.any? ? usage : nil
  end

  def parse_event_payload(event)
    parsed = JSON.parse(event.payload_json.to_s)
    parsed.is_a?(Hash) ? parsed : {}
  rescue JSON::ParserError
    {}
  end
end
