class TranscriptTurn
  attr_reader :blocks

  def self.from_events(events)
    turn = new
    events.each do |event|
      payload = event.payload
      turn.append(event.event_type, payload) if payload.is_a?(Hash)
    rescue JSON::ParserError
      next
    end
    turn
  end

  def initialize
    @blocks = []
    @tool_calls = []
    @tool_results = []
  end

  def append(type, payload)
    case type
    when "text_delta", "thinking_delta"
      append_text(type.delete_suffix("_delta"), payload["text"])
    when "tool_call"
      @tool_calls << payload
      blocks << payload.slice("call_id", "tool", "toolkit", "args").compact.merge("type" => type)
    when "tool_result"
      @tool_results << payload
      blocks << payload.slice("call_id", "tool", "toolkit", "output", "is_error").compact.merge("type" => type)
    when "error"
      blocks << {"type" => type, "message" => payload["message"]}.compact
    end
  end

  def persist!(placement:, invocation:, usage: nil)
    text = blocks.filter_map { |block| block["text"] if block["type"] == "text" }.join
    TranscriptEntry.append!(
      owner: placement.owner,
      broker_id: placement.broker_id,
      session_id: placement.session_id,
      kind: "assistant_message",
      payload: {
        "invocation_id" => invocation.invocation_id,
        "role" => "assistant",
        "text" => text,
        "tool_calls" => @tool_calls,
        "tool_results" => @tool_results,
        "blocks" => blocks,
        "usage" => usage.is_a?(Hash) ? usage.presence : nil,
        "model" => invocation.model,
        "harness" => invocation.harness
      }.compact
    )
    text
  end

  private

  def append_text(type, chunk)
    return unless chunk.is_a?(String) && !chunk.empty?

    if blocks.last && blocks.last["type"] == type
      blocks.last["text"] << chunk
    else
      blocks << {"type" => type, "text" => chunk.dup}
    end
  end
end
