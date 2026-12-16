require "json"

class SessionEvent < ActiveRecord::Base
  EVENT_TYPES = %w[
    text_delta
    thinking_delta
    tool_call
    tool_result
    thread_title
    state_change
    invocation_complete
    error
  ].freeze
  MAX_APPEND_ATTEMPTS = 5

  def self.append!(placement:, event_type:, payload: {}, invocation_id: nil)
    append_batch!(
      placement: placement,
      entries: [{event_type: event_type, payload: payload, invocation_id: invocation_id}]
    ).first
  end

  def self.append_batch!(placement:, entries:)
    attempts = 0
    begin
      transaction do
        next_sequence = where(broker_id: placement.broker_id, session_id: placement.session_id).maximum(:sequence).to_i
        invocation_ids = entries.filter_map { |entry| entry[:invocation_id] }.uniq
        invocations_by_id = if invocation_ids.empty?
          {}
        else
          SessionInvocation.where(
            owner: placement.owner,
            broker_id: placement.broker_id,
            session_id: placement.session_id,
            invocation_id: invocation_ids
          ).index_by(&:invocation_id)
        end
        entries.map do |entry|
          next_sequence += 1
          event = create!(
            owner: placement.owner,
            broker_id: placement.broker_id,
            session_id: placement.session_id,
            invocation_id: entry[:invocation_id],
            sequence: next_sequence,
            event_type: entry[:event_type],
            harness: placement.harness,
            payload_json: JSON.generate(entry[:payload] || {})
          )
          sync_invocation!(placement, event, entry[:payload] || {}, invocations_by_id: invocations_by_id)
          event
        end
      end
    rescue ActiveRecord::RecordNotUnique
      attempts += 1
      raise if attempts >= MAX_APPEND_ATTEMPTS

      retry
    end
  end

  def self.sync_invocation!(placement, event, payload, invocations_by_id: nil)
    return unless event.invocation_id

    invocation = if invocations_by_id
      invocations_by_id[event.invocation_id]
    else
      SessionInvocation.find_by(
        owner: placement.owner,
        broker_id: placement.broker_id,
        session_id: placement.session_id,
        invocation_id: event.invocation_id
      )
    end
    return unless invocation

    previous_status = invocation.status
    invocation.apply_event!(event.event_type, payload, locked: !invocations_by_id.nil?)

    if SessionInvocation::ACTIVE_STATUSES.include?(previous_status) &&
        SessionInvocation::TERMINAL_STATUSES.include?(invocation.status)
      persist_completion_transcript!(placement, invocation, payload)
    end
  end

  def self.persist_completion_transcript!(placement, invocation, payload)
    already_saved = SessionTranscript.where(
      session_id: placement.session_id,
      owner: placement.owner,
      broker_id: placement.broker_id,
      invocation_id: invocation.invocation_id,
      role: %w[assistant event]
    ).exists?
    return if already_saved

    text = payload["content"] || payload["text"] || payload["output"]
    if text.is_a?(String) && !text.empty?
      SessionTranscript.append!(
        placement: placement,
        role: "assistant",
        content: text,
        invocation_id: invocation.invocation_id,
        harness: placement.harness
      )
    else
      reason = payload["reason"] || payload["message"]
      summary = reason.present? ? "Invocation #{invocation.invocation_id} #{invocation.status}: #{reason}" : "Invocation #{invocation.invocation_id} #{invocation.status}"
      SessionTranscript.append!(
        placement: placement,
        role: "event",
        content: summary,
        invocation_id: invocation.invocation_id,
        harness: placement.harness
      )
    end
  end
  private_class_method :persist_completion_transcript!

  def payload
    JSON.parse(payload_json)
  end

  def as_api_json
    {
      "sequence" => sequence,
      "session_id" => session_id,
      "invocation_id" => invocation_id,
      "type" => event_type,
      "harness" => harness,
      "payload" => payload,
      "created_at" => created_at&.iso8601(6)
    }
  end

  def to_sse_frame
    "id: #{sequence}\nevent: #{event_type}\ndata: #{JSON.generate(as_api_json)}\n\n"
  end
end
