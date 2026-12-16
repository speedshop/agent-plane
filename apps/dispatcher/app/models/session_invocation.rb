require "json"
require "securerandom"

class SessionInvocation < ActiveRecord::Base
  STATUSES = %w[running needs_input needs_approval finished cancelled failed].freeze
  ACTIVE_STATUSES = %w[running needs_input needs_approval].freeze
  TERMINAL_STATUSES = %w[finished cancelled failed].freeze
  THINKING_LEVEL_PATTERN = /\A[a-z][a-z0-9_-]{0,31}\z/

  class Conflict < StandardError; end

  def self.submit!(placement:, prompt:, attachments: [], model: nil, thinking_level: nil, resumed_from: nil)
    create!(
      owner: placement.owner,
      broker_id: placement.broker_id,
      session_id: placement.session_id,
      invocation_id: SecureRandom.hex(16),
      harness_id: placement.harness_id,
      harness: placement.harness,
      prompt: prompt,
      model: model || placement.model_id,
      thinking_level: thinking_level,
      attachments_json: JSON.generate(attachments),
      status: "running",
      resumed_from: resumed_from
    )
  end

  def cancel!
    with_lock do
      return self if status == "cancelled"
      raise Conflict unless ACTIVE_STATUSES.include?(status)

      update!(status: "cancelled", cancelled_at: Time.current)
      self
    end
  end

  def apply_event!(event_type, payload, locked: false)
    return self unless %w[invocation_complete state_change].include?(event_type)

    apply = lambda do
      return self unless ACTIVE_STATUSES.include?(status)

      case event_type
      when "invocation_complete"
        final_status = %w[finished failed cancelled].include?(payload["status"]) ? payload["status"] : "finished"
        attrs = {status: final_status}
        attrs[:completed_at] = Time.current if final_status != "cancelled"
        attrs[:cancelled_at] = Time.current if final_status == "cancelled"
        update!(attrs)
      when "state_change"
        next_state = payload["state"]
        if STATUSES.include?(next_state) && next_state != status
          attrs = {status: next_state}
          attrs[:completed_at] = Time.current if %w[finished failed].include?(next_state)
          attrs[:cancelled_at] = Time.current if next_state == "cancelled"
          update!(attrs)
        end
      end
      self
    end

    locked ? apply.call : with_lock(&apply)
  end

  def attachments
    JSON.parse(attachments_json)
  end

  def as_api_json
    {
      "invocation_id" => invocation_id,
      "session_id" => session_id,
      "harness_id" => harness_id,
      "harness" => harness,
      "prompt" => prompt,
      "model" => model,
      "thinking_level" => thinking_level,
      "attachments" => attachments,
      "status" => status,
      "resumed_from" => resumed_from,
      "created_at" => created_at&.iso8601(6),
      "cancelled_at" => cancelled_at&.iso8601(6),
      "completed_at" => completed_at&.iso8601(6)
    }
  end
end
