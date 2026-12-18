# frozen_string_literal: true

class StateHookService
  class InvalidState < StandardError; end

  class << self
    def ingest!(placement:, state:, invocation_id: nil, reason: nil, harness: nil, summary: nil, extra_payload: {})
      unless SessionState::ALLOWED_STATES.include?(state)
        raise InvalidState, "Unsupported state: #{state.inspect}"
      end

      state_record = SessionState.record!(
        owner: placement.owner,
        broker_id: placement.broker_id,
        session_id: placement.session_id,
        state: state,
        invocation_id: invocation_id,
        reason: reason
      )

      effective_harness = harness.presence || placement.harness
      event_payload = {
        "state" => state,
        "invocation_id" => invocation_id,
        "reason" => reason,
        "harness" => effective_harness,
        "summary" => summary
      }.merge(extra_payload.is_a?(Hash) ? extra_payload.transform_keys(&:to_s) : {}).compact

      event = SessionEvent.append!(
        placement: placement,
        event_type: "state_change",
        invocation_id: valid_invocation_id?(invocation_id) ? invocation_id : nil,
        payload: event_payload
      )

      placement.touch_activity!(harness: true)

      notification = NotificationDispatcher.dispatch!(
        session_id: placement.session_id,
        invocation_id: invocation_id,
        state: state,
        reason: reason,
        harness: effective_harness,
        summary: summary,
        project: placement.project,
        compartment: placement.compartment,
        approval_url: event_payload["approval_url"],
        capability: event_payload["capability"],
        tool_name: event_payload["tool_name"],
        request_id: event_payload["request_id"]
      )

      {
        "state" => state_record,
        "event" => event,
        "notification" => notification
      }
    end

    private

    def valid_invocation_id?(value)
      value.is_a?(String) && OperatorJws.id?(value)
    end
  end
end
