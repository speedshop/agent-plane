class AllowClientToolRequestInSessionEvents < ActiveRecord::Migration[8.1]
  def change
    remove_check_constraint :session_events,
      "event_type IN ('text_delta', 'thinking_delta', 'tool_call', 'tool_result', 'thread_title', 'state_change', 'invocation_complete', 'error')",
      name: "session_events_event_type_allowed"

    add_check_constraint :session_events,
      "event_type IN ('text_delta', 'thinking_delta', 'tool_call', 'tool_result', 'thread_title', 'state_change', 'invocation_complete', 'error', 'client_tool_request')",
      name: "session_events_event_type_allowed"
  end
end
