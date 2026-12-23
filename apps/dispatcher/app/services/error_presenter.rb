# frozen_string_literal: true

class ErrorPresenter
  RUBY_CLASS_PATTERN = /[A-Z][a-z]+::[A-Z]/
  FALLBACK_MESSAGE = "An internal session error occurred. Please retry."

  CODE_MESSAGES = {
    "broker_unconfirmed" => "Could not confirm the session with the Agent Plane broker. Please retry.",
    "provisioner_unconfirmed" => "Could not confirm placement with the compute provisioner. Please retry.",
    "capacity_exhausted" => "Cluster capacity is currently exhausted. Suspend or end an idle session and try again.",
    "no_qualifying_surface" => "No compute surface matches this template. Check its placement settings against the available surfaces.",
    "invalid_lease" => "Workspace or harness placement lease was rejected by the provisioner.",
    "resume_launch_required" => "This session is suspended and requires a signed resume launch token to wake.",
    "operation_conflict" => "Session state changed concurrently; please refresh and retry.",
    "launch_not_authorized" => "This session launch was not authorized by policy.",
    "unknown_session" => "The requested session could not be found.",
    "unknown_harness" => "The requested harness could not be found.",
    "pane_unavailable" => "The harness pane is currently unavailable. Please retry.",
    "workspace_startup_failed" => "The workspace sandbox failed to start."
  }.freeze

  class << self
    def message_for(code)
      CODE_MESSAGES.fetch(code.to_s, FALLBACK_MESSAGE)
    end

    def present(error)
      case error
      when BrokerClient::Unconfirmed
        message_for("broker_unconfirmed")
      when BrokerClient::RequestRejected
        base = CODE_MESSAGES[error.message.to_s]
        if base && error.detail.present?
          sanitize("#{base} (#{error.detail})")
        elsif base
          base
        else
          sanitize(error.message)
        end
      when HostedPlacement::ResumeLaunchRequired
        message_for("resume_launch_required")
      when HostedPlacement::Conflict, SessionInvocation::Conflict
        if error.respond_to?(:status) && error.status.present? && error.message.present? && !RUBY_CLASS_PATTERN.match?(error.message)
          sanitize(error.message)
        else
          message_for("operation_conflict")
        end
      when OperatorJws::Invalid
        message_for("launch_not_authorized")
      when String
        sanitize(error)
      else
        sanitize(error&.message)
      end
    end

    def sanitize(raw)
      text = raw.to_s.strip
      return FALLBACK_MESSAGE if text.empty?
      return CODE_MESSAGES[text] if CODE_MESSAGES.key?(text)
      return FALLBACK_MESSAGE if RUBY_CLASS_PATTERN.match?(text)

      text
    end
  end
end
