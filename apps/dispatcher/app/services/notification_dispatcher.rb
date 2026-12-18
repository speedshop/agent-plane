# frozen_string_literal: true

require "httpx"
require "json"
require "uri"

class NotificationDispatcher
  DEFAULT_NOTIFY_STATES = %w[needs_approval needs_input failed finished].freeze

  STATE_PRIORITIES = {
    "needs_approval" => "high",
    "failed" => "high",
    "needs_input" => "default",
    "finished" => "default",
    "running" => "low"
  }.freeze

  STATE_TAGS = {
    "needs_approval" => "warning,agent-plane",
    "failed" => "x,agent-plane",
    "needs_input" => "speech_balloon,agent-plane",
    "finished" => "white_check_mark,agent-plane",
    "running" => "rocket,agent-plane"
  }.freeze

  class << self
    def configured?
      notify_url.present?
    end

    def notify_url
      ENV["DISPATCHER_NOTIFY_URL"].to_s.strip
    end

    def notify_token
      ENV["DISPATCHER_NOTIFY_TOKEN"].to_s.strip
    end

    def notify_states
      raw = ENV["DISPATCHER_NOTIFY_STATES"].to_s.strip
      return DEFAULT_NOTIFY_STATES if raw.empty?

      raw.split(",").map(&:strip).reject(&:empty?)
    end

    def should_notify?(state)
      configured? && notify_states.include?(state.to_s)
    end

    def dispatch!(session_id:, state:, invocation_id: nil, reason: nil, harness: nil, summary: nil, project: nil, compartment: nil, approval_url: nil, capability: nil, tool_name: nil, request_id: nil)
      return {"configured" => false, "dispatched" => false} unless configured?
      return {"configured" => true, "dispatched" => false, "skipped" => true} unless notify_states.include?(state.to_s)

      uri = URI.parse(notify_url)
      unless %w[http https].include?(uri.scheme)
        Rails.logger.warn("NotificationDispatcher ignored unsupported URL scheme: #{uri.scheme.inspect}")
        return {"configured" => true, "dispatched" => false, "error" => "unsupported_scheme"}
      end

      label = project.present? ? project : session_id.to_s[0, 8]
      action_label = tool_name.presence || capability.presence
      title = if state.to_s == "needs_approval" && action_label.present?
        "Approve #{action_label} (#{label})"
      else
        "Agent Plane: #{state} (#{label})"
      end
      priority = STATE_PRIORITIES.fetch(state.to_s, "default")
      tags = STATE_TAGS.fetch(state.to_s, "agent-plane")

      payload = {
        "session_id" => session_id,
        "invocation_id" => invocation_id,
        "state" => state.to_s,
        "reason" => reason,
        "harness" => harness,
        "summary" => summary,
        "project" => project,
        "compartment" => compartment,
        "approval_url" => approval_url,
        "capability" => capability,
        "tool_name" => tool_name,
        "request_id" => request_id,
        "timestamp" => Time.current.utc.iso8601(6)
      }.compact

      headers = {
        "Content-Type" => "application/json",
        "Accept" => "application/json",
        "Title" => title,
        "Priority" => priority,
        "Tags" => tags
      }
      if approval_url.present? && approval_url.match?(%r{\Ahttps?://\S+\z})
        headers["Click"] = approval_url
        headers["Actions"] = "view, Review & Approve, #{approval_url}"
      end
      headers["Authorization"] = "Bearer #{notify_token}" if notify_token.present?

      session = HTTPX.with(
        timeout: {connect_timeout: 2, total_request_timeout: 5},
        headers: headers
      )
      response = session.post(uri, json: payload)
      if response.respond_to?(:error) && response.error
        Rails.logger.warn("NotificationDispatcher failed for #{session_id}: #{response.error.class}: #{response.error.message}")
        return {"configured" => true, "dispatched" => false, "error" => response.error.class.name}
      end

      status = response.respond_to?(:status) ? response.status : nil
      {"configured" => true, "dispatched" => status.is_a?(Integer) && status >= 200 && status < 300, "status" => status}
    rescue StandardError => error
      Rails.logger.warn("NotificationDispatcher failed for #{session_id}: #{error.class}: #{error.message}")
      {"configured" => true, "dispatched" => false, "error" => error.class.name}
    ensure
      session&.close
    end
  end
end
