# frozen_string_literal: true

require "json"
require "net/http"
require "uri"

class DispatcherSyncService
  def self.sync_access_request!(access_request)
    new.sync_access_request!(access_request)
  end

  def sync_access_request!(access_request)
    base_url = ENV["BROKER_DISPATCHER_URL"].to_s.strip
    return if base_url.empty?

    uri = URI.join("#{base_url.chomp("/")}/", "v1/sessions/#{access_request.session_id}/access_requests")
    return unless %w[http https].include?(uri.scheme)

    payload = {
      "request_id" => access_request.request_id,
      "status" => access_request.status,
      "approval_url" => access_request.approval_url,
      "capability" => access_request.capability,
      "tool_name" => access_request.tool_name,
      "expires_at" => access_request.expires_at&.utc&.iso8601(6),
      "decided_at" => access_request.decided_at&.utc&.iso8601(6),
      "reason" => reason_for(access_request.status)
    }.compact

    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = uri.scheme == "https"
    http.open_timeout = 2
    http.read_timeout = 5

    req = Net::HTTP::Post.new(uri.request_uri)
    req["Content-Type"] = "application/json"
    req["Accept"] = "application/json"
    token = ENV["BROKER_DISPATCHER_TOKEN"].to_s.strip
    req["Authorization"] = "Bearer #{token}" unless token.empty?
    req.body = JSON.generate(payload)

    resp = http.request(req)
    unless resp.code.to_i.between?(200, 299)
      Rails.logger.warn("DispatcherSyncService returned HTTP #{resp.code} for #{access_request.request_id}")
    end
  rescue StandardError => e
    Rails.logger.warn("DispatcherSyncService failed for #{access_request.request_id}: #{e.class}: #{e.message}")
  end

  private

  def reason_for(status)
    case status
    when "pending" then "approval_required"
    when "approved" then "access_request_approved"
    when "denied" then "access_request_denied"
    when "expired" then "access_request_expired"
    else "access_request_#{status}"
    end
  end
end
