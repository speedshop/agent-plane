# frozen_string_literal: true

class SessionAccessRequest < ActiveRecord::Base
  STATUSES = %w[pending approved denied expired consumed].freeze

  validates :owner, :broker_id, :session_id, :request_id, presence: true
  validates :status, inclusion: {in: STATUSES}

  def pending?
    status == "pending"
  end

  def as_api_json
    {
      "request_id" => request_id,
      "session_id" => session_id,
      "invocation_id" => invocation_id,
      "status" => status,
      "approval_url" => approval_url,
      "capability" => capability,
      "tool_name" => tool_name,
      "expires_at" => expires_at&.utc&.iso8601(6),
      "decided_at" => decided_at&.utc&.iso8601(6),
      "updated_at" => updated_at&.utc&.iso8601(6)
    }
  end
end
