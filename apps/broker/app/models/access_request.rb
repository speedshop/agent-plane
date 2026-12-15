require "base64"
require "digest"
require "json"

class AccessRequest < ActiveRecord::Base
  GRANT_MODES = %w[single_use short_lived].freeze
  STATUSES = %w[pending approved denied expired consumed].freeze
  DEFAULT_EXPIRY_SECONDS = 300
  MAX_EXPIRY_SECONDS = 3600
  MAX_SHORT_LIVED_TTL_SECONDS = 3600
  ID_FORMAT = /\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\z/

  scope :pending, -> { where(status: "pending") }
  scope :for_session, ->(session_id) { where(session_id: session_id.to_s) }

  validates :request_id, presence: true, uniqueness: true, format: {with: ID_FORMAT}
  validates :session_id, presence: true, format: {with: ID_FORMAT}
  validates :identity_id, presence: true, format: {with: ID_FORMAT}
  validates :project, presence: true
  validates :compartment, presence: true
  validates :capability, presence: true, inclusion: {in: CapabilityGrant::CAPABILITIES}
  validates :arguments_json, presence: true
  validates :arguments_sha256, presence: true, format: {with: /\A[0-9a-f]{64}\z/}
  validates :requested_scope_json, presence: true
  validates :grant_mode, presence: true, inclusion: {in: GRANT_MODES}
  validates :status, presence: true, inclusion: {in: STATUSES}
  validates :approval_provider, presence: true
  validates :challenge_nonce, presence: true
  validates :expires_at, presence: true
  validate :short_lived_requires_ttl

  def self.canonical_arguments_json(raw_arguments)
    normalized = raw_arguments.is_a?(Hash) ? raw_arguments : {}
    AuditLog.canonical_json(normalized)
  end

  def self.compute_arguments_sha256(canonical_json)
    Digest::SHA256.hexdigest(canonical_json.to_s)
  end

  def arguments
    parsed = JSON.parse(arguments_json.to_s)
    parsed.is_a?(Hash) ? parsed : {}
  rescue JSON::ParserError
    {}
  end

  def requested_scope
    parsed = JSON.parse(requested_scope_json.to_s)
    parsed.is_a?(Hash) ? parsed : {}
  rescue JSON::ParserError
    {}
  end

  def pending?
    status == "pending"
  end

  def single_use?
    grant_mode == "single_use"
  end

  def short_lived?
    grant_mode == "short_lived"
  end

  def expired_by_clock?(at: Time.current)
    expires_at.present? && expires_at <= at
  end

  def expected_challenge_payload
    "ap-approval-v1:#{request_id}:#{arguments_sha256}:#{challenge_nonce}"
  end

  def expected_challenge_b64url
    Base64.urlsafe_encode64(expected_challenge_payload, padding: false)
  end

  def to_api_hash
    {
      "request_id" => request_id,
      "session_id" => session_id,
      "identity_id" => identity_id,
      "project" => project,
      "compartment" => compartment,
      "capability" => capability,
      "tool_name" => tool_name,
      "arguments" => arguments,
      "arguments_sha256" => arguments_sha256,
      "requested_scope" => requested_scope,
      "grant_mode" => grant_mode,
      "ttl_seconds" => ttl_seconds,
      "status" => status,
      "approval_provider" => approval_provider,
      "external_challenge_id" => external_challenge_id,
      "approval_url" => approval_url,
      "challenge" => expected_challenge_b64url,
      "approved_grant_id" => approved_grant_id,
      "decided_by_authenticator_id" => decided_by_authenticator_id,
      "decided_at" => decided_at&.utc&.iso8601(6),
      "consumed_at" => consumed_at&.utc&.iso8601(6),
      "expires_at" => expires_at&.utc&.iso8601(6),
      "created_at" => created_at&.utc&.iso8601(6)
    }
  end

  private

  def short_lived_requires_ttl
    return unless short_lived?

    unless ttl_seconds.is_a?(Integer) && ttl_seconds.positive? && ttl_seconds <= MAX_SHORT_LIVED_TTL_SECONDS
      errors.add(:ttl_seconds, "must be a positive integer <= #{MAX_SHORT_LIVED_TTL_SECONDS} for short_lived grants")
    end
  end
end
