require "digest"
require "securerandom"

class IdentityToken < ActiveRecord::Base
  TOKEN_PREFIX = "ap_id_".freeze
  IDENTITY_TYPES = %w[session sandbox gateway service].freeze
  TOKEN_DIGEST_FORMAT = /\A[0-9a-f]{64}\z/
  ID_FORMAT = /\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\z/
  AUDIENCE_FORMAT = /\A[a-z0-9][a-z0-9._-]{0,127}\z/
  MIN_TTL_SECONDS = 1
  MAX_TTL_SECONDS = 60
  DEFAULT_TTL_SECONDS = 60
  raise "IdentityToken TTL exceeds 60s revocation SLA" if DEFAULT_TTL_SECONDS > 60 || MAX_TTL_SECONDS > 60

  scope :active, ->(at: Time.current) { where(revoked_at: nil).where("expires_at > ?", at) }
  scope :for_session, ->(session_id) { where(session_id: session_id) }
  scope :for_identity, ->(identity_type, identity_id) { where(identity_type: identity_type, identity_id: identity_id) }

  validates :token_id, presence: true, uniqueness: true, format: {with: ID_FORMAT}
  validates :token_digest, presence: true, uniqueness: true, format: {with: TOKEN_DIGEST_FORMAT}
  validates :identity_type, presence: true, inclusion: {in: IDENTITY_TYPES}
  validates :identity_id, presence: true, format: {with: ID_FORMAT}
  validates :session_id, format: {with: ID_FORMAT}, allow_nil: true
  validates :compartment, presence: true
  validates :audience, presence: true, format: {with: AUDIENCE_FORMAT}
  validates :act_as_gateway, format: {with: AUDIENCE_FORMAT}, allow_nil: true
  validates :expires_at, presence: true

  def self.digest(raw_token)
    return nil unless raw_token.is_a?(String) && !raw_token.empty? && raw_token.valid_encoding?

    Digest::SHA256.hexdigest(raw_token)
  end

  def self.authenticate(raw_token)
    return nil unless raw_token.is_a?(String) && raw_token.start_with?(TOKEN_PREFIX)

    token_hash = digest(raw_token)
    return nil unless token_hash

    find_by(token_digest: token_hash)
  end

  def revoked?
    revoked_at.present?
  end

  def expired?(at: Time.current)
    expires_at <= at
  end

  def active?(at: Time.current)
    !revoked? && !expired?(at: at)
  end

  def dual_principal?
    act_as_gateway.present?
  end

  def ttl_remaining_seconds(at: Time.current)
    remaining = (expires_at - at).floor
    remaining.positive? ? remaining : 0
  end

  def to_api_hash
    {
      "token_id" => token_id,
      "identity_type" => identity_type,
      "identity_id" => identity_id,
      "session_id" => session_id,
      "compartment" => compartment,
      "audience" => audience,
      "act_as_gateway" => act_as_gateway,
      "dual_principal" => dual_principal?,
      "status" => revoked? ? "revoked" : (expired? ? "expired" : "active"),
      "max_ttl_seconds" => MAX_TTL_SECONDS,
      "expires_at" => expires_at&.utc&.iso8601(6),
      "revoked_at" => revoked_at&.utc&.iso8601(6),
      "created_at" => created_at&.utc&.iso8601(6)
    }
  end

  def as_json(_options = nil)
    to_api_hash
  end
end
