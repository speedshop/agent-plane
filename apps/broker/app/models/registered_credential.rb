require "digest"
require "json"
require "uri"

class RegisteredCredential < ActiveRecord::Base
  KINDS = %w[static dynamic].freeze
  NAME_SLUG = /\A[a-z0-9]+(?:-[a-z0-9]+)*\z/
  PROVIDER_NAME = /\A[a-z0-9]+(?:[._-][a-z0-9]+)*\z/
  SECRET_DIGEST_FORMAT = /\A[0-9a-f]{64}\z/
  MAX_NAME_LENGTH = 64
  MAX_PROVIDER_LENGTH = 64
  MAX_SCOPES_BYTES = 16_384

  class NotFound < ActiveRecord::RecordNotFound; end

  self.filter_attributes += [:encrypted_secret]

  scope :active, -> { where(revoked_at: nil) }
  scope :for_compartment, ->(compartment) { where(compartment: compartment) }

  before_validation :apply_kind_defaults

  validates :name, presence: true, uniqueness: true, length: {maximum: MAX_NAME_LENGTH}, format: {with: NAME_SLUG}
  validates :compartment, presence: true
  validates :provider, presence: true, length: {maximum: MAX_PROVIDER_LENGTH}, format: {with: PROVIDER_NAME}
  validates :kind, inclusion: {in: KINDS}
  validates :secret_digest, format: {with: SECRET_DIGEST_FORMAT}, allow_nil: true

  validate :validate_declared_scopes
  validate :validate_introspection_url
  validate :validate_secret_input

  def secret
    Connection.decrypt_secret(encrypted_secret)
  end

  def secret=(value)
    @invalid_secret = false
    if value.nil?
      self.secret_digest = nil
      self.encrypted_secret = nil
    elsif value.is_a?(String) && !value.empty? && value.valid_encoding?
      self.secret_digest = Digest::SHA256.hexdigest(value)
      self.encrypted_secret = Connection.encrypt_secret(value)
    else
      @invalid_secret = true
      self.secret_digest = nil
      self.encrypted_secret = nil
    end
  end

  def declared_scopes
    return {} if declared_scopes_json.blank?

    JSON.parse(declared_scopes_json)
  end

  def declared_scopes=(value)
    @invalid_declared_scopes = false
    if value.nil?
      self.declared_scopes_json = nil
    elsif value.is_a?(Hash) || value.is_a?(Array)
      self.declared_scopes_json = JSON.generate(value)
    else
      @invalid_declared_scopes = true
      self.declared_scopes_json = nil
    end
  end

  def static?
    kind == "static"
  end

  def dynamic?
    kind == "dynamic"
  end

  def expired?(now = Time.current)
    expires_at.present? && expires_at <= now
  end

  def revoked?
    revoked_at.present?
  end

  def active?(now = Time.current)
    !revoked? && !expired?(now)
  end

  def revoke!
    return self if revoked?

    update!(revoked_at: Time.current)
    self
  end

  def to_api_hash
    {
      "name" => name,
      "compartment" => compartment,
      "provider" => provider,
      "kind" => kind,
      "declared_scopes" => declared_scopes,
      "introspection_url" => introspection_url,
      "expires_at" => expires_at&.utc&.iso8601,
      "expired" => expired?,
      "operator_disclosed_only" => operator_disclosed_only,
      "secret_configured" => secret_digest.present?,
      "status" => revoked? ? "revoked" : (expired? ? "expired" : "active"),
      "revoked_at" => revoked_at&.utc&.iso8601,
      "created_at" => created_at&.utc&.iso8601,
      "updated_at" => updated_at&.utc&.iso8601
    }
  end

  private

  def apply_kind_defaults
    if static? && operator_disclosed_only.nil?
      self.operator_disclosed_only = true
    elsif dynamic? && operator_disclosed_only.nil?
      self.operator_disclosed_only = false
    end
  end

  def validate_declared_scopes
    if @invalid_declared_scopes
      errors.add(:declared_scopes_json, "must be a JSON object or array")
      return
    end
    return if declared_scopes_json.nil?

    if !declared_scopes_json.is_a?(String) || !declared_scopes_json.valid_encoding? || declared_scopes_json.bytesize > MAX_SCOPES_BYTES
      errors.add(:declared_scopes_json, "is too large or invalid")
      return
    end

    parsed = JSON.parse(declared_scopes_json, allow_duplicate_key: false, max_nesting: 16)
    unless parsed.is_a?(Hash) || parsed.is_a?(Array)
      errors.add(:declared_scopes_json, "must be a JSON object or array")
    end
  rescue JSON::ParserError
    errors.add(:declared_scopes_json, "must be valid JSON")
  end

  def validate_introspection_url
    return if introspection_url.blank?

    uri = URI.parse(introspection_url)
    unless %w[http https].include?(uri.scheme) && uri.host.present?
      errors.add(:introspection_url, "must be an http or https URL")
    end
  rescue URI::InvalidURIError
    errors.add(:introspection_url, "is not a valid URL")
  end

  def validate_secret_input
    errors.add(:secret_digest, "must be derived from a non-empty string") if @invalid_secret
  end
end
