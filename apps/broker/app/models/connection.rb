require "digest"
require "json"

class Connection < ActiveRecord::Base
  KINDS = %w[oauth github_app static_token].freeze
  NAME_SLUG = /\A[a-z0-9]+(?:-[a-z0-9]+)*\z/
  SERVICE_NAME = /\A[a-z0-9]+(?:[._-][a-z0-9]+)*\z/
  SECRET_DIGEST_FORMAT = /\A[0-9a-f]{64}\z/
  MAX_NAME_LENGTH = 64
  MAX_COMPARTMENT_BYTES = 256
  MAX_SERVICE_LENGTH = 128
  MAX_METADATA_BYTES = 16_384

  class NotFound < ActiveRecord::RecordNotFound; end

  self.filter_attributes += [:secret_value]

  scope :active, -> { where(revoked_at: nil) }
  scope :for_compartment, ->(compartment) { where(compartment: compartment) }

  validates :name, presence: true, uniqueness: true, length: {maximum: MAX_NAME_LENGTH}, format: {with: NAME_SLUG}
  validates :compartment, presence: true
  validates :kind, inclusion: {in: KINDS}
  validates :service, presence: true, length: {maximum: MAX_SERVICE_LENGTH}, format: {with: SERVICE_NAME}
  validates :secret_digest, format: {with: SECRET_DIGEST_FORMAT}, allow_nil: true

  validate :validate_compartment
  validate :validate_metadata
  validate :validate_secret_input

  def self.resolve!(name:, compartment:)
    unless name.is_a?(String) && !name.empty? && compartment.is_a?(String) && !compartment.empty?
      raise NotFound, "connection unavailable"
    end

    connection = active.find_by(name: name, compartment: compartment)
    raise NotFound, "connection unavailable" unless connection

    connection
  end

  def secret
    secret_value
  end

  def secret=(value)
    @invalid_secret = false
    if value.nil?
      self.secret_digest = nil
      self.secret_value = nil
    elsif value.is_a?(String) && !value.empty? && value.valid_encoding?
      self.secret_digest = Digest::SHA256.hexdigest(value)
      self.secret_value = value
    else
      @invalid_secret = true
      self.secret_digest = nil
      self.secret_value = nil
    end
  end

  def unscoped_for_sandbox?
    meta = metadata
    return true if meta["unscoped"] == true || meta["personal_token"] == true
    return false unless kind == "static_token"

    !explicit_scope_list?(meta["scopes"]) && !explicit_scope_list?(meta["repositories"])
  end

  def metadata
    return {} if metadata_json.blank?

    JSON.parse(metadata_json)
  end

  def metadata=(value)
    @invalid_metadata = false
    if value.nil?
      self.metadata_json = nil
    elsif value.is_a?(Hash)
      self.metadata_json = JSON.generate(value)
    else
      @invalid_metadata = true
      self.metadata_json = nil
    end
  end

  def revoked?
    revoked_at.present?
  end

  def active?
    !revoked?
  end

  def revoke!
    return self if revoked?

    update!(revoked_at: Time.current)
    self
  end

  def to_api_hash
    safe_metadata = metadata.except("private_key_pem")
    {
      "name" => name,
      "compartment" => compartment,
      "kind" => kind,
      "service" => service,
      "metadata" => safe_metadata,
      "secret_configured" => secret_digest.present?,
      "status" => revoked? ? "revoked" : "active",
      "revoked_at" => revoked_at&.utc&.iso8601,
      "created_at" => created_at&.utc&.iso8601,
      "updated_at" => updated_at&.utc&.iso8601
    }
  end

  def as_json(_options = nil)
    to_api_hash
  end

  private

  def validate_compartment
    return if compartment.blank?

    if !compartment.is_a?(String) || !compartment.valid_encoding? || compartment.bytesize > MAX_COMPARTMENT_BYTES || compartment.strip.empty?
      errors.add(:compartment, "is invalid")
    end
  end

  def validate_metadata
    if @invalid_metadata
      errors.add(:metadata_json, "must be a JSON object")
      return
    end

    return if metadata_json.nil?

    if !metadata_json.is_a?(String) || !metadata_json.valid_encoding? || metadata_json.bytesize > MAX_METADATA_BYTES
      errors.add(:metadata_json, "is too large or invalid")
      return
    end

    parsed = JSON.parse(metadata_json, allow_duplicate_key: false, max_nesting: 16)
    errors.add(:metadata_json, "must be a JSON object") unless parsed.is_a?(Hash)
  rescue JSON::ParserError
    errors.add(:metadata_json, "must be valid JSON")
  end

  def validate_secret_input
    errors.add(:secret_digest, "must be derived from a non-empty string") if @invalid_secret
  end

  def explicit_scope_list?(value)
    return false unless value.is_a?(Array) && !value.empty?

    value.all? { |item| item.is_a?(String) && !item.strip.empty? && !%w[* all].include?(item.strip.downcase) }
  end
end
