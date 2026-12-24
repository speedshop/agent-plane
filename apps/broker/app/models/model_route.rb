require "digest"
require "json"

class ModelRoute < ActiveRecord::Base
  BILLINGS = %w[api_key subscription].freeze
  NAME_SLUG = /\A[a-z0-9]+(?:-[a-z0-9]+)*\z/
  IDENTIFIER = /\A[a-z0-9]+(?:[._-][a-z0-9]+)*\z/
  SECRET_DIGEST_FORMAT = /\A[0-9a-f]{64}\z/
  MAX_NAME_LENGTH = 64
  MAX_COMPARTMENT_BYTES = 256
  MAX_PROVIDER_LENGTH = 128
  MAX_ITEM_LENGTH = 128
  MAX_LIST_JSON_BYTES = 16_384

  class NotFound < ActiveRecord::RecordNotFound; end

  scope :active, -> { where(revoked_at: nil) }
  scope :for_compartment, ->(compartment) { where(compartment: compartment) }
  scope :ordered, -> { order(priority: :asc, name: :asc) }

  validates :name, presence: true, uniqueness: true, length: {maximum: MAX_NAME_LENGTH}, format: {with: NAME_SLUG}
  validates :compartment, presence: true
  validates :provider, presence: true, length: {maximum: MAX_PROVIDER_LENGTH}, format: {with: IDENTIFIER}
  validates :billing, inclusion: {in: BILLINGS}
  validates :priority, numericality: {only_integer: true, greater_than_or_equal_to: 0}
  validates :secret_digest, format: {with: SECRET_DIGEST_FORMAT}, allow_nil: true

  validate :validate_compartment
  validate :validate_inference_policies
  validate :validate_allowed_harnesses
  validate :validate_secret_input
  validate :validate_billing_rules

  def self.resolve!(name:, compartment:)
    unless name.is_a?(String) && !name.empty? && compartment.is_a?(String) && !compartment.empty?
      raise NotFound, "model route unavailable"
    end

    route = active.find_by(name: name, compartment: compartment)
    raise NotFound, "model route unavailable" unless route

    route
  end

  def secret=(value)
    @invalid_secret = false
    @oauth_secret = false
    if value.nil?
      self.secret_digest = nil
    elsif value.is_a?(String) && !value.empty? && value.valid_encoding?
      @oauth_secret = ModelRouteEndpoints.oauth_credential?(value)
      self.secret_digest = Digest::SHA256.hexdigest(value)
    else
      @invalid_secret = true
      self.secret_digest = nil
    end
  end

  def inference_policies
    return [] if inference_policies_json.blank?

    JSON.parse(inference_policies_json)
  end

  def inference_policies=(value)
    @invalid_inference_policies = false
    if value.nil?
      self.inference_policies_json = nil
    elsif value.is_a?(Array)
      self.inference_policies_json = JSON.generate(value)
    else
      @invalid_inference_policies = true
      self.inference_policies_json = nil
    end
  end

  def allowed_harnesses
    return [] if allowed_harnesses_json.blank?

    JSON.parse(allowed_harnesses_json)
  end

  def allowed_harnesses=(value)
    @invalid_allowed_harnesses = false
    if value.nil?
      self.allowed_harnesses_json = nil
    elsif value.is_a?(Array)
      self.allowed_harnesses_json = JSON.generate(value)
    else
      @invalid_allowed_harnesses = true
      self.allowed_harnesses_json = nil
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

  def sign_in_url
    return nil unless billing == "subscription"

    "/operator/routes/#{name}/sign-in"
  end

  def to_api_hash
    hash = {
      "name" => name,
      "compartment" => compartment,
      "provider" => provider,
      "billing" => billing,
      "priority" => priority,
      "inference_policies" => inference_policies,
      "allowed_harnesses" => allowed_harnesses,
      "secret_configured" => secret_digest.present?,
      "status" => revoked? ? "revoked" : "active",
      "revoked_at" => revoked_at&.utc&.iso8601,
      "created_at" => created_at&.utc&.iso8601,
      "updated_at" => updated_at&.utc&.iso8601
    }
    hash["sign_in_url"] = sign_in_url if sign_in_url
    hash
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

  def validate_inference_policies
    validate_string_list(:inference_policies_json, @invalid_inference_policies)
  end

  def validate_allowed_harnesses
    validate_string_list(:allowed_harnesses_json, @invalid_allowed_harnesses)
  end

  def validate_string_list(column, invalid_flag)
    if invalid_flag
      errors.add(column, "must be a JSON array of identifiers")
      return
    end

    raw = public_send(column)
    return if raw.nil?

    if !raw.is_a?(String) || !raw.valid_encoding? || raw.bytesize > MAX_LIST_JSON_BYTES
      errors.add(column, "is too large or invalid")
      return
    end

    parsed = JSON.parse(raw, allow_duplicate_key: false, max_nesting: 4)
    unless parsed.is_a?(Array) && parsed.all? { |item| item.is_a?(String) && item.length <= MAX_ITEM_LENGTH && IDENTIFIER.match?(item) }
      errors.add(column, "must be a JSON array of identifiers")
    end
  rescue JSON::ParserError
    errors.add(column, "must be valid JSON")
  end

  def validate_secret_input
    errors.add(:secret_digest, "must be derived from a non-empty string") if @invalid_secret
  end

  def validate_billing_rules
    if billing == "api_key" && secret_digest.blank?
      errors.add(:secret_digest, "is required for api_key routes")
    elsif billing == "api_key" && @oauth_secret && !ModelRouteEndpoints.google_vertex?(name, provider)
      errors.add(:secret_digest, "cannot be an OAuth token for api_key routes")
    elsif billing == "subscription" && secret_digest.present?
      errors.add(:secret_digest, "is not allowed for subscription routes")
    end
  end
end
