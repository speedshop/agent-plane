require "digest"
require "json"
require "securerandom"

class ServiceIdentity < ActiveRecord::Base
  TOKEN_PREFIX = "ap_svc_".freeze
  SERVICE_KINDS = %w[model-gateway mcp-gateway egress-gateway provisioner dispatcher].freeze
  STATUSES = %w[active revoked].freeze
  SERVICE_ID_FORMAT = /\A[a-z0-9][a-z0-9._-]{0,127}\z/
  TOKEN_DIGEST_FORMAT = /\A[0-9a-f]{64}\z/

  scope :active, -> { where(status: "active", revoked_at: nil) }

  validates :service_id, presence: true, uniqueness: true, format: {with: SERVICE_ID_FORMAT}
  validates :service_kind, presence: true, inclusion: {in: SERVICE_KINDS}
  validates :compartment, presence: true
  validates :token_digest, presence: true, uniqueness: true, format: {with: TOKEN_DIGEST_FORMAT}
  validates :status, presence: true, inclusion: {in: STATUSES}
  validate :validate_allowed_audiences_json

  def self.digest(raw_token)
    return nil unless raw_token.is_a?(String) && !raw_token.empty? && raw_token.valid_encoding?

    Digest::SHA256.hexdigest(raw_token)
  end

  def self.register!(service_id:, service_kind:, compartment: "default", allowed_audiences: ["broker"])
    audiences = normalize_audiences(allowed_audiences)
    raw_token = "#{TOKEN_PREFIX}#{SecureRandom.hex(32)}"

    record = create!(
      service_id: service_id,
      service_kind: service_kind,
      compartment: compartment,
      token_digest: digest(raw_token),
      allowed_audiences_json: JSON.generate(audiences),
      status: "active"
    )

    [record, raw_token]
  end

  def self.authenticate(raw_token)
    return nil unless raw_token.is_a?(String) && raw_token.start_with?(TOKEN_PREFIX)

    token_hash = digest(raw_token)
    return nil unless token_hash

    existing = find_by(token_digest: token_hash)
    return existing if existing

    bootstrap_from_env(raw_token, token_hash)
  end

  def self.bootstrap_from_env(raw_token, token_hash)
    env_token = ENV["BROKER_MCP_SERVICE_TOKEN"].to_s.strip
    return nil unless env_token.start_with?(TOKEN_PREFIX)
    return nil unless ActiveSupport::SecurityUtils.secure_compare(env_token, raw_token)
    return nil if exists?(service_id: "mcp-gateway")

    compartment = begin
      BrokerSettings.current.compartment
    rescue StandardError
      "default"
    end
    create!(
      service_id: "mcp-gateway",
      service_kind: "mcp-gateway",
      compartment: compartment,
      token_digest: token_hash,
      allowed_audiences_json: JSON.generate(["broker"]),
      status: "active"
    )
  rescue ActiveRecord::RecordNotUnique
    find_by(token_digest: token_hash)
  end
  private_class_method :bootstrap_from_env

  def self.normalize_audiences(audiences)
    list = audiences.nil? ? ["broker"] : audiences
    unless list.is_a?(Array) && list.all? { |a| a.is_a?(String) && !a.strip.empty? }
      record = new
      record.errors.add(:allowed_audiences_json, "must be an array of non-empty strings")
      raise ActiveRecord::RecordInvalid, record
    end
    list.map(&:strip).uniq
  end
  private_class_method :normalize_audiences

  def active?
    status == "active" && revoked_at.nil?
  end

  def revoked?
    !active?
  end

  def allowed_audiences
    parsed = JSON.parse(allowed_audiences_json.to_s)
    parsed.is_a?(Array) ? parsed : []
  rescue JSON::ParserError
    []
  end

  def allows_audience?(audience)
    target = audience.to_s
    return false if target.empty?

    allowed_audiences.include?(target) || allowed_audiences.include?("*")
  end

  def revoke!(at: Time.current)
    update!(status: "revoked", revoked_at: at)
  end

  def to_api_hash
    {
      "service_id" => service_id,
      "service_kind" => service_kind,
      "compartment" => compartment,
      "allowed_audiences" => allowed_audiences,
      "status" => status,
      "revoked_at" => revoked_at&.utc&.iso8601(6),
      "created_at" => created_at&.utc&.iso8601(6)
    }
  end

  def as_json(_options = nil)
    to_api_hash
  end

  private

  def validate_allowed_audiences_json
    parsed = JSON.parse(allowed_audiences_json.to_s)
    unless parsed.is_a?(Array) && parsed.all? { |a| a.is_a?(String) && !a.strip.empty? }
      errors.add(:allowed_audiences_json, "must be a JSON array of non-empty strings")
    end
  rescue JSON::ParserError
    errors.add(:allowed_audiences_json, "must be valid JSON")
  end
end
