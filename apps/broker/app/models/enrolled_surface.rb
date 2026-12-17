# frozen_string_literal: true

require "digest"
require "json"

class EnrolledSurface < ActiveRecord::Base
  KINDS = %w[local nomad kubernetes elastic plugin].freeze
  TIERS = %w[owned elastic].freeze
  WORKLOADS = %w[sandbox harness].freeze
  OPTIONAL_OPERATIONS = %w[
    prepare_image
    suspend
    wake
    snapshot
    place_harness
    egress_policy
    preview_tunnel
  ].freeze
  NAME_FORMAT = /\A[a-z0-9][a-z0-9._-]{0,63}\z/
  PROVIDER_FORMAT = /\A[a-z0-9][a-z0-9._-]{0,63}\z/
  SHA256_FORMAT = /\A[0-9a-f]{64}\z/i

  class NotFound < ActiveRecord::RecordNotFound; end

  self.filter_attributes += [:encrypted_credential]

  scope :active, -> { where(revoked_at: nil) }
  scope :for_compartment, ->(compartment) { where(compartment: compartment) }

  validates :name, presence: true, uniqueness: true, format: {with: NAME_FORMAT}
  validates :compartment, presence: true
  validates :kind, inclusion: {in: KINDS}
  validates :provider, presence: true, format: {with: PROVIDER_FORMAT}
  validates :tier, inclusion: {in: TIERS}
  validates :credential_digest, format: {with: SHA256_FORMAT}, allow_nil: true

  validate :validate_json_arrays
  validate :validate_plugin_json
  validate :validate_credential_input

  def self.resolve!(name:, compartment:)
    surface = active.find_by(name: name.to_s, compartment: compartment.to_s)
    raise NotFound, "enrolled surface unavailable" unless surface

    surface
  end

  def sealed_credential
    raw = Connection.decrypt_secret(encrypted_credential)
    return nil if raw.nil? || raw.empty?

    SealedSecret.new(raw)
  end

  def credential=(value)
    @invalid_credential = false
    if value.nil?
      self.credential_digest = nil
      self.encrypted_credential = nil
    elsif value.is_a?(String) && !value.empty? && value.valid_encoding?
      self.credential_digest = Digest::SHA256.hexdigest(value)
      self.encrypted_credential = Connection.encrypt_secret(value)
    else
      @invalid_credential = true
      self.credential_digest = nil
      self.encrypted_credential = nil
    end
  end

  def runtimes
    parse_array(runtimes_json)
  end

  def runtimes=(values)
    self.runtimes_json = JSON.generate(Array(values).map { |v| v.to_s.strip.downcase }.reject(&:empty?).uniq)
  end

  def features
    parse_array(features_json)
  end

  def features=(values)
    self.features_json = JSON.generate(Array(values).map { |v| v.to_s.strip.downcase }.reject(&:empty?).uniq)
  end

  def workloads
    parse_array(workloads_json)
  end

  def workloads=(values)
    self.workloads_json = JSON.generate(Array(values).map { |v| v.to_s.strip.downcase }.reject(&:empty?).uniq)
  end

  def optional_operations
    parse_array(optional_operations_json)
  end

  def optional_operations=(values)
    self.optional_operations_json = JSON.generate(Array(values).map { |v| v.to_s.strip.downcase }.reject(&:empty?).uniq)
  end

  def plugin
    return nil if plugin_json.blank?

    JSON.parse(plugin_json)
  end

  def plugin=(value)
    @invalid_plugin = false
    if value.nil?
      self.plugin_json = nil
    elsif value.is_a?(Hash)
      normalized = value.transform_keys(&:to_s)
      self.plugin_json = JSON.generate(normalized)
    else
      @invalid_plugin = true
      self.plugin_json = nil
    end
  end

  def revoked?
    revoked_at.present?
  end

  def revoke!
    return self if revoked?

    update!(revoked_at: Time.current)
    self
  end

  def to_api_hash
    result = {
      "name" => name,
      "compartment" => compartment,
      "kind" => kind,
      "provider" => provider,
      "tier" => tier,
      "os" => os,
      "arch" => arch,
      "runtimes" => runtimes,
      "features" => features,
      "workloads" => workloads,
      "optional_operations" => optional_operations,
      "credential_configured" => credential_digest.present?,
      "status" => revoked? ? "revoked" : "active",
      "revoked_at" => revoked_at&.utc&.iso8601,
      "created_at" => created_at&.utc&.iso8601,
      "updated_at" => updated_at&.utc&.iso8601
    }
    result["plugin"] = plugin unless plugin.nil?
    result
  end

  private

  def parse_array(raw)
    return [] if raw.blank?

    parsed = JSON.parse(raw)
    parsed.is_a?(Array) ? parsed : []
  rescue JSON::ParserError
    []
  end

  def validate_json_arrays
    invalid_workloads = workloads - WORKLOADS
    errors.add(:workloads_json, "contains unsupported workloads") if workloads.empty? || invalid_workloads.any?

    invalid_ops = optional_operations - OPTIONAL_OPERATIONS
    errors.add(:optional_operations_json, "contains unknown optional operations") if invalid_ops.any?
  end

  def validate_plugin_json
    if @invalid_plugin
      errors.add(:plugin_json, "must be a JSON object")
      return
    end
    return if plugin_json.blank?

    parsed = JSON.parse(plugin_json)
    unless parsed.is_a?(Hash)
      errors.add(:plugin_json, "must be a JSON object")
      return
    end
    if parsed["sha256"].present? && !SHA256_FORMAT.match?(parsed["sha256"].to_s)
      errors.add(:plugin_json, "sha256 must be a 64-character hex digest")
    end
  rescue JSON::ParserError
    errors.add(:plugin_json, "must be valid JSON")
  end

  def validate_credential_input
    errors.add(:encrypted_credential, "must be a non-empty UTF-8 string") if @invalid_credential
  end
end
