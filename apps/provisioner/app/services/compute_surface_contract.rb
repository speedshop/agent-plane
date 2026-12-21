# frozen_string_literal: true

require "set"

module ComputeSurfaceContract
  SANDBOX_CORE_OPERATIONS = %w[
    create
    state
    exec_bounded
    terminate
  ].freeze

  WORKSPACE_OPERATIONS = %w[
    read_file
    write_file
  ].freeze

  HARNESS_OPERATIONS = %w[
    place_harness
  ].freeze

  MANDATORY_OPERATIONS = %w[
    create
    state
    exec_bounded
    read_file
    write_file
    terminate
  ].freeze

  OPTIONAL_OPERATIONS = %w[
    prepare_image
    suspend
    wake
    snapshot
    place_harness
    egress_policy
    preview_tunnel
  ].freeze

  ALL_OPERATIONS = (MANDATORY_OPERATIONS + OPTIONAL_OPERATIONS).freeze
  AUTHORITATIVE_STATES = %w[running stopped missing].freeze

  REASON_CODE_FORMAT = /\A[a-z][a-z0-9_]{1,63}\z/
  MAX_SAFE_MESSAGE_BYTES = 256
  MAX_CORRECTIVE_ACTION_BYTES = 256

  FORBIDDEN_SECRET_KEYS = Set.new(%w[
    credential
    credentials
    secret
    secrets
    api_key
    apikey
    token
    access_token
    refresh_token
    private_key
    password
    authorization
    auth_header
  ]).freeze

  SECRET_PATTERNS = [
    /\bBearer\s+[A-Za-z0-9._~+\/-]+=*/i,
    /\bBasic\s+[A-Za-z0-9+\/=]+/i,
    /\bsk-[A-Za-z0-9_-]{8,}\b/,
    /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}\b/,
    /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
    /\bAKIA[0-9A-Z]{16}\b/,
    /\b(?:api[_-]?key|secret|token|password|authorization)\s*[:=]\s*\S+/i,
    /-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+ PRIVATE KEY-----/m,
    /\b(?:prompt|system_prompt|user_prompt)\s*[:=]\s*["']?[^,\n}]{4,}/i,
    /<!DOCTYPE\s+html[\s\S]*/i,
    /<html\b[\s\S]*/i,
    /\bHTTP\/[12](?:\.\d)?\s+\d{3}[\s\S]*/i
  ].freeze

  class StructuredError < StandardError
    attr_reader :reason_code, :safe_message, :corrective_action, :retry_after_seconds, :http_status

    def initialize(
      reason_code:,
      message:,
      corrective_action:,
      retry_after_seconds: nil,
      http_status: nil,
      forbidden_values: []
    )
      code = reason_code.to_s.strip.downcase
      code = "surface_operation_failed" unless REASON_CODE_FORMAT.match?(code)

      @reason_code = code.freeze
      @safe_message = ComputeSurfaceContract.sanitize_text(
        message,
        max_bytes: MAX_SAFE_MESSAGE_BYTES,
        forbidden_values: forbidden_values,
        fallback: "Compute surface operation failed."
      ).freeze
      @corrective_action = ComputeSurfaceContract.sanitize_text(
        corrective_action,
        max_bytes: MAX_CORRECTIVE_ACTION_BYTES,
        forbidden_values: forbidden_values,
        fallback: "Inspect compute surface health and retry."
      ).freeze
      @retry_after_seconds = parse_retry_after(retry_after_seconds)
      @http_status = http_status || default_http_status_for(@reason_code)
      super(@safe_message)
    end

    def to_h
      payload = {
        "reason_code" => @reason_code,
        "message" => @safe_message,
        "corrective_action" => @corrective_action
      }
      payload["retry_after_seconds"] = @retry_after_seconds unless @retry_after_seconds.nil?
      payload
    end

    private

    def parse_retry_after(value)
      return nil if value.nil?

      numeric = Float(value)
      return nil unless numeric.finite? && numeric > 0

      numeric.round(3)
    rescue ArgumentError, TypeError
      nil
    end

    def default_http_status_for(code)
      case code
      when "unsupported_operation", "invalid_parameters", "invalid_surface"
        422
      when "unauthorized_operation"
        403
      when "sandbox_not_found", "surface_not_found"
        404
      when "capacity_exhausted", "surface_unreachable", "plugin_transport_error"
        503
      when "plugin_timeout"
        504
      when "plugin_protocol_error", "plugin_crashed", "upstream_unavailable"
        502
      else
        500
      end
    end
  end

  def self.valid_operation?(operation)
    ALL_OPERATIONS.include?(operation.to_s.strip.downcase)
  end

  def self.mandatory_operation?(operation)
    MANDATORY_OPERATIONS.include?(operation.to_s.strip.downcase)
  end

  def self.optional_operation?(operation)
    OPTIONAL_OPERATIONS.include?(operation.to_s.strip.downcase)
  end

  def self.normalize_optional_operations(ops)
    normalized = Array(ops).map { |op| op.to_s.strip.downcase }.reject(&:empty?).uniq
    invalid = normalized - OPTIONAL_OPERATIONS
    raise ArgumentError, "Unknown optional compute surface operations: #{invalid.join(", ")}" if invalid.any?

    normalized
  end

  def self.normalize_operations(ops)
    normalized = Array(ops).map { |op| op.to_s.strip.downcase }.reject(&:empty?).uniq
    invalid = normalized - ALL_OPERATIONS
    raise ArgumentError, "Unknown compute surface operations: #{invalid.join(", ")}" if invalid.any?

    normalized
  end

  def self.required_operations_for(
    workload: "sandbox",
    mode: nil,
    network: nil,
    snapshot: false,
    suspend: false,
    preview: false,
    prepare_image: false,
    extra: []
  )
    ops = []
    if workload.to_s.strip.downcase == "harness"
      ops.concat(HARNESS_OPERATIONS)
    else
      ops.concat(SANDBOX_CORE_OPERATIONS)
      ops.concat(WORKSPACE_OPERATIONS) unless mode.to_s.strip.downcase == "oneshot"
      net_mode = network.is_a?(Hash) ? network["mode"].to_s.strip.downcase : network.to_s.strip.downcase
      ops << "egress_policy" if !net_mode.empty? && net_mode != "none"
      ops << "snapshot" if snapshot
      ops.concat(%w[suspend wake]) if suspend
      ops << "preview_tunnel" if preview
      ops << "prepare_image" if prepare_image
    end
    ops.concat(Array(extra).map { |op| op.to_s.strip.downcase }.reject(&:empty?))
    ops.uniq
  end

  def self.contains_forbidden_secret_keys?(obj)
    case obj
    when Hash
      obj.each do |k, v|
        return true if FORBIDDEN_SECRET_KEYS.include?(k.to_s.strip.downcase)
        return true if contains_forbidden_secret_keys?(v)
      end
      false
    when Array
      obj.any? { |item| contains_forbidden_secret_keys?(item) }
    else
      false
    end
  end

  def self.sanitize_text(raw, max_bytes: MAX_SAFE_MESSAGE_BYTES, forbidden_values: [], fallback: "Compute surface operation failed.")
    text = raw.to_s.dup
    text = text.encode("UTF-8", invalid: :replace, undef: :replace, replace: "") unless text.valid_encoding?
    text = text.gsub(/[\r\n\t]+/, " ").strip

    Array(forbidden_values).each do |secret|
      next unless secret.is_a?(String) && secret.bytesize >= 4

      text = text.gsub(secret, "[REDACTED]")
    end

    SECRET_PATTERNS.each do |pattern|
      text = text.gsub(pattern, "[REDACTED]")
    end

    if text.include?("{") && text.include?("}")
      text = text.gsub(/\{[^}]*\}/, "[REDACTED_BODY]")
    end

    text = text.gsub(/\s+/, " ").strip
    return fallback if text.empty?

    if text.bytesize > max_bytes
      text = "#{text.byteslice(0, max_bytes - 3)}..."
    end
    text
  end
end
