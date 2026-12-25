require "base64"
require "digest"
require "json"
require "openssl"

class Connection < ActiveRecord::Base
  KINDS = %w[oauth github_app static_token].freeze
  NAME_SLUG = /\A[a-z0-9]+(?:-[a-z0-9]+)*\z/
  SERVICE_NAME = /\A[a-z0-9]+(?:[._-][a-z0-9]+)*\z/
  SECRET_DIGEST_FORMAT = /\A[0-9a-f]{64}\z/
  ENCRYPTION_PREFIX = "enc:v1:".freeze
  ENCRYPTION_CIPHER = "aes-256-gcm".freeze
  ENCRYPTION_KEY_HEX = /\A[0-9a-f]{64}\z/i
  ENCRYPTION_IV_BYTES = 12
  ENCRYPTION_TAG_BYTES = 16
  MAX_NAME_LENGTH = 64
  MAX_COMPARTMENT_BYTES = 256
  MAX_SERVICE_LENGTH = 128
  MAX_METADATA_BYTES = 16_384
  HEADER_NAME_FORMAT = /\A[A-Za-z0-9-]+\z/
  DISALLOWED_STATIC_UPSTREAM_HEADERS = %w[
    authorization
    connection
    content-length
    cookie
    host
    proxy-authorization
    transfer-encoding
  ].freeze
  DISALLOWED_SECRET_AUTH_HEADERS = %w[
    connection
    content-length
    host
    transfer-encoding
  ].freeze
  ENDPOINT_NAME_FORMAT = /\A[a-z0-9][a-z0-9._-]{0,63}\z/
  SERVICE_ENDPOINTS = {
    "github" => {
      "api" => "https://api.github.com",
      "git" => "https://github.com"
    }.freeze
  }.freeze

  class NotFound < ActiveRecord::RecordNotFound; end
  class DecryptionError < StandardError; end
  class EndpointNotAllowed < StandardError; end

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

  def self.encryption_key_bytes
    raw = ENV["BROKER_ENCRYPTION_KEY"]
    return nil if raw.nil? || raw.empty?

    unless ENCRYPTION_KEY_HEX.match?(raw)
      raise DecryptionError, "BROKER_ENCRYPTION_KEY must be 64 hex characters"
    end

    [raw].pack("H*")
  end

  def self.encrypt_secret(plaintext)
    key = encryption_key_bytes
    return plaintext unless key

    cipher = OpenSSL::Cipher.new(ENCRYPTION_CIPHER)
    cipher.encrypt
    cipher.key = key
    iv = cipher.random_iv
    cipher.auth_data = ""
    ciphertext = cipher.update(plaintext) + cipher.final
    tag = cipher.auth_tag(ENCRYPTION_TAG_BYTES)
    "#{ENCRYPTION_PREFIX}#{Base64.strict_encode64(iv + tag + ciphertext)}"
  end

  def self.decrypt_secret(stored)
    return nil if stored.nil?
    return stored unless stored.start_with?(ENCRYPTION_PREFIX)

    key = encryption_key_bytes
    raise DecryptionError, "BROKER_ENCRYPTION_KEY is required to decrypt stored secret" unless key

    blob = Base64.strict_decode64(stored.delete_prefix(ENCRYPTION_PREFIX))
    min_bytes = ENCRYPTION_IV_BYTES + ENCRYPTION_TAG_BYTES
    raise DecryptionError, "invalid encrypted secret payload" if blob.bytesize < min_bytes

    iv = blob.byteslice(0, ENCRYPTION_IV_BYTES)
    tag = blob.byteslice(ENCRYPTION_IV_BYTES, ENCRYPTION_TAG_BYTES)
    ciphertext = blob.byteslice(min_bytes, blob.bytesize - min_bytes)

    cipher = OpenSSL::Cipher.new(ENCRYPTION_CIPHER)
    cipher.decrypt
    cipher.key = key
    cipher.iv = iv
    cipher.auth_tag = tag
    cipher.auth_data = ""
    plaintext = cipher.update(ciphertext) + cipher.final
    plaintext.force_encoding(Encoding::UTF_8)
  rescue ArgumentError, OpenSSL::Cipher::CipherError
    raise DecryptionError, "failed to decrypt connection secret"
  end

  def secret
    self.class.decrypt_secret(secret_value)
  end

  def secret=(value)
    @invalid_secret = false
    if value.nil?
      self.secret_digest = nil
      self.secret_value = nil
    elsif value.is_a?(String) && !value.empty? && value.valid_encoding?
      self.secret_digest = Digest::SHA256.hexdigest(value)
      self.secret_value = self.class.encrypt_secret(value)
    else
      @invalid_secret = true
      self.secret_digest = nil
      self.secret_value = nil
    end
  end

  def scoped_repositories
    meta = metadata
    repos = []
    repos.concat(meta["repositories"]) if meta["repositories"].is_a?(Array)
    %w[repository repo].each do |key|
      repos << meta[key] if meta[key].is_a?(String)
    end
    repos.filter_map do |item|
      next unless item.is_a?(String)

      stripped = item.strip
      next if stripped.empty? || %w[* all].include?(stripped.downcase)

      stripped
    end.uniq
  end

  def unscoped_for_sandbox?
    meta = metadata
    return true if meta["unscoped"] == true || meta["personal_token"] == true
    return false unless kind == "static_token"

    !explicit_scope_list?(meta["scopes"]) && scoped_repositories.empty?
  end

  def metadata
    return {} if metadata_json.blank?

    JSON.parse(metadata_json)
  end

  def self.valid_static_upstream_header?(name, value)
    name.is_a?(String) &&
      HEADER_NAME_FORMAT.match?(name) &&
      !DISALLOWED_STATIC_UPSTREAM_HEADERS.include?(name.downcase) &&
      value.is_a?(String) &&
      !value.empty? &&
      value.valid_encoding? &&
      !value.include?("\r") &&
      !value.include?("\n") &&
      !value.include?("\0")
  end

  def self.validate_static_upstream_headers_hash(hdrs)
    return "upstream_headers must be an object" unless hdrs.is_a?(Hash)

    hdrs.each do |k, v|
      if !k.is_a?(String) || !HEADER_NAME_FORMAT.match?(k) || DISALLOWED_STATIC_UPSTREAM_HEADERS.include?(k.downcase)
        return "upstream_headers contains invalid or disallowed header name"
      end
      if !v.is_a?(String) || v.empty? || !v.valid_encoding? || v.include?("\r") || v.include?("\n") || v.include?("\0")
        return "upstream_headers values must be non-empty single-line strings"
      end
    end
    nil
  end

  def self.extract_static_upstream_headers(raw)
    return {} unless raw.is_a?(Hash)

    raw.each_with_object({}) do |(k, v), out|
      out[k] = v if valid_static_upstream_header?(k, v)
    end
  end

  def self.merge_static_upstream_headers(*sources)
    merged = {}
    key_by_lower = {}
    sources.each do |raw|
      extract_static_upstream_headers(raw).each do |k, v|
        lower = k.downcase
        if (existing = key_by_lower[lower])
          merged.delete(existing)
        end
        key_by_lower[lower] = k
        merged[k] = v
      end
    end
    merged
  end

  def upstream_headers
    self.class.extract_static_upstream_headers(metadata["upstream_headers"])
  end

  def allow_private_ips?
    metadata["allow_private_ips"] == true
  end

  def configured_endpoints
    defaults = SERVICE_ENDPOINTS.fetch(service, {})
    overrides = metadata["endpoints"].is_a?(Hash) ? metadata["endpoints"] : {}
    merged = defaults.merge(overrides)
    if service == "github" && !overrides.key?("api") && metadata["api_base_url"].is_a?(String) && !metadata["api_base_url"].strip.empty?
      merged["api"] = metadata["api_base_url"].strip
    end
    if metadata["upstream_url"].is_a?(String) && !metadata["upstream_url"].strip.empty?
      merged["default"] ||= metadata["upstream_url"].strip
    end
    merged
  end

  def resolve_endpoint_origin(endpoint_name)
    key = endpoint_name.to_s.strip.downcase
    raise EndpointNotAllowed, "invalid endpoint name" unless ENDPOINT_NAME_FORMAT.match?(key)

    origin = configured_endpoints[key]
    raise EndpointNotAllowed, "endpoint #{key} not configured for connection #{name}" if origin.blank?

    uri = URI.parse(origin.to_s.strip)
    unless (uri.is_a?(URI::HTTP) || uri.is_a?(URI::HTTPS)) && uri.hostname.present? && !uri.userinfo
      raise EndpointNotAllowed, "invalid origin for endpoint #{key}"
    end

    origin.to_s.strip
  rescue URI::InvalidURIError
    raise EndpointNotAllowed, "invalid origin for endpoint #{key}"
  end

  def match_pinned_endpoint_url(raw_url)
    target = URI.parse(raw_url.to_s.strip)
    unless (target.is_a?(URI::HTTP) || target.is_a?(URI::HTTPS)) &&
        target.hostname.present? && !target.userinfo && target.fragment.nil?
      raise BrokerUpstreamClient::BlockedTargetError, "invalid legacy target URL"
    end

    target_scheme = target.scheme.downcase
    target_host = target.hostname.downcase
    target_port = target.port
    target_path = target.path.to_s.empty? ? "/" : target.path.to_s

    configured_endpoints.each do |ep_name, ep_origin|
      next unless ENDPOINT_NAME_FORMAT.match?(ep_name.to_s)

      pinned = URI.parse(ep_origin.to_s.strip)
      next unless (pinned.is_a?(URI::HTTP) || pinned.is_a?(URI::HTTPS)) && pinned.hostname.present? && !pinned.userinfo
      next unless pinned.scheme.downcase == target_scheme &&
        pinned.hostname.downcase == target_host &&
        pinned.port == target_port

      pinned_base = pinned.path.to_s.sub(%r{/\z}, "")
      rel_path = if pinned_base.empty?
        target_path
      elsif target_path == pinned_base
        "/"
      elsif target_path.start_with?("#{pinned_base}/")
        target_path.delete_prefix(pinned_base)
      else
        next
      end

      rel_path = "#{rel_path}?#{target.query}" if target.query.present?
      return [ep_name, rel_path]
    rescue URI::InvalidURIError
      next
    end

    raise BrokerUpstreamClient::BlockedTargetError, "legacy target URL does not match any pinned endpoint"
  rescue URI::InvalidURIError
    raise BrokerUpstreamClient::BlockedTargetError, "invalid legacy target URL"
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
    safe_metadata = metadata.except("private_key_pem", "client_secret", "oauth_pending")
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
    unless parsed.is_a?(Hash)
      errors.add(:metadata_json, "must be a JSON object")
      return
    end

    validate_upstream_header_metadata(parsed)
  rescue JSON::ParserError
    errors.add(:metadata_json, "must be valid JSON")
  end

  def validate_upstream_header_metadata(parsed)
    if parsed.key?("upstream_headers")
      if (err = self.class.validate_static_upstream_headers_hash(parsed["upstream_headers"]))
        errors.add(:metadata_json, err)
        return
      end
    end

    if parsed.key?("auth_header")
      header_name = parsed["auth_header"]
      if !header_name.is_a?(String) || !HEADER_NAME_FORMAT.match?(header_name) || DISALLOWED_SECRET_AUTH_HEADERS.include?(header_name.downcase)
        errors.add(:metadata_json, "auth_header must be a valid HTTP header name")
      end
    end

    if parsed.key?("auth_headers")
      flag = parsed["auth_headers"]
      unless flag == true || flag == false
        errors.add(:metadata_json, "auth_headers must be a boolean")
      end
      if flag == true && kind != "static_token"
        errors.add(:metadata_json, "auth_headers is only supported for static_token connections")
      end
    end

    if parsed.key?("allow_private_ips")
      flag = parsed["allow_private_ips"]
      unless flag == true || flag == false
        errors.add(:metadata_json, "allow_private_ips must be a boolean")
      end
    end

    if parsed.key?("endpoints")
      endpoints = parsed["endpoints"]
      unless endpoints.is_a?(Hash)
        errors.add(:metadata_json, "endpoints must be an object")
        return
      end
      endpoints.each do |ep_name, ep_origin|
        unless ep_name.is_a?(String) && ENDPOINT_NAME_FORMAT.match?(ep_name)
          errors.add(:metadata_json, "endpoints contains invalid endpoint name")
          return
        end
        unless ep_origin.is_a?(String) && !ep_origin.strip.empty?
          errors.add(:metadata_json, "endpoints values must be non-empty URL strings")
          return
        end
        begin
          uri = URI.parse(ep_origin.strip)
          unless (uri.is_a?(URI::HTTP) || uri.is_a?(URI::HTTPS)) && uri.hostname.present? && !uri.userinfo
            errors.add(:metadata_json, "endpoints values must be valid HTTP(S) origins without userinfo")
            return
          end
        rescue URI::InvalidURIError
          errors.add(:metadata_json, "endpoints values must be valid HTTP(S) origins")
          return
        end
      end
    end
  end

  def validate_secret_input
    errors.add(:secret_digest, "must be derived from a non-empty string") if @invalid_secret
  end

  def explicit_scope_list?(value)
    return false unless value.is_a?(Array) && !value.empty?

    value.all? { |item| item.is_a?(String) && !item.strip.empty? && !%w[* all].include?(item.strip.downcase) }
  end
end
