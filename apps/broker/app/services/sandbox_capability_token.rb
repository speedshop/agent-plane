require "base64"
require "json"
require "openssl"

class SandboxCapabilityToken
  class MissingSecret < StandardError; end

  VERSION = "v1".freeze
  DEFAULT_TTL_SECONDS = 60
  MAX_TTL_SECONDS = 60
  raise "SandboxCapabilityToken TTL exceeds 60s revocation SLA" if DEFAULT_TTL_SECONDS > 60 || MAX_TTL_SECONDS > 60
  HEX_SHA256 = /\A[0-9a-f]{64}\z/

  def self.default_secret
    value = ENV["BROKER_SANDBOX_CAPABILITY_SECRET"].presence ||
      ENV["BROKER_PROVISIONER_TOKEN"].presence ||
      ENV["PROVISIONER_TOKEN"].presence
    raise MissingSecret, "BROKER_SANDBOX_CAPABILITY_SECRET (or BROKER_PROVISIONER_TOKEN / PROVISIONER_TOKEN) must be configured" if value.blank?

    value
  end

  def self.mint(payload, secret: nil)
    signing_secret = secret.nil? ? default_secret : secret
    raise ArgumentError, "payload must be a Hash" unless payload.is_a?(Hash)
    raise MissingSecret, "secret must be present" if signing_secret.nil? || signing_secret.empty?

    encoded = Base64.urlsafe_encode64(JSON.generate(payload), padding: false)
    signing_input = "#{VERSION}.#{encoded}"
    signature = OpenSSL::HMAC.hexdigest("SHA256", signing_secret, signing_input)
    "#{signing_input}.#{signature}"
  end

  def self.verify(token, secret: nil, now: Time.now.to_i)
    signing_secret = secret.nil? ? default_secret : secret
    return nil unless token.is_a?(String) && !token.empty? && token.valid_encoding?
    return nil if signing_secret.nil? || signing_secret.empty?

    parts = token.split(".", 4)
    return nil unless parts.length == 3

    version, encoded, signature = parts
    return nil unless version == VERSION && !encoded.empty? && HEX_SHA256.match?(signature)

    expected = OpenSSL::HMAC.hexdigest("SHA256", signing_secret, "#{version}.#{encoded}")
    return nil unless ActiveSupport::SecurityUtils.secure_compare(expected, signature)

    raw_json = Base64.urlsafe_decode64(encoded)
    parsed = JSON.parse(raw_json, allow_duplicate_key: false, max_nesting: 16)
    return nil unless parsed.is_a?(Hash)

    if parsed.key?("exp")
      exp = parsed["exp"]
      return nil unless exp.is_a?(Integer) && exp > now
    end

    parsed
  rescue ArgumentError, JSON::ParserError, MissingSecret
    nil
  end
end
