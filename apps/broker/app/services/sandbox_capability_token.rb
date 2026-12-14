require "base64"
require "json"
require "openssl"

class SandboxCapabilityToken
  VERSION = "v1".freeze
  DEFAULT_TTL_SECONDS = 300
  HEX_SHA256 = /\A[0-9a-f]{64}\z/

  def self.default_secret
    ENV["BROKER_SANDBOX_CAPABILITY_SECRET"].presence ||
      ENV["BROKER_PROVISIONER_TOKEN"].presence ||
      ENV["PROVISIONER_TOKEN"].presence ||
      "dev-sandbox-capability-secret"
  end

  def self.mint(payload, secret: default_secret)
    raise ArgumentError, "payload must be a Hash" unless payload.is_a?(Hash)
    raise ArgumentError, "secret must be present" if secret.nil? || secret.empty?

    encoded = Base64.urlsafe_encode64(JSON.generate(payload), padding: false)
    signing_input = "#{VERSION}.#{encoded}"
    signature = OpenSSL::HMAC.hexdigest("SHA256", secret, signing_input)
    "#{signing_input}.#{signature}"
  end

  def self.verify(token, secret: default_secret, now: Time.now.to_i)
    return nil unless token.is_a?(String) && !token.empty? && token.valid_encoding?
    return nil if secret.nil? || secret.empty?

    parts = token.split(".", 4)
    return nil unless parts.length == 3

    version, encoded, signature = parts
    return nil unless version == VERSION && !encoded.empty? && HEX_SHA256.match?(signature)

    expected = OpenSSL::HMAC.hexdigest("SHA256", secret, "#{version}.#{encoded}")
    return nil unless ActiveSupport::SecurityUtils.secure_compare(expected, signature)

    raw_json = Base64.urlsafe_decode64(encoded)
    parsed = JSON.parse(raw_json, allow_duplicate_key: false, max_nesting: 16)
    return nil unless parsed.is_a?(Hash)

    if parsed.key?("exp")
      exp = parsed["exp"]
      return nil unless exp.is_a?(Integer) && exp > now
    end

    parsed
  rescue ArgumentError, JSON::ParserError
    nil
  end
end
