require "base64"
require "json"
require "openssl"

class CapabilityTokenVerifier
  VERSION = "v1".freeze
  HEX_SHA256 = /\A[0-9a-f]{64}\z/

  def self.signing_secret(configuration)
    raw = configuration.broker_token.to_s.strip
    raw = ENV["BROKER_SANDBOX_CAPABILITY_SECRET"].to_s.strip if raw.empty?
    raw.empty? ? nil : raw
  end

  def self.verify(token, configuration:, now: Time.now.to_i)
    return nil unless token.is_a?(String) && !token.empty?

    parts = token.split(".", 4)
    return nil unless parts.length == 3 && parts[0] == VERSION

    version, payload_b64, sig_hex = parts
    return nil if payload_b64.blank? || !HEX_SHA256.match?(sig_hex)

    secret = signing_secret(configuration)
    return nil unless secret

    expected = OpenSSL::HMAC.hexdigest("SHA256", secret, "#{version}.#{payload_b64}")
    return nil unless ActiveSupport::SecurityUtils.secure_compare(sig_hex, expected)

    claims = JSON.parse(Base64.urlsafe_decode64(payload_b64))
    return nil unless claims.is_a?(Hash) && claims["exp"].is_a?(Integer) && claims["exp"] > now

    claims
  rescue ArgumentError, JSON::ParserError
    nil
  end

  def self.decode_unverified(token)
    return nil unless token.is_a?(String) && !token.empty?

    parts = token.split(".", 4)
    return nil unless parts.length == 3 && parts[0] == VERSION && parts[1].present?

    parsed = JSON.parse(Base64.urlsafe_decode64(parts[1]))
    parsed.is_a?(Hash) ? parsed : nil
  rescue ArgumentError, JSON::ParserError
    nil
  end
end
