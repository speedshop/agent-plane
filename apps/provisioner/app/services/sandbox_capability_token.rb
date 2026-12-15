require "base64"
require "json"
require "openssl"

class SandboxCapabilityToken
  class Invalid < StandardError; end

  VERSION = "v1"
  DEFAULT_SECRET = "dev-sandbox-capability-secret"

  def self.secret
    ENV["PROVISIONER_SANDBOX_CAPABILITY_SECRET"].presence ||
      ENV["PROVISIONER_BROKER_TOKEN"].presence ||
      ENV["PROVISIONER_TOKEN"].presence ||
      DEFAULT_SECRET
  end

  def self.sign(payload, secret: self.secret)
    encoded_payload = Base64.urlsafe_encode64(JSON.generate(payload), padding: false)
    signing_input = "#{VERSION}.#{encoded_payload}"
    signature = OpenSSL::HMAC.hexdigest("SHA256", secret, signing_input)
    "#{signing_input}.#{signature}"
  end

  def self.verify(token, secret: self.secret, now: Time.now.to_i)
    verify!(token, secret: secret, now: now)
  rescue Invalid
    nil
  end

  def self.verify!(token, secret: self.secret, now: Time.now.to_i)
    raise Invalid, "missing token" unless token.is_a?(String) && !token.empty?

    parts = token.split(".", -1)
    raise Invalid, "malformed token" unless parts.length == 3

    version, encoded_payload, signature = parts
    raise Invalid, "unsupported version" unless version == VERSION
    raise Invalid, "malformed payload" unless /\A[A-Za-z0-9_-]+\z/.match?(encoded_payload)
    raise Invalid, "malformed signature" unless /\A[0-9a-f]{64}\z/.match?(signature)

    expected = OpenSSL::HMAC.hexdigest("SHA256", secret, "#{version}.#{encoded_payload}")
    raise Invalid, "invalid signature" unless ActiveSupport::SecurityUtils.secure_compare(signature, expected)

    raw_json = Base64.urlsafe_decode64(encoded_payload)
    payload = JSON.parse(raw_json)
    raise Invalid, "payload must be an object" unless payload.is_a?(Hash)

    exp = payload["exp"]
    raise Invalid, "missing expiration" if exp.nil? || !exp.is_a?(Integer)
    raise Invalid, "token expired" unless exp >= now

    session_id = payload["session_id"]
    raise Invalid, "missing session_id" unless session_id.is_a?(String) && !session_id.strip.empty?

    payload
  rescue ArgumentError, JSON::ParserError => e
    raise Invalid, "invalid token payload: #{e.message}"
  end
end
