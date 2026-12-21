# frozen_string_literal: true

require "base64"
require "json"
require "openssl"

class SandboxCapabilityToken
  class Invalid < StandardError; end
  class MissingSecret < StandardError; end

  VERSION = "v1"
  DEFAULT_TTL_SECONDS = 60
  MAX_TTL_SECONDS = 60
  raise "SandboxCapabilityToken TTL exceeds 60s revocation SLA" if DEFAULT_TTL_SECONDS > 60 || MAX_TTL_SECONDS > 60

  HEX_SHA256 = /\A[0-9a-f]{64}\z/
  BASE64URL = /\A[A-Za-z0-9_-]+\z/

  SECRET_ENV_VARS_BY_APP = {
    "BROKER" => %w[BROKER_SANDBOX_CAPABILITY_SECRET BROKER_PROVISIONER_TOKEN PROVISIONER_TOKEN].freeze,
    "PROVISIONER" => %w[PROVISIONER_SANDBOX_CAPABILITY_SECRET PROVISIONER_BROKER_TOKEN PROVISIONER_TOKEN].freeze
  }.freeze
  DEFAULT_SECRET_ENV_VARS = %w[
    BROKER_SANDBOX_CAPABILITY_SECRET
    PROVISIONER_SANDBOX_CAPABILITY_SECRET
    BROKER_PROVISIONER_TOKEN
    PROVISIONER_BROKER_TOKEN
    PROVISIONER_TOKEN
  ].freeze

  class << self
    attr_writer :secret_env_vars

    def secret_env_vars
      @secret_env_vars || default_secret_env_vars
    end

    def default_secret
      vars = secret_env_vars
      value = vars.lazy.map { |name| ENV[name] }.find { |v| !v.nil? && !v.strip.empty? }
      raise MissingSecret, "#{vars.join(" / ")} must be configured" if value.nil?

      value
    end
    alias_method :secret, :default_secret

    def mint(payload, secret: nil)
      signing_secret = secret.nil? ? default_secret : secret
      raise ArgumentError, "payload must be a Hash" unless payload.is_a?(Hash)
      raise MissingSecret, "signing secret must be present" if signing_secret.nil? || signing_secret.strip.empty?

      encoded = Base64.urlsafe_encode64(JSON.generate(payload), padding: false)
      signing_input = "#{VERSION}.#{encoded}"
      signature = OpenSSL::HMAC.hexdigest("SHA256", signing_secret, signing_input)
      "#{signing_input}.#{signature}"
    end
    alias_method :sign, :mint

    def verify(token, secret: nil, now: Time.now.to_i)
      verify!(token, secret: secret, now: now)
    rescue Invalid, MissingSecret
      nil
    end

    def verify!(token, secret: nil, now: Time.now.to_i)
      signing_secret = secret.nil? ? default_secret : secret
      raise MissingSecret, "verification secret must be present" if signing_secret.nil? || signing_secret.strip.empty?
      raise Invalid, "missing token" unless token.is_a?(String) && !token.empty? && token.valid_encoding?

      parts = token.split(".", -1)
      raise Invalid, "malformed token" unless parts.length == 3

      version, encoded_payload, signature = parts
      raise Invalid, "unsupported version" unless version == VERSION
      raise Invalid, "malformed payload" unless BASE64URL.match?(encoded_payload)
      raise Invalid, "malformed signature" unless HEX_SHA256.match?(signature)

      expected = OpenSSL::HMAC.hexdigest("SHA256", signing_secret, "#{version}.#{encoded_payload}")
      raise Invalid, "invalid signature" unless ActiveSupport::SecurityUtils.secure_compare(expected, signature)

      raw_json = Base64.urlsafe_decode64(encoded_payload)
      payload = JSON.parse(raw_json, allow_duplicate_key: false, max_nesting: 16)
      raise Invalid, "payload must be an object" unless payload.is_a?(Hash)

      exp = payload["exp"]
      raise Invalid, "missing expiration" unless exp.is_a?(Integer)
      raise Invalid, "token expired" unless exp > now

      session_id = payload["session_id"]
      raise Invalid, "missing session_id" unless session_id.is_a?(String) && !session_id.strip.empty?

      payload
    rescue ArgumentError, JSON::ParserError => e
      raise Invalid, "invalid token payload: #{e.message}"
    end

    private

    def default_secret_env_vars
      app_prefix = defined?(Rails) && Rails.application ? Rails.application.class.module_parent_name.upcase : nil
      SECRET_ENV_VARS_BY_APP.fetch(app_prefix, DEFAULT_SECRET_ENV_VARS)
    end
  end
end
