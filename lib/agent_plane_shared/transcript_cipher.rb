# frozen_string_literal: true

require "base64"
require "digest"
require "openssl"

class TranscriptCipher
  CIPHER_NAME = "aes-256-gcm"
  IV_BYTES = 12
  TAG_BYTES = 16
  ENCRYPTION_PREFIX = "enc:v1:"
  DEFAULT_KEY_ENV_VARS = %w[
    DISPATCHER_ENCRYPTION_KEY
    DISPATCHER_TRANSCRIPT_KEY
    PROVISIONER_ENCRYPTION_KEY
    PROVISIONER_TRANSCRIPT_KEY
    SECRET_KEY_BASE
  ].freeze

  class ConfigurationError < StandardError; end
  class DecryptionError < StandardError; end

  class << self
    attr_writer :key_env_vars

    def key_env_vars
      @key_env_vars || default_key_env_vars
    end

    def encrypt(plaintext)
      key = encryption_key
      cipher = OpenSSL::Cipher.new(CIPHER_NAME)
      cipher.encrypt
      iv = OpenSSL::Random.random_bytes(IV_BYTES)
      cipher.key = key
      cipher.iv = iv
      cipher.auth_data = ""

      encrypted = cipher.update(plaintext.to_s.b) + cipher.final
      tag = cipher.auth_tag(TAG_BYTES)
      "#{ENCRYPTION_PREFIX}#{Base64.strict_encode64(iv + encrypted + tag)}"
    end

    def decrypt(encoded)
      raise DecryptionError, "Ciphertext must be a non-empty string" unless encoded.is_a?(String) && !encoded.empty?

      payload = encoded.delete_prefix(ENCRYPTION_PREFIX)
      raw = Base64.strict_decode64(payload)
      if raw.bytesize < IV_BYTES + TAG_BYTES
        raise DecryptionError, "Ciphertext payload is truncated"
      end

      iv = raw.byteslice(0, IV_BYTES)
      tag = raw.byteslice(raw.bytesize - TAG_BYTES, TAG_BYTES)
      encrypted = raw.byteslice(IV_BYTES, raw.bytesize - IV_BYTES - TAG_BYTES)

      cipher = OpenSSL::Cipher.new(CIPHER_NAME)
      cipher.decrypt
      cipher.key = encryption_key
      cipher.iv = iv
      cipher.auth_tag = tag
      cipher.auth_data = ""

      plaintext = cipher.update(encrypted) + cipher.final
      plaintext.force_encoding(Encoding::UTF_8)
    rescue ArgumentError, OpenSSL::Cipher::CipherError => error
      raise DecryptionError, "Failed to decrypt transcript ciphertext: #{error.message}"
    end

    def key_fingerprint
      Digest::SHA256.hexdigest(encryption_key)[0, 16]
    end

    private

    def default_key_env_vars
      app_prefix = defined?(Rails) && Rails.application ? Rails.application.class.module_parent_name.upcase : nil
      if app_prefix && !app_prefix.empty?
        ["#{app_prefix}_ENCRYPTION_KEY", "#{app_prefix}_TRANSCRIPT_KEY", "SECRET_KEY_BASE"]
      else
        DEFAULT_KEY_ENV_VARS
      end
    end

    def encryption_key
      raw_secret = key_env_vars.lazy.map { |name| ENV[name] }.find { |v| !v.nil? && !v.strip.empty? }
      if raw_secret.nil? && defined?(Rails) && Rails.application
        candidate = Rails.application.secret_key_base
        raw_secret = candidate unless candidate.nil? || candidate.to_s.strip.empty?
      end
      raise ConfigurationError, "Transcript encryption key is not configured" if raw_secret.nil?

      Digest::SHA256.digest(raw_secret.to_s)
    end
  end
end
