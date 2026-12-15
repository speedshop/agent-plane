require "base64"
require "digest"
require "openssl"

class TranscriptCipher
  CIPHER_NAME = "aes-256-gcm".freeze
  IV_BYTES = 12
  TAG_BYTES = 16

  class ConfigurationError < StandardError; end
  class DecryptionError < StandardError; end

  class << self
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
      Base64.strict_encode64(iv + encrypted + tag)
    end

    def decrypt(encoded)
      raise DecryptionError, "Ciphertext must be a non-empty string" unless encoded.is_a?(String) && !encoded.empty?

      raw = Base64.strict_decode64(encoded)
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

    def encryption_key
      raw_secret = ENV["DISPATCHER_ENCRYPTION_KEY"].presence ||
        ENV["DISPATCHER_TRANSCRIPT_KEY"].presence ||
        ENV["SECRET_KEY_BASE"].presence ||
        Rails.application.secret_key_base
      raise ConfigurationError, "Transcript encryption key is not configured" if raw_secret.blank?

      Digest::SHA256.digest(raw_secret.to_s)
    end
  end
end
