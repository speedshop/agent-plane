# frozen_string_literal: true

require "base64"
require "digest"
require "json"
require "openssl"
require "securerandom"

# Issues short-lived, per-operation credentials sealed cryptographically to a
# single (surface, operation, operation_id, sandbox_id) tuple so out-of-process
# compute surface plugins never access the Broker's private store and cannot
# replay a sealed credential across operations or surfaces (SEC-SURFACE-PLUGIN-BOUNDARY).
class SurfaceOperationCredentialService
  VALID_OPERATIONS = %w[
    create state exec_bounded read_file write_file terminate
    prepare_image suspend wake snapshot place_harness egress_policy preview_tunnel
  ].freeze

  DEFAULT_TTL_SECONDS = 30
  MAX_TTL_SECONDS = 60
  raise "SurfaceOperationCredentialService TTL exceeds 60s revocation SLA" if DEFAULT_TTL_SECONDS > 60 || MAX_TTL_SECONDS > 60
  CIPHER_NAME = "aes-256-gcm"
  IV_BYTES = 12
  TAG_BYTES = 16

  class Error < StandardError; end
  class SealingError < Error; end
  class VerificationError < Error; end

  def self.seal!(surface:, operation:, operation_id:, sandbox_id: nil, ttl_seconds: DEFAULT_TTL_SECONDS, now: Time.now.utc)
    op = operation.to_s.strip.downcase
    raise SealingError, "unsupported operation: #{operation}" unless VALID_OPERATIONS.include?(op)

    op_id = operation_id.to_s.strip
    raise SealingError, "operation_id is required" if op_id.empty?

    ttl = Integer(ttl_seconds)
    raise SealingError, "ttl_seconds must be between 1 and #{MAX_TTL_SECONDS}" unless ttl >= 1 && ttl <= MAX_TTL_SECONDS

    sealed_secret = surface.sealed_credential
    raise SealingError, "surface '#{surface.name}' has no credential configured" unless sealed_secret

    jti = SecureRandom.hex(16)
    iat = now.to_i
    exp = iat + ttl
    aad = canonical_aad(surface: surface.name, operation: op, operation_id: op_id, sandbox_id: sandbox_id, jti: jti, exp: exp)

    key = derive_operation_key(surface: surface.name, operation: op, operation_id: op_id, jti: jti)
    ciphertext_b64 = nil
    iv_b64 = nil
    tag_b64 = nil

    sealed_secret.expose do |raw_credential|
      payload = JSON.generate({
        "credential" => raw_credential,
        "surface" => surface.name,
        "provider" => surface.provider,
        "operation" => op,
        "operation_id" => op_id,
        "sandbox_id" => sandbox_id,
        "jti" => jti,
        "iat" => iat,
        "exp" => exp
      })

      cipher = OpenSSL::Cipher.new(CIPHER_NAME)
      cipher.encrypt
      cipher.key = key
      iv = cipher.random_iv
      cipher.auth_data = aad
      ct = cipher.update(payload) + cipher.final
      tag = cipher.auth_tag(TAG_BYTES)

      iv_b64 = Base64.strict_encode64(iv)
      tag_b64 = Base64.strict_encode64(tag)
      ciphertext_b64 = Base64.strict_encode64(ct)
    end

    {
      "v" => 1,
      "alg" => "AES-256-GCM",
      "surface" => surface.name,
      "provider" => surface.provider,
      "operation" => op,
      "operation_id" => op_id,
      "sandbox_id" => sandbox_id,
      "jti" => jti,
      "iat" => iat,
      "exp" => exp,
      "iv" => iv_b64,
      "tag" => tag_b64,
      "ciphertext" => ciphertext_b64
    }
  end

  def self.unseal!(envelope, expected_surface:, expected_operation:, expected_operation_id:, expected_sandbox_id: nil, now: Time.now.utc)
    raise VerificationError, "invalid envelope" unless envelope.is_a?(Hash)

    env = envelope.transform_keys(&:to_s)
    raise VerificationError, "surface mismatch" unless env["surface"] == expected_surface.to_s
    raise VerificationError, "operation mismatch" unless env["operation"] == expected_operation.to_s.strip.downcase
    raise VerificationError, "operation_id mismatch" unless env["operation_id"] == expected_operation_id.to_s
    raise VerificationError, "sandbox_id mismatch" unless env["sandbox_id"] == expected_sandbox_id

    exp = Integer(env["exp"])
    raise VerificationError, "sealed operation credential expired" if now.to_i >= exp

    jti = env["jti"].to_s
    raise VerificationError, "missing jti" if jti.empty?

    aad = canonical_aad(
      surface: env["surface"],
      operation: env["operation"],
      operation_id: env["operation_id"],
      sandbox_id: env["sandbox_id"],
      jti: jti,
      exp: exp
    )
    key = derive_operation_key(
      surface: env["surface"],
      operation: env["operation"],
      operation_id: env["operation_id"],
      jti: jti
    )

    cipher = OpenSSL::Cipher.new(CIPHER_NAME)
    cipher.decrypt
    cipher.key = key
    cipher.iv = Base64.strict_decode64(env.fetch("iv"))
    cipher.auth_tag = Base64.strict_decode64(env.fetch("tag"))
    cipher.auth_data = aad
    plaintext = cipher.update(Base64.strict_decode64(env.fetch("ciphertext"))) + cipher.final
    JSON.parse(plaintext)
  rescue KeyError, ArgumentError, JSON::ParserError, OpenSSL::Cipher::CipherError => e
    raise VerificationError, "failed to verify sealed operation credential: #{e.message}"
  end

  def self.canonical_aad(surface:, operation:, operation_id:, sandbox_id:, jti:, exp:)
    "ap-surface-op-v1|#{surface}|#{operation}|#{operation_id}|#{sandbox_id}|#{jti}|#{exp}"
  end

  def self.derive_operation_key(surface:, operation:, operation_id:, jti:)
    master = Connection.encryption_key_bytes
    if master.nil?
      raw = ENV["BROKER_SURFACE_SEAL_KEY"]
      if raw && !raw.empty?
        master = Digest::SHA256.digest(raw)
      else
        # Derive ephemeral per-process sealing key if neither env key is set in test/dev
        @ephemeral_process_key ||= SecureRandom.random_bytes(32)
        master = @ephemeral_process_key
      end
    end
    OpenSSL::HMAC.digest("SHA256", master, "surface-op-key|#{surface}|#{operation}|#{operation_id}|#{jti}")
  end
end
