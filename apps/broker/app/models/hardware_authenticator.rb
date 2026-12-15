require "openssl"

class HardwareAuthenticator < ActiveRecord::Base
  class SignCountReplay < StandardError; end
  class InvalidPublicKey < StandardError; end

  CREDENTIAL_ID_FORMAT = /\A[A-Za-z0-9._-]{4,256}\z/
  OPERATOR_ID_FORMAT = /\A[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}\z/

  scope :active, -> { where(revoked_at: nil) }

  validates :credential_id, presence: true, uniqueness: true, format: {with: CREDENTIAL_ID_FORMAT}
  validates :operator_id, presence: true, format: {with: OPERATOR_ID_FORMAT}
  validates :label, presence: true, length: {maximum: 128}
  validates :public_key_pem, presence: true
  validates :sign_count, numericality: {only_integer: true, greater_than_or_equal_to: 0}
  validate :validate_supported_public_key

  def active?
    revoked_at.nil?
  end

  def revoked?
    revoked_at.present?
  end

  def public_key
    @public_key ||= OpenSSL::PKey.read(public_key_pem.to_s.strip)
  rescue OpenSSL::PKey::PKeyError => e
    raise InvalidPublicKey, "Invalid public key PEM: #{e.message}"
  end

  def key_algorithm
    key = public_key
    if key.oid == "ED25519"
      "Ed25519"
    elsif ec_p256_key?(key)
      "ES256"
    else
      key.oid
    end
  end

  def verify_signature?(signed_data, signature_bytes)
    return false unless active?
    return false unless signed_data.is_a?(String) && signature_bytes.is_a?(String) && !signature_bytes.empty?

    key = public_key
    if key.oid == "ED25519"
      key.verify(nil, signature_bytes, signed_data)
    elsif ec_p256_key?(key)
      key.verify(OpenSSL::Digest::SHA256.new, signature_bytes, signed_data)
    else
      false
    end
  rescue OpenSSL::PKey::PKeyError, InvalidPublicKey
    false
  end

  def verify_and_advance_sign_count!(new_sign_count)
    unless new_sign_count.is_a?(Integer) && new_sign_count >= 0
      raise SignCountReplay, "sign_count must be a non-negative integer"
    end

    with_lock do
      reload
      if (sign_count.positive? || new_sign_count.positive?) && new_sign_count <= sign_count
        raise SignCountReplay, "hardware authenticator sign_count #{new_sign_count} did not advance past #{sign_count}"
      end

      update!(sign_count: new_sign_count)
      self
    end
  end

  def revoke!(at: Time.current)
    return self if revoked?

    update!(revoked_at: at)
    self
  end

  def to_api_hash
    {
      "credential_id" => credential_id,
      "operator_id" => operator_id,
      "label" => label,
      "algorithm" => key_algorithm,
      "sign_count" => sign_count,
      "aaguid" => aaguid,
      "status" => active? ? "active" : "revoked",
      "revoked_at" => revoked_at&.utc&.iso8601(6),
      "created_at" => created_at&.utc&.iso8601(6)
    }
  end

  private

  def validate_supported_public_key
    pem = public_key_pem.to_s.strip
    unless pem.start_with?("-----BEGIN PUBLIC KEY-----") && pem.end_with?("-----END PUBLIC KEY-----")
      errors.add(:public_key_pem, "must be a SPKI PEM PUBLIC KEY")
      return
    end

    key = OpenSSL::PKey.read(pem)
    unless key.oid == "ED25519" || ec_p256_key?(key)
      errors.add(:public_key_pem, "must be an ECDSA P-256 or Ed25519 public key")
    end
  rescue OpenSSL::PKey::PKeyError
    errors.add(:public_key_pem, "is not a valid public key")
  end

  def ec_p256_key?(key)
    return false unless key.is_a?(OpenSSL::PKey::EC) || key.oid == "id-ecPublicKey"

    group_name = key.respond_to?(:group) ? key.group&.curve_name : nil
    %w[prime256v1 secp256r1].include?(group_name)
  end
end
