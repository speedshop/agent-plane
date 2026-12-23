require "base64"
require "json"

class SignedLease
  Invalid = Class.new(StandardError)
  ID = /\A[0-9a-f]{32}\z/
  COMPACT_JWS = /\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/
  MAX_ISSUANCE_WAIT = 2

  def self.verify_renewal(compact, configuration, operation, id)
    grant = decode_grant(compact, configuration, "ap-renew+jwt", allow_comments: false)
    unless grant["aud"] == configuration.runtime_id && grant["sub"] == id &&
        grant["jti"] == operation.operation_id && operation.runtime_id == configuration.runtime_id &&
        (grant.keys - %w[aud sub jti iat exp egress_attestation]).empty?
      raise Invalid
    end
    verify_window(grant, 3600)
    raise Invalid if grant["iat"] < Time.now.to_i - 60

    grant
  end

  def self.check_window!(claims)
    now = Time.now.to_i
    raise Invalid unless claims.fetch("iat") <= now && now < claims.fetch("exp")
  end

  def self.decode_grant(compact, configuration, type, allow_comments: true, max_bytes: 65_524)
    raise Invalid unless compact.is_a?(String) && compact.bytesize <= max_bytes && COMPACT_JWS.match?(compact)

    header, payload, signature = compact.split(".")
    signature_bytes = decode(signature)
    raise Invalid unless signature_bytes.bytesize == 64 &&
      configuration.lease_public_key.verify(nil, signature_bytes, "#{header}.#{payload}")
    grant_json_options = {allow_comments: allow_comments, allow_duplicate_key: false}
    raise Invalid unless JSON.parse(decode(header), **grant_json_options) == {"alg" => "EdDSA", "typ" => type}

    claims = JSON.parse(decode(payload), **grant_json_options)
    raise Invalid unless claims.is_a?(Hash) && valid_audience?(claims["aud"], configuration)

    claims
  rescue JSON::ParserError, ArgumentError, OpenSSL::PKey::PKeyError
    raise Invalid, cause: nil
  end

  def self.valid_audience?(aud, configuration)
    return false unless aud.is_a?(String) && !aud.empty?
    return true if aud == configuration.runtime_id
    return false unless defined?(ComputeSurfaceRegistry)

    surface = ComputeSurfaceRegistry.default.find(aud)
    surface&.plugin? == true
  end

  def self.verify_window(claims, lifetime)
    issued_at, expires_at = claims.values_at("iat", "exp")
    raise Invalid unless issued_at.is_a?(Integer) && expires_at.is_a?(Integer) && (1..lifetime).cover?(expires_at - issued_at)

    wait = issued_at - Time.now.to_r
    raise Invalid if wait > MAX_ISSUANCE_WAIT

    sleep(wait) if wait.positive?
    check_window!(claims)
    claims
  end

  def self.decode(segment)
    bytes = Base64.urlsafe_decode64(segment)
    raise Invalid unless Base64.urlsafe_encode64(bytes, padding: false) == segment

    bytes
  end

  def self.valid_id?(value)
    value.is_a?(String) && ID.match?(value)
  end

  def self.scope_name?(value)
    value.is_a?(String) && value.present? && value.bytesize <= 256
  end

  def self.integer_between?(value, min, max)
    value.is_a?(Integer) && (min..max).cover?(value)
  end

  private_class_method :decode, :decode_grant, :verify_window, :valid_id?, :scope_name?, :integer_between?
end
