module OperatorJws
  MAX_TOKEN_BYTES = CompactJws::MAX_LAUNCH_BYTES
  ID = /\A[0-9a-f]{32}\z/

  class Invalid < StandardError; end

  def self.verify(token, key, type:, allow_comments: true)
    claims = CompactJws.verify(token, key, type: type, allow_comments: allow_comments)
    raise Invalid unless claims.is_a?(Hash)

    claims
  rescue CompactJws::Invalid
    raise Invalid
  end

  def self.verify_session!(token, configuration, type, keys, window, alternate_keys: nil, optional_keys: [])
    claims = verify(token, configuration.operator_public_key, type: type)
    bindings = configuration.launch_bindings
    claim_keys = (claims.keys - optional_keys).sort
    unless (claim_keys == keys || claim_keys == alternate_keys) &&
        id?(claims["session_id"]) &&
        valid_window?(claims["iat"], claims["exp"], max_seconds: window)
      raise Invalid
    end
    if configuration.catalog
      unless claims["aud"] == bindings.fetch("aud") &&
          configuration.catalog.current_revision?(claims["policy_revision"])
        raise Invalid
      end
    else
      raise Invalid unless claims.slice(*bindings.keys) == bindings
    end
    claims
  end

  def self.id?(value)
    value.is_a?(String) && ID.match?(value)
  end

  def self.valid_window?(issued_at, expires_at, max_seconds:)
    issued_at.is_a?(Integer) && expires_at.is_a?(Integer) && (1..max_seconds).cover?(expires_at - issued_at)
  end
end
