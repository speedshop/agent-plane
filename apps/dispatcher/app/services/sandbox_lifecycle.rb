class SandboxLifecycle
  CLAIMS = %w[aud compartment exp iat policy_revision project repository session_id sub].freeze
  CANCEL_CLAIMS = %w[aud compartment exp iat policy_revision project repository sub].freeze

  def self.verify_cancel!(token, configuration, operation, now: Time.now.to_i)
    claims = OperatorJws.verify(token, configuration.operator_public_key, type: "ap-cancel+jwt", allow_comments: false)
    issued_at, expires_at = claims.values_at("iat", "exp")
    bindings_valid = if configuration.catalog
      claims["aud"] == configuration.broker_id &&
        claims["sub"] == operation.sandbox_id &&
        configuration.catalog.current_revision?(claims["policy_revision"]) &&
        %w[project compartment repository].all? { |key| claims[key].is_a?(String) && !claims[key].strip.empty? }
    else
      bindings = configuration.launch_bindings.merge("sub" => operation.sandbox_id)
      placement = bindings.slice(*SandboxOperation::PLACEMENT_BINDINGS)
      operation.slice(*placement.keys) == placement && claims.slice(*bindings.keys) == bindings
    end
    unless !operation.workspace? && !operation.snapshot_build? && bindings_valid &&
        claims.keys.sort == CANCEL_CLAIMS &&
        OperatorJws.valid_window?(issued_at, expires_at, max_seconds: 60) && issued_at <= now && now < expires_at
      raise OperatorJws::Invalid
    end
  end

  def self.verify!(token, key, action:, operation:, configuration: nil, now: Time.now.to_i)
    claims = OperatorJws.verify(token, key, type: "ap-#{action}+jwt")
    issued_at, expires_at = claims.values_at("iat", "exp")
    bindings_valid = if configuration&.catalog
      claims["aud"] == operation.broker_id &&
        claims["sub"] == operation.sandbox_id &&
        claims["session_id"] == operation.session_id &&
        (claims["policy_revision"] == operation.policy_revision ||
          configuration.catalog.current_revision?(claims["policy_revision"])) &&
        %w[project compartment repository].all? { |k| claims[k].is_a?(String) && !claims[k].strip.empty? }
    else
      bindings = operation.slice(*SandboxOperation::PLACEMENT_BINDINGS, "session_id").merge(
        "aud" => operation.broker_id, "sub" => operation.sandbox_id
      )
      claims.slice(*bindings.keys) == bindings
    end
    unless operation.session_id && claims.keys.sort == CLAIMS && bindings_valid &&
        OperatorJws.valid_window?(issued_at, expires_at, max_seconds: 60) && issued_at <= now && now < expires_at
      raise OperatorJws::Invalid
    end
  end
end
