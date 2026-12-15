class HarnessLease < SignedLease
  PLACEMENT = %w[aud compartment cpus exp harness iat interface jti memory_mib model_id project sandbox_id sealed session_id sub].freeze
  INTERFACES = {
    "pi" => %w[tui rpc].freeze,
    "claude" => %w[tui stream-json].freeze,
    "codex" => %w[tui rpc stream-json].freeze,
    "agy" => %w[tui rpc stream-json].freeze
  }.freeze
  MODEL_ID = /\A[!-~]{1,200}\z/
  MIN_SEALED_BYTES = 80
  MAX_SEALED_BYTES = 393_216
  SEALED = /\A[A-Za-z0-9_-]+\z/

  def self.verify(compact, configuration)
    claims = decode_grant(compact, configuration, "ap-harness+jwt", max_bytes: 524_288)
    raise Invalid unless claims.keys.sort == PLACEMENT && claims.values.grep(String).all?(&:valid_encoding?)
    raise Invalid unless claims.values_at("jti", "sub", "session_id").all? { |value| valid_id?(value) }
    raise Invalid unless claims["sandbox_id"].nil? || valid_id?(claims["sandbox_id"])
    raise Invalid unless claims.values_at("project", "compartment").all? { |value| scope_name?(value) }
    raise Invalid unless INTERFACES[claims["harness"]]&.include?(claims["interface"])
    raise Invalid unless claims["model_id"].is_a?(String) && MODEL_ID.match?(claims["model_id"])
    raise Invalid unless claims["sealed"].is_a?(String) &&
      claims["sealed"].bytesize.between?(MIN_SEALED_BYTES, MAX_SEALED_BYTES) &&
      SEALED.match?(claims["sealed"])
    raise Invalid unless integer_between?(claims["cpus"], 1, 1) && integer_between?(claims["memory_mib"], 1536, 1536)

    verify_window(claims, 3600)
  end

  def self.verify_suspend(compact, configuration, harness_id)
    claims = decode_grant(compact, configuration, "ap-harness-suspend+jwt")
    raise Invalid unless claims.keys.sort == %w[aud exp iat sub] && claims["sub"] == harness_id && valid_id?(harness_id)

    verify_window(claims, 60)
  end
end
