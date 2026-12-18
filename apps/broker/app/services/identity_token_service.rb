require "securerandom"

class IdentityTokenService
  class Error < StandardError
    attr_reader :code, :http_status

    def initialize(message = nil, code: "identity_error", http_status: 400)
      @code = code
      @http_status = http_status
      super(message || code)
    end
  end

  class InvalidRequest < Error
    def initialize(message = "invalid_request", code: "invalid_request")
      super(message, code: code, http_status: 400)
    end
  end

  class InvalidToken < Error
    def initialize(message = "invalid_token", code: "invalid_token")
      super(message, code: code, http_status: 401)
    end
  end

  class TokenExpired < Error
    def initialize(message = "token_expired", code: "token_expired")
      super(message, code: code, http_status: 401)
    end
  end

  class IdentityClosed < Error
    def initialize(message = "identity_closed", code: "identity_closed")
      super(message, code: code, http_status: 401)
    end
  end

  class InvalidAudience < Error
    def initialize(message = "invalid_audience", code: "invalid_audience")
      super(message, code: code, http_status: 403)
    end
  end

  class GatewayNotAllowed < Error
    def initialize(message = "gateway_not_allowed", code: "gateway_not_allowed")
      super(message, code: code, http_status: 403)
    end
  end

  def self.issue!(identity_type:, identity_id:, audience:, session_id: nil, ttl_seconds: IdentityToken::DEFAULT_TTL_SECONDS, compartment: "default", act_as_gateway: nil, at: Time.current)
    new.issue!(
      identity_type: identity_type,
      identity_id: identity_id,
      session_id: session_id,
      audience: audience,
      ttl_seconds: ttl_seconds,
      compartment: compartment,
      act_as_gateway: act_as_gateway,
      at: at
    )
  end

  def self.verify!(raw_token, expected_audience:, at: Time.current)
    new.verify!(raw_token, expected_audience: expected_audience, at: at)
  end

  def self.renew!(raw_token, ttl_seconds: IdentityToken::DEFAULT_TTL_SECONDS, at: Time.current)
    new.renew!(raw_token, ttl_seconds: ttl_seconds, at: at)
  end

  def self.exchange!(gateway_token:, session_token:, target_audience: "broker", ttl_seconds: IdentityToken::DEFAULT_TTL_SECONDS, at: Time.current)
    new.exchange!(
      gateway_token: gateway_token,
      session_token: session_token,
      target_audience: target_audience,
      ttl_seconds: ttl_seconds,
      at: at
    )
  end

  def self.close_identity!(identity_type:, identity_id:, compartment: nil, settings: nil, stop_harnesses: true, notify_provisioner: :if_children, at: Time.current)
    new.close_identity!(
      identity_type: identity_type,
      identity_id: identity_id,
      compartment: compartment,
      settings: settings,
      stop_harnesses: stop_harnesses,
      notify_provisioner: notify_provisioner,
      at: at
    )
  end

  def issue!(identity_type:, identity_id:, audience:, session_id: nil, ttl_seconds: IdentityToken::DEFAULT_TTL_SECONDS, compartment: "default", act_as_gateway: nil, at: Time.current)
    type = identity_type.to_s
    raise InvalidRequest.new("unsupported identity_type", code: "invalid_request") unless IdentityToken::IDENTITY_TYPES.include?(type)
    raise InvalidRequest.new("identity_id required", code: "invalid_request") unless identity_id.is_a?(String) && !identity_id.strip.empty?
    raise InvalidRequest.new("audience required", code: "invalid_request") unless audience.is_a?(String) && !audience.strip.empty?

    ttl = validate_ttl!(ttl_seconds)
    raise IdentityClosed unless identity_active?(type, identity_id)

    effective_session_id = session_id.presence || (type == "session" ? identity_id : nil)
    token_record, raw_token = mint_token!(
      identity_type: type,
      identity_id: identity_id,
      session_id: effective_session_id,
      compartment: compartment.presence || "default",
      audience: audience,
      act_as_gateway: act_as_gateway,
      expires_at: at + ttl.seconds
    )

    AuditLog.record!(
      event_type: "request",
      session_id: effective_session_id,
      actor: act_as_gateway || "broker",
      capability: "identity",
      action: "issue_token",
      outcome: "allowed",
      details: {
        token_id: token_record.token_id,
        identity_type: type,
        identity_id: identity_id,
        audience: audience,
        ttl_seconds: ttl,
        max_ttl_seconds: IdentityToken::MAX_TTL_SECONDS
      }
    )

    [token_record, raw_token]
  end

  def verify!(raw_token, expected_audience:, at: Time.current)
    raise InvalidRequest.new("expected_audience required", code: "invalid_request") unless expected_audience.is_a?(String) && !expected_audience.strip.empty?

    token = IdentityToken.authenticate(raw_token)
    raise InvalidToken unless token
    raise IdentityClosed if token.revoked?
    raise TokenExpired if token.expired?(at: at)
    raise InvalidAudience unless token.audience == expected_audience
    raise IdentityClosed unless identity_active?(token.identity_type, token.identity_id)

    if token.dual_principal?
      gateway = ServiceIdentity.find_by(service_id: token.act_as_gateway)
      raise IdentityClosed.new("gateway identity closed", code: "gateway_identity_closed") unless gateway&.active?
      raise GatewayNotAllowed.new("gateway audience not allowed", code: "gateway_audience_not_allowed") unless gateway.allows_audience?(expected_audience)

      if token.session_id.present? && token.identity_type != "sandbox"
        raise IdentityClosed unless identity_active?("session", token.session_id)
      end
    end

    token
  end

  def renew!(raw_token, ttl_seconds: IdentityToken::DEFAULT_TTL_SECONDS, at: Time.current)
    ttl = validate_ttl!(ttl_seconds)

    token = IdentityToken.authenticate(raw_token)
    raise InvalidToken unless token
    raise IdentityClosed if token.revoked?
    raise TokenExpired if token.expired?(at: at)
    raise IdentityClosed unless identity_active?(token.identity_type, token.identity_id)

    if token.dual_principal?
      raise GatewayNotAllowed.new("exchanged gateway tokens cannot be directly renewed", code: "exchanged_token_cannot_renew")
    end

    new_record, raw_new_token = mint_token!(
      identity_type: token.identity_type,
      identity_id: token.identity_id,
      session_id: token.session_id,
      compartment: token.compartment,
      audience: token.audience,
      act_as_gateway: nil,
      expires_at: at + ttl.seconds
    )

    AuditLog.record!(
      event_type: "request",
      session_id: token.session_id,
      actor: token.identity_id,
      capability: "identity",
      action: "renew_token",
      outcome: "allowed",
      details: {
        previous_token_id: token.token_id,
        token_id: new_record.token_id,
        identity_type: token.identity_type,
        identity_id: token.identity_id,
        audience: token.audience,
        ttl_seconds: ttl
      }
    )

    [new_record, raw_new_token]
  end

  def exchange!(gateway_token:, session_token:, target_audience: "broker", ttl_seconds: IdentityToken::DEFAULT_TTL_SECONDS, at: Time.current)
    raise InvalidRequest.new("target_audience required", code: "invalid_request") unless target_audience.is_a?(String) && !target_audience.strip.empty?
    ttl = validate_ttl!(ttl_seconds)

    gateway = ServiceIdentity.authenticate(gateway_token)
    raise InvalidToken.new("invalid gateway token", code: "invalid_gateway_token") unless gateway
    raise IdentityClosed.new("gateway identity closed", code: "gateway_identity_closed") if gateway.revoked?
    raise GatewayNotAllowed.new("gateway not allowed for target audience", code: "gateway_audience_not_allowed") unless gateway.allows_audience?(target_audience)

    session_tok = IdentityToken.authenticate(session_token)
    if session_tok
      raise IdentityClosed if session_tok.revoked?
      raise TokenExpired if session_tok.expired?(at: at)
      raise InvalidRequest.new("cannot exchange an already exchanged token", code: "cannot_exchange_dual_principal_token") if session_tok.dual_principal?
      raise InvalidAudience.new("session token was not issued for this gateway", code: "invalid_audience") unless session_tok.audience == gateway.service_id
      raise IdentityClosed unless identity_active?(session_tok.identity_type, session_tok.identity_id)

      effective_session_id = session_tok.session_id || (session_tok.identity_type == "session" ? session_tok.identity_id : nil)
      if effective_session_id.present?
        raise IdentityClosed unless identity_active?("session", effective_session_id)
      end

      source_identity_type = session_tok.identity_type
      source_identity_id = session_tok.identity_id
      source_compartment = session_tok.compartment
      source_expires_at = session_tok.expires_at
      source_token_id = session_tok.token_id
    elsif gateway.service_kind == "mcp-gateway" && session_token.is_a?(String) && session_token.start_with?(McpToken::TOKEN_PREFIX)
      mcp_tok = McpToken.authenticate(session_token)
      raise InvalidToken.new("invalid session token", code: "invalid_session_token") unless mcp_tok
      raise IdentityClosed if mcp_tok.revoked?
      raise TokenExpired if mcp_tok.expired?

      if mcp_tok.metadata.is_a?(Hash) && mcp_tok.metadata["actor"] == "operator" && mcp_tok.metadata["sandbox_id"].present?
        sandbox_id = mcp_tok.metadata["sandbox_id"].to_s
        raise IdentityClosed unless identity_active?("sandbox", sandbox_id)

        effective_session_id = mcp_tok.session_id
        source_identity_type = "sandbox"
        source_identity_id = sandbox_id
      else
        raise IdentityClosed unless identity_active?("session", mcp_tok.session_id)

        effective_session_id = mcp_tok.session_id
        source_identity_type = "session"
        source_identity_id = mcp_tok.session_id
      end
      source_compartment = mcp_tok.compartment
      source_expires_at = mcp_tok.expires_at
      source_token_id = "mcp_#{mcp_tok.id}"
    else
      raise InvalidToken.new("invalid session token", code: "invalid_session_token")
    end

    expires_at = [source_expires_at, at + ttl.seconds].min

    exchanged_record, raw_exchanged_token = mint_token!(
      identity_type: source_identity_type,
      identity_id: source_identity_id,
      session_id: effective_session_id,
      compartment: source_compartment,
      audience: target_audience,
      act_as_gateway: gateway.service_id,
      expires_at: expires_at
    )

    AuditLog.record!(
      event_type: "request",
      session_id: effective_session_id,
      actor: gateway.service_id,
      capability: "identity",
      action: "exchange_token",
      outcome: "allowed",
      details: {
        token_id: exchanged_record.token_id,
        source_token_id: source_token_id,
        gateway: gateway.service_id,
        identity_type: source_identity_type,
        identity_id: source_identity_id,
        target_audience: target_audience,
        expires_at: expires_at.utc.iso8601(6)
      }
    )

    [exchanged_record, raw_exchanged_token]
  end

  def close_identity!(identity_type:, identity_id:, compartment: nil, settings: nil, stop_harnesses: true, notify_provisioner: :if_children, at: Time.current)
    type = identity_type.to_s
    raise InvalidRequest.new("unsupported identity_type", code: "invalid_request") unless IdentityToken::IDENTITY_TYPES.include?(type)
    raise InvalidRequest.new("identity_id required", code: "invalid_request") unless identity_id.is_a?(String) && !identity_id.strip.empty?

    result = case type
    when "session"
      revocation = SessionIdentityRevocation.revoke!(
        session_id: identity_id,
        settings: settings,
        compartment: compartment,
        stop_harnesses: stop_harnesses,
        notify_provisioner: notify_provisioner
      )
      {
        closed: true,
        identity_type: type,
        identity_id: identity_id,
        max_propagation_seconds: IdentityToken::MAX_TTL_SECONDS,
        revoked_tokens: revocation[:revoked_identity_tokens] + revocation[:revoked_mcp_tokens],
        revoked_identity_tokens: revocation[:revoked_identity_tokens],
        revoked_grants: revocation[:revoked_grants],
        revoked_mcp_tokens: revocation[:revoked_mcp_tokens],
        revoked_stand_ins: revocation[:revoked_stand_ins],
        revoked_dynamic_secrets: revocation[:revoked_dynamic_secrets],
        cancelled_sandbox_ids: revocation[:cancelled_sandbox_ids],
        stopped_harness_ids: revocation[:stopped_harness_ids]
      }
    when "sandbox"
      revoked_id_tokens = revoke_identity_tokens_for!(type, identity_id, compartment: compartment, now: at)
      revoked_grants = CapabilityGrantService.revoke_sandbox!(sandbox_id: identity_id, compartment: compartment, at: at)
      cancelled_sandboxes = cancel_sandbox_lease!(identity_id, compartment: compartment, now: at)
      revoked_stand_ins = revoke_sandbox_stand_ins!(identity_id, compartment: compartment)
      revoked_secrets = revoke_sandbox_dynamic_secrets!(identity_id, compartment: compartment, now: at)
      {
        closed: true,
        identity_type: type,
        identity_id: identity_id,
        max_propagation_seconds: IdentityToken::MAX_TTL_SECONDS,
        revoked_tokens: revoked_id_tokens,
        revoked_identity_tokens: revoked_id_tokens,
        revoked_grants: revoked_grants,
        revoked_stand_ins: revoked_stand_ins,
        revoked_dynamic_secrets: revoked_secrets,
        cancelled_sandbox_ids: cancelled_sandboxes
      }
    when "gateway", "service"
      svc = ServiceIdentity.find_by(service_id: identity_id)
      svc.revoke!(at: at) if svc&.active?
      revoked_own = IdentityToken.where(revoked_at: nil)
        .where("(identity_type IN ('gateway', 'service') AND identity_id = :id) OR act_as_gateway = :id", id: identity_id)
        .update_all(revoked_at: at, updated_at: at)
      {
        closed: true,
        identity_type: type,
        identity_id: identity_id,
        max_propagation_seconds: IdentityToken::MAX_TTL_SECONDS,
        revoked_tokens: revoked_own,
        revoked_identity_tokens: revoked_own,
        service_revoked: svc.present?
      }
    end

    AuditLog.record!(
      event_type: "revoke",
      session_id: type == "session" ? identity_id : nil,
      actor: "broker",
      capability: "identity",
      action: "close_identity",
      outcome: "allowed",
      details: result
    )

    result
  end

  def identity_active?(identity_type, identity_id)
    case identity_type.to_s
    when "gateway", "service"
      svc = ServiceIdentity.find_by(service_id: identity_id)
      return true if svc.nil?
      svc.active?
    when "sandbox"
      return true unless ActiveRecord::Base.connection.data_source_exists?("sandbox_leases")
      lease = SandboxLease.find_by(sandbox_id: identity_id)
      return true if lease.nil?
      lease.status == SandboxLease::ACTIVE
    when "session"
      return true unless ActiveRecord::Base.connection.data_source_exists?("harness_leases")
      leases = HarnessLease.where(session_id: identity_id)
      return true if leases.empty?
      leases.where(status: HarnessLease::ACTIVE).exists?
    else
      false
    end
  end

  private

  def validate_ttl!(ttl_seconds)
    ttl = ttl_seconds.nil? ? IdentityToken::DEFAULT_TTL_SECONDS : ttl_seconds
    unless ttl.is_a?(Integer) && ttl.between?(IdentityToken::MIN_TTL_SECONDS, IdentityToken::MAX_TTL_SECONDS)
      raise InvalidRequest.new(
        "ttl_seconds must be an integer between #{IdentityToken::MIN_TTL_SECONDS} and #{IdentityToken::MAX_TTL_SECONDS}",
        code: "invalid_ttl"
      )
    end
    ttl
  end

  def mint_token!(identity_type:, identity_id:, session_id:, compartment:, audience:, act_as_gateway:, expires_at:)
    raw_token = "#{IdentityToken::TOKEN_PREFIX}#{SecureRandom.hex(32)}"
    record = IdentityToken.create!(
      token_id: "tok_#{SecureRandom.hex(16)}",
      token_digest: IdentityToken.digest(raw_token),
      identity_type: identity_type,
      identity_id: identity_id,
      session_id: session_id,
      compartment: compartment,
      audience: audience,
      act_as_gateway: act_as_gateway,
      expires_at: expires_at
    )
    [record, raw_token]
  rescue ActiveRecord::RecordInvalid => e
    raise InvalidRequest.new(e.message, code: "invalid_request")
  end

  def revoke_identity_tokens_for!(identity_type, identity_id, compartment:, now:)
    scope = IdentityToken.where(identity_type: identity_type, identity_id: identity_id, revoked_at: nil)
    scope = scope.where(compartment: compartment) if compartment.present?
    scope.update_all(revoked_at: now, updated_at: now)
  end

  def cancel_sandbox_lease!(sandbox_id, compartment:, now:)
    return [] unless ActiveRecord::Base.connection.data_source_exists?("sandbox_leases")

    scope = SandboxLease.where(sandbox_id: sandbox_id, status: SandboxLease::ACTIVE)
    scope = scope.where(compartment: compartment) if compartment.present?
    ids = scope.pluck(:sandbox_id)
    return [] if ids.empty?

    SandboxLease.where(sandbox_id: ids, status: SandboxLease::ACTIVE)
      .update_all(status: "cancelled", signed_lease: nil, updated_at: now)
    ids
  end

  def revoke_sandbox_stand_ins!(sandbox_id, compartment:)
    return 0 unless ActiveRecord::Base.connection.data_source_exists?("stand_ins")

    StandIn.revoke_sandbox!(sandbox_id: sandbox_id, compartment: compartment)
  end

  def revoke_sandbox_dynamic_secrets!(sandbox_id, compartment:, now:)
    return 0 unless ActiveRecord::Base.connection.data_source_exists?("dynamic_secrets")

    scope = DynamicSecret.where(sandbox_id: sandbox_id, status: "active")
    scope = scope.where(compartment: compartment) if compartment.present?
    scope.update_all(status: "revoked", revoked_at: now, cleanup_status: "cleaned_up", updated_at: now)
  end
end
