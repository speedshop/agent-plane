require "json"
require "securerandom"
require "set"
require "time"

class CapabilityGrantService
  class Error < StandardError
    attr_reader :code, :http_status, :reason

    def initialize(message = nil, code: "grant_error", http_status: 400, reason: nil)
      @code = code
      @http_status = http_status
      @reason = reason
      super(message || code)
    end
  end

  class InvalidRequest < Error
    def initialize(message = "invalid_request", code: "invalid_request")
      super(message, code: code, http_status: 400)
    end
  end

  class InvalidScope < Error
    def initialize(message = "invalid_scope", code: "invalid_scope")
      super(message, code: code, http_status: 422)
    end
  end

  class GrantEscalationForbidden < Error
    def initialize(message = "grant_escalation_forbidden", code: "grant_escalation_forbidden")
      super(message, code: code, http_status: 403)
    end
  end

  class GrantDenied < Error
    def initialize(message = "grant_denied", code: "grant_denied", reason: nil)
      super(message, code: code, http_status: 403, reason: reason)
    end
  end

  def self.issue!(**kwargs)
    new.issue!(**kwargs)
  end

  def self.issue_sandbox_grants!(**kwargs)
    new.issue_sandbox_grants!(**kwargs)
  end

  def self.authorize!(**kwargs)
    new.authorize!(**kwargs)
  end

  def self.transfer!(**kwargs)
    new.transfer!(**kwargs)
  end

  def self.revoke_sandbox!(sandbox_id:, compartment: nil, at: Time.current)
    new.revoke_sandbox!(sandbox_id: sandbox_id, compartment: compartment, at: at)
  end

  def self.revoke_session!(session_id:, compartment: nil, at: Time.current)
    new.revoke_session!(session_id: session_id, compartment: compartment, at: at)
  end

  def issue!(identity_type:, identity_id:, capability:, scope:, session_id: nil, compartment: "default", source: "template", expires_at: nil, ttl_seconds: nil, template_sandbox_grants: nil, single_use: false, tool_name: nil, arguments_sha256: nil, access_request_id: nil, at: Time.current)
    type = identity_type.to_s
    cap = capability.to_s
    src = (source.presence || "template").to_s
    comp = compartment.presence || "default"
    is_single_use = single_use == true

    validate_identity!(type, identity_id)
    raise InvalidRequest.new("unsupported capability", code: "invalid_request") unless CapabilityGrant::CAPABILITIES.include?(cap)
    raise InvalidRequest.new("unsupported grant source", code: "invalid_request") unless CapabilityGrant::SOURCES.include?(src)

    normalized_scope = validate_scope!(cap, scope)
    resolved_expiry = resolve_expiry!(expires_at: expires_at, ttl_seconds: ttl_seconds, at: at)
    effective_session_id = session_id.presence || (type == "session" ? identity_id : nil)

    if type == "sandbox"
      enforce_sandbox_issuance_rules!(
        sandbox_id: identity_id,
        session_id: effective_session_id,
        capability: cap,
        scope: normalized_scope,
        source: src,
        template_sandbox_grants: template_sandbox_grants
      )
    end

    if src == "approved_access_request" && !is_single_use && resolved_expiry.nil?
      raise InvalidRequest.new("every non-single-use approved grant must have an expiry", code: "expiry_required")
    end

    grant = CapabilityGrant.create!(
      grant_id: "grt_#{SecureRandom.hex(16)}",
      identity_type: type,
      identity_id: identity_id,
      session_id: effective_session_id,
      compartment: comp,
      capability: cap,
      scope_json: JSON.generate(normalized_scope),
      source: src,
      single_use: is_single_use,
      tool_name: tool_name.presence,
      arguments_sha256: arguments_sha256.presence,
      access_request_id: access_request_id.presence,
      expires_at: resolved_expiry
    )

    AuditLog.record!(
      event_type: "request",
      session_id: effective_session_id,
      actor: "broker",
      capability: cap,
      action: "issue_grant",
      outcome: "allowed",
      details: {
        grant_id: grant.grant_id,
        identity_type: type,
        identity_id: identity_id,
        compartment: comp,
        source: src,
        scope: normalized_scope,
        expires_at: resolved_expiry&.utc&.iso8601(6)
      }.compact
    )

    grant
  rescue ActiveRecord::RecordInvalid => e
    raise InvalidRequest.new(e.message, code: "invalid_request")
  end

  def issue_sandbox_grants!(sandbox_id:, template_sandbox_grants:, requested_grants: nil, session_id: nil, compartment: "default", expires_at: nil, ttl_seconds: nil, at: Time.current)
    validate_identity!("sandbox", sandbox_id)
    comp = compartment.presence || "default"
    resolved_expiry = resolve_expiry!(expires_at: expires_at, ttl_seconds: ttl_seconds, at: at)

    allowed_entries = normalize_grant_entries!(template_sandbox_grants)
    allowed_entries.each do |entry|
      if CapabilityGrant::SESSION_ONLY_CAPABILITIES.include?(entry[:capability])
        audit_refusal!(
          session_id: session_id,
          actor: sandbox_id,
          capability: entry[:capability],
          action: "issue_sandbox_grants",
          error: "grant_escalation_forbidden",
          detail: "session-only capability #{entry[:capability]} cannot be granted to a sandbox"
        )
        raise GrantEscalationForbidden, "session-only capability #{entry[:capability]} cannot be granted to a sandbox"
      end
      entry[:scope] = validate_scope!(entry[:capability], entry[:scope])
    end

    target_entries = if requested_grants.nil? || (requested_grants.respond_to?(:empty?) && requested_grants.empty?)
      allowed_entries
    else
      req_entries = normalize_grant_entries!(requested_grants)
      req_entries.each do |req|
        if CapabilityGrant::SESSION_ONLY_CAPABILITIES.include?(req[:capability])
          audit_refusal!(
            session_id: session_id,
            actor: sandbox_id,
            capability: req[:capability],
            action: "issue_sandbox_grants",
            error: "grant_escalation_forbidden",
            detail: "sandbox cannot request session-only capability #{req[:capability]}"
          )
          raise GrantEscalationForbidden, "sandbox cannot request session-only capability #{req[:capability]}"
        end

        req[:scope] = validate_scope!(req[:capability], req[:scope])
        covered = allowed_entries.any? do |allowed|
          allowed[:capability] == req[:capability] && scope_within?(req[:capability], req[:scope], allowed[:scope])
        end
        unless covered
          audit_refusal!(
            session_id: session_id,
            actor: sandbox_id,
            capability: req[:capability],
            action: "issue_sandbox_grants",
            error: "grant_escalation_forbidden",
            detail: "requested sandbox grant for #{req[:capability]} exceeds template sandbox grants"
          )
          raise GrantEscalationForbidden, "requested sandbox grant for #{req[:capability]} exceeds template sandbox grants"
        end
      end
      req_entries
    end

    created = []
    CapabilityGrant.transaction do
      target_entries.each do |entry|
        created << CapabilityGrant.create!(
          grant_id: "grt_#{SecureRandom.hex(16)}",
          identity_type: "sandbox",
          identity_id: sandbox_id,
          session_id: session_id.presence,
          compartment: comp,
          capability: entry[:capability],
          scope_json: JSON.generate(entry[:scope]),
          source: "template",
          expires_at: resolved_expiry
        )
      end
    end

    AuditLog.record!(
      event_type: "request",
      session_id: session_id.presence,
      actor: "broker",
      capability: "sandbox",
      action: "issue_sandbox_grants",
      outcome: "allowed",
      details: {
        sandbox_id: sandbox_id,
        standalone: session_id.blank?,
        compartment: comp,
        grant_ids: created.map(&:grant_id),
        capabilities: created.map(&:capability)
      }
    )

    created
  rescue ActiveRecord::RecordInvalid => e
    raise InvalidRequest.new(e.message, code: "invalid_request")
  end

  def authorize!(identity_type:, identity_id:, capability:, target:, session_id: nil, compartment: nil, at: Time.current)
    type = identity_type.to_s
    cap = capability.to_s
    validate_identity!(type, identity_id)
    raise InvalidRequest.new("unsupported capability", code: "invalid_request") unless CapabilityGrant::CAPABILITIES.include?(cap)
    raise InvalidRequest.new("target must be a JSON object", code: "invalid_request") unless target.is_a?(Hash)

    effective_session_id = session_id.presence || (type == "session" ? identity_id : nil)

    if type == "sandbox" && CapabilityGrant::SESSION_ONLY_CAPABILITIES.include?(cap)
      audit_refusal!(
        session_id: effective_session_id,
        actor: identity_id,
        capability: cap,
        action: "authorize_grant",
        error: "grant_denied",
        detail: "sandbox identities cannot access session-only capability #{cap}",
        extra: {identity_type: type, identity_id: identity_id, target: target}
      )
      raise GrantDenied.new("sandbox identities cannot access session-only capability #{cap}", code: "grant_denied", reason: "sandbox_session_only_forbidden")
    end

    id_service = IdentityTokenService.new
    unless id_service.identity_active?(type, identity_id)
      audit_refusal!(
        session_id: effective_session_id,
        actor: identity_id,
        capability: cap,
        action: "authorize_grant",
        error: "grant_denied",
        detail: "identity is closed",
        extra: {identity_type: type, identity_id: identity_id, target: target, reason: "identity_closed"}
      )
      raise GrantDenied.new("identity is closed", code: "grant_denied", reason: "identity_closed")
    end

    grants_scope = CapabilityGrant.for_identity(type, identity_id).for_capability(cap)
    grants_scope = grants_scope.where(compartment: compartment) if compartment.present?
    all_grants = grants_scope.order(:id).to_a

    active_grants = all_grants.select { |g| g.active?(at: at) }
    matched = active_grants.find { |g| g.matches_request?(target) }

    if matched
      grant_session_id = matched.session_id || effective_session_id
      if grant_session_id.present? && !id_service.identity_active?("session", grant_session_id)
        audit_refusal!(
          session_id: grant_session_id,
          actor: identity_id,
          capability: cap,
          action: "authorize_grant",
          error: "grant_denied",
          detail: "parent session is closed",
          extra: {identity_type: type, identity_id: identity_id, target: target, reason: "session_closed"}
        )
        raise GrantDenied.new("parent session is closed", code: "grant_denied", reason: "session_closed")
      end

      if matched.single_use?
        begin
          matched.consume_single_use!(at: at)
        rescue CapabilityGrant::GrantAlreadyConsumed => e
          audit_refusal!(
            session_id: grant_session_id,
            actor: identity_id,
            capability: cap,
            action: "authorize_grant",
            error: "grant_already_consumed",
            detail: e.message,
            extra: {identity_type: type, identity_id: identity_id, grant_id: matched.grant_id, target: target, reason: "grant_already_consumed"}
          )
          raise GrantDenied.new(e.message, code: "grant_already_consumed", reason: "grant_already_consumed")
        end
      end

      AuditLog.record!(
        event_type: "decision",
        session_id: grant_session_id,
        actor: identity_id,
        capability: cap,
        action: "authorize_grant",
        outcome: "allowed",
        details: {
          grant_id: matched.grant_id,
          identity_type: type,
          identity_id: identity_id,
          source: matched.source,
          single_use: matched.single_use?,
          consumed: matched.consumed?,
          target: target
        }
      )

      return {authorized: true, grant: matched, consumed: matched.consumed?}
    end

    reason = classify_denial_reason(all_grants, target, at: at)
    error_code = (reason == "grant_already_consumed") ? "grant_already_consumed" : "grant_denied"
    audit_refusal!(
      session_id: effective_session_id,
      actor: identity_id,
      capability: cap,
      action: "authorize_grant",
      error: error_code,
      detail: "no active grant covers this request (#{reason})",
      extra: {identity_type: type, identity_id: identity_id, target: target, reason: reason}
    )
    raise GrantDenied.new("no active grant covers this request (#{reason})", code: error_code, reason: reason)
  end

  def transfer!(identity_type:, from_identity_id:, to_identity_id:, session_id: nil, compartment: nil, at: Time.current)
    type = identity_type.to_s
    validate_identity!(type, from_identity_id)
    validate_identity!(type, to_identity_id)
    if from_identity_id == to_identity_id
      raise InvalidRequest.new("to_identity_id must differ from from_identity_id", code: "invalid_request")
    end

    transferred = []
    revoked_tokens = 0
    revoked_stand_ins = 0

    CapabilityGrant.transaction do
      scope = CapabilityGrant.for_identity(type, from_identity_id).active(at: at)
      scope = scope.where(compartment: compartment) if compartment.present?
      active_grants = scope.order(:id).to_a

      active_grants.each do |old_grant|
        transferred << CapabilityGrant.create!(
          grant_id: "grt_#{SecureRandom.hex(16)}",
          identity_type: type,
          identity_id: to_identity_id,
          session_id: session_id.presence || old_grant.session_id,
          compartment: old_grant.compartment,
          capability: old_grant.capability,
          scope_json: old_grant.scope_json,
          source: old_grant.source,
          single_use: old_grant.single_use?,
          tool_name: old_grant.tool_name,
          arguments_sha256: old_grant.arguments_sha256,
          access_request_id: old_grant.access_request_id,
          expires_at: old_grant.expires_at,
          transferred_from_identity_id: from_identity_id
        )
        old_grant.update!(revoked_at: at)
      end

      if ActiveRecord::Base.connection.data_source_exists?("identity_tokens")
        tok_scope = IdentityToken.where(identity_type: type, identity_id: from_identity_id, revoked_at: nil)
        tok_scope = tok_scope.where(compartment: compartment) if compartment.present?
        revoked_tokens = tok_scope.update_all(revoked_at: at, updated_at: at)
      end

      if type == "sandbox" && ActiveRecord::Base.connection.data_source_exists?("stand_ins")
        revoked_stand_ins = StandIn.revoke_sandbox!(sandbox_id: from_identity_id, compartment: compartment)
      end
    end

    effective_session_id = session_id.presence || transferred.first&.session_id || (type == "session" ? to_identity_id : nil)
    AuditLog.record!(
      event_type: "request",
      session_id: effective_session_id,
      actor: "broker",
      capability: "identity",
      action: "transfer_grants",
      outcome: "allowed",
      details: {
        identity_type: type,
        from_identity_id: from_identity_id,
        to_identity_id: to_identity_id,
        transferred_count: transferred.size,
        transferred_grant_ids: transferred.map(&:grant_id),
        sources: transferred.map(&:source).uniq,
        revoked_identity_tokens: revoked_tokens,
        revoked_stand_ins: revoked_stand_ins
      }
    )

    {
      identity_type: type,
      from_identity_id: from_identity_id,
      to_identity_id: to_identity_id,
      transferred_count: transferred.size,
      transferred_grants: transferred,
      revoked_identity_tokens: revoked_tokens,
      revoked_stand_ins: revoked_stand_ins
    }
  end

  def revoke_sandbox!(sandbox_id:, compartment: nil, at: Time.current)
    return 0 if sandbox_id.blank?
    return 0 unless ActiveRecord::Base.connection.data_source_exists?("capability_grants")

    scope = CapabilityGrant.where(identity_type: "sandbox", identity_id: sandbox_id, revoked_at: nil)
    scope = scope.where(compartment: compartment) if compartment.present?
    scope.update_all(revoked_at: at, updated_at: at)
  end

  def revoke_session!(session_id:, compartment: nil, at: Time.current)
    return 0 if session_id.blank?
    return 0 unless ActiveRecord::Base.connection.data_source_exists?("capability_grants")

    child_sandbox_ids = if ActiveRecord::Base.connection.data_source_exists?("sandbox_leases")
      lease_scope = SandboxLease.where("session_id = :sid OR parent_session_id = :sid", sid: session_id)
      lease_scope = lease_scope.where(compartment: compartment) if compartment.present?
      lease_scope.pluck(:sandbox_id)
    else
      []
    end

    scope = CapabilityGrant.where(revoked_at: nil)
    scope = scope.where(compartment: compartment) if compartment.present?
    scope = if child_sandbox_ids.any?
      scope.where(
        "session_id = :sid OR (identity_type = 'session' AND identity_id = :sid) OR (identity_type = 'sandbox' AND identity_id IN (:sids))",
        sid: session_id,
        sids: child_sandbox_ids
      )
    else
      scope.where("session_id = :sid OR (identity_type = 'session' AND identity_id = :sid)", sid: session_id)
    end
    scope.update_all(revoked_at: at, updated_at: at)
  end

  def scope_within?(capability, requested_scope, allowed_scope)
    return false unless requested_scope.is_a?(Hash) && allowed_scope.is_a?(Hash)

    req = requested_scope.transform_keys(&:to_s)
    allow = allowed_scope.transform_keys(&:to_s)

    case capability.to_s
    when "git"
      git_scope_within?(req, allow)
    when "mcp"
      mcp_scope_within?(req, allow)
    when "upstream_api"
      upstream_api_scope_within?(req, allow)
    when "database", "dynamic_secret"
      database_scope_within?(req, allow)
    when "channel"
      channel_scope_within?(req, allow)
    when "inference"
      inference_scope_within?(req, allow)
    else
      false
    end
  end

  private

  def validate_identity!(type, identity_id)
    raise InvalidRequest.new("unsupported identity_type", code: "invalid_request") unless CapabilityGrant::IDENTITY_TYPES.include?(type)
    unless identity_id.is_a?(String) && CapabilityGrant::ID_FORMAT.match?(identity_id)
      raise InvalidRequest.new("invalid identity_id", code: "invalid_request")
    end
  end

  def validate_scope!(capability, scope)
    NativeScopeValidator.validate!(capability: capability, scope: scope)
  rescue NativeScopeValidator::Error => e
    raise InvalidScope.new(e.message, code: e.error_code)
  end

  def resolve_expiry!(expires_at:, ttl_seconds:, at:)
    if expires_at.present?
      parsed = expires_at.is_a?(String) ? Time.iso8601(expires_at) : expires_at
      raise InvalidRequest.new("expires_at must be a valid timestamp", code: "invalid_request") unless parsed.respond_to?(:to_time)
      return parsed.to_time
    end

    return nil if ttl_seconds.nil?

    unless ttl_seconds.is_a?(Integer) && ttl_seconds.positive?
      raise InvalidRequest.new("ttl_seconds must be a positive integer", code: "invalid_request")
    end
    at + ttl_seconds.seconds
  rescue ArgumentError
    raise InvalidRequest.new("expires_at must be ISO-8601", code: "invalid_request")
  end

  def enforce_sandbox_issuance_rules!(sandbox_id:, session_id:, capability:, scope:, source:, template_sandbox_grants:)
    if CapabilityGrant::SESSION_ONLY_CAPABILITIES.include?(capability)
      audit_refusal!(
        session_id: session_id,
        actor: sandbox_id,
        capability: capability,
        action: "issue_grant",
        error: "grant_escalation_forbidden",
        detail: "sandbox identities cannot hold session-only #{capability} grants"
      )
      raise GrantEscalationForbidden, "sandbox identities cannot hold session-only #{capability} grants"
    end

    if source == "approved_access_request"
      audit_refusal!(
        session_id: session_id,
        actor: sandbox_id,
        capability: capability,
        action: "issue_grant",
        error: "grant_escalation_forbidden",
        detail: "approved access requests go to the session identity, never a sandbox"
      )
      raise GrantEscalationForbidden, "approved access requests go to the session identity, never a sandbox"
    end

    if template_sandbox_grants.present?
      allowed_entries = normalize_grant_entries!(template_sandbox_grants)
      covered = allowed_entries.any? do |allowed|
        allowed[:capability] == capability && scope_within?(capability, scope, allowed[:scope])
      end
      unless covered
        audit_refusal!(
          session_id: session_id,
          actor: sandbox_id,
          capability: capability,
          action: "issue_grant",
          error: "grant_escalation_forbidden",
          detail: "sandbox grant for #{capability} is outside template sandbox grants"
        )
        raise GrantEscalationForbidden, "sandbox grant for #{capability} is outside template sandbox grants"
      end
    end
  end

  def normalize_grant_entries!(raw)
    if raw.is_a?(Array)
      raw.map do |item|
        raise InvalidRequest.new("each grant entry must be a JSON object", code: "invalid_request") unless item.is_a?(Hash)
        str = item.transform_keys(&:to_s)
        cap = str["capability"].to_s
        raise InvalidRequest.new("unsupported capability #{cap.inspect}", code: "invalid_request") unless CapabilityGrant::CAPABILITIES.include?(cap)
        scope = str["scope"]
        raise InvalidRequest.new("grant scope must be a JSON object", code: "invalid_request") unless scope.is_a?(Hash)
        {capability: cap, scope: scope.transform_keys(&:to_s)}
      end
    elsif raw.is_a?(Hash)
      entries = []
      raw.each do |cap_key, val|
        cap = cap_key.to_s
        raise InvalidRequest.new("unsupported capability #{cap.inspect}", code: "invalid_request") unless CapabilityGrant::CAPABILITIES.include?(cap)
        if val.is_a?(Array)
          val.each do |s|
            raise InvalidRequest.new("grant scope must be a JSON object", code: "invalid_request") unless s.is_a?(Hash)
            entries << {capability: cap, scope: s.transform_keys(&:to_s)}
          end
        elsif val.is_a?(Hash)
          entries << {capability: cap, scope: val.transform_keys(&:to_s)}
        else
          raise InvalidRequest.new("grant entry for #{cap} must be a JSON object or array", code: "invalid_request")
        end
      end
      entries
    else
      raise InvalidRequest.new("template_sandbox_grants must be an array or object", code: "invalid_request")
    end
  end

  def git_scope_within?(req, allow)
    return false unless subset_array?(req["repositories"], allow["repositories"], required_if_allowed: true)
    return false unless subset_array?(req["branches"], allow["branches"], required_if_allowed: true)

    if allow["permissions"].is_a?(Hash)
      return false unless req["permissions"].is_a?(Hash) && !req["permissions"].empty?
      levels = NativeScopeValidator::PERMISSION_LEVELS
      req["permissions"].all? do |perm, req_level|
        allow_level = allow["permissions"][perm]
        next false unless allow_level
        if levels.key?(allow_level) && levels.key?(req_level)
          levels[req_level] <= levels[allow_level]
        else
          req_level == allow_level
        end
      end
    else
      req["permissions"].nil?
    end
  end

  def mcp_scope_within?(req, allow)
    return false if allow["server"].present? && req["server"] != allow["server"]
    return false unless subset_array?(req["tools"], allow["tools"], required_if_allowed: true)
    return false unless subset_array?(req["resources"], allow["resources"], required_if_allowed: true)
    true
  end

  def upstream_api_scope_within?(req, allow)
    return false unless allow["host"].present? && req["host"] == allow["host"]
    return false if allow["connection"].present? && req["connection"] != allow["connection"]
    return false if allow["env_var"].present? && req["env_var"] != allow["env_var"]
    return false unless subset_array?(req["paths"], allow["paths"], required_if_allowed: true)
    return false unless subset_case_insensitive_array?(req["methods"], allow["methods"], required_if_allowed: true)
    true
  end

  def database_scope_within?(req, allow)
    return false if allow["engine"].present? && req["engine"] != allow["engine"]
    return false if allow["database"].present? && req["database"] != allow["database"]
    return false if allow["role"].present? && req["role"] != allow["role"]
    if allow["ttl_seconds"].is_a?(Numeric) && req["ttl_seconds"].is_a?(Numeric)
      return false if req["ttl_seconds"] > allow["ttl_seconds"]
    end
    true
  end

  def channel_scope_within?(req, allow)
    return false if allow["provider"].present? && req["provider"] != allow["provider"]
    return false if allow["channel"].present? && req["channel"] != allow["channel"]
    return false if allow["host"].present? && req["host"] != allow["host"]
    return false unless subset_array?(req["actions"], allow["actions"], required_if_allowed: true)
    return false unless subset_array?(req["paths"], allow["paths"], required_if_allowed: true)
    return false unless subset_case_insensitive_array?(req["methods"], allow["methods"], required_if_allowed: true)
    true
  end

  def inference_scope_within?(req, allow)
    return false unless subset_array?(req["providers"], allow["providers"], required_if_allowed: true)
    return false unless subset_array?(req["models"], allow["models"], required_if_allowed: true)
    return false unless subset_array?(req["routes"], allow["routes"], required_if_allowed: true)
    true
  end

  def subset_array?(req_val, allow_val, required_if_allowed: false)
    if allow_val.is_a?(Array) && !allow_val.empty?
      return false if required_if_allowed && !(req_val.is_a?(Array) && !req_val.empty?)
      return true if req_val.nil?
      req_val.is_a?(Array) && (req_val - allow_val).empty?
    else
      true
    end
  end

  def subset_case_insensitive_array?(req_val, allow_val, required_if_allowed: false)
    if allow_val.is_a?(Array) && !allow_val.empty?
      return false if required_if_allowed && !(req_val.is_a?(Array) && !req_val.empty?)
      return true if req_val.nil?
      return false unless req_val.is_a?(Array)
      allowed_up = allow_val.map(&:upcase)
      req_val.all? { |v| allowed_up.include?(v.to_s.upcase) }
    else
      true
    end
  end

  def classify_denial_reason(all_grants, target, at:)
    matching_any = all_grants.select { |g| g.matches_request?(target) }
    return "scope_not_granted" if matching_any.empty?
    return "grant_already_consumed" if matching_any.any?(&:consumed?)
    return "grant_revoked" if matching_any.any?(&:revoked?)
    return "grant_expired" if matching_any.any? { |g| g.expired?(at: at) }

    "scope_not_granted"
  end

  def audit_refusal!(session_id:, actor:, capability:, action:, error:, detail:, extra: {})
    AuditLog.record!(
      event_type: "refusal",
      session_id: session_id,
      actor: actor || "broker",
      capability: capability,
      action: action,
      outcome: "refused",
      details: extra.merge(error: error, detail: detail).compact
    )
  end
end
