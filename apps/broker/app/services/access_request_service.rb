# frozen_string_literal: true

require "json"
require "securerandom"

class AccessRequestService
  DEFAULT_MAX_REQUESTS_PER_SESSION = 20

  class Error < StandardError
    attr_reader :code, :http_status

    def initialize(message = nil, code: "access_request_error", http_status: 400)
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

  class SandboxCannotRequest < Error
    def initialize(message = "sandbox identities cannot file access requests")
      super(message, code: "sandbox_cannot_request", http_status: 403)
    end
  end

  class IdentityClosed < Error
    def initialize(message = "session identity is closed")
      super(message, code: "identity_closed", http_status: 403)
    end
  end

  class NotRequestable < Error
    def initialize(message = "requested capability or tool is not requestable under the session's pinned policy")
      super(message, code: "not_requestable", http_status: 403)
    end
  end

  class RateLimited < Error
    def initialize(message = "session access request rate limit exceeded")
      super(message, code: "access_request_rate_limited", http_status: 429)
    end
  end

  class NotFound < Error
    def initialize(message = "unknown access request")
      super(message, code: "unknown_access_request", http_status: 404)
    end
  end

  class RequestExpired < Error
    def initialize(message = "access request has expired and counts as refused")
      super(message, code: "request_expired", http_status: 410)
    end
  end

  class AlreadyDecided < Error
    def initialize(message = "access request has already been decided")
      super(message, code: "request_already_decided", http_status: 409)
    end
  end

  def self.file!(**kwargs)
    new.file!(**kwargs)
  end

  def self.decide!(**kwargs)
    new.decide!(**kwargs)
  end

  def self.expire_pending!(at: Time.current)
    new.expire_pending!(at: at)
  end

  def file!(identity_type:, identity_id:, session_id:, capability:, requested_scope:, tool_name: nil, arguments: {}, grant_mode: "single_use", ttl_seconds: nil, expires_in_seconds: nil, compartment: nil, project: nil, at: Time.current)
    type = identity_type.to_s
    if type == "sandbox"
      audit_refusal!(session_id: session_id, actor: identity_id, capability: capability, action: "file_access_request", error: "sandbox_cannot_request", detail: "sandbox identities cannot file access requests")
      raise SandboxCannotRequest
    end
    raise InvalidRequest, "identity_type must be session" unless type == "session"

    sid = session_id.to_s.strip
    iid = identity_id.to_s.strip
    cap = capability.to_s.strip
    mode = (grant_mode.presence || "single_use").to_s

    raise InvalidRequest, "session_id is required" unless AccessRequest::ID_FORMAT.match?(sid)
    raise InvalidRequest, "identity_id is required" unless AccessRequest::ID_FORMAT.match?(iid)
    raise InvalidRequest, "unsupported capability" unless CapabilityGrant::CAPABILITIES.include?(cap)
    raise InvalidRequest, "grant_mode must be single_use or short_lived" unless AccessRequest::GRANT_MODES.include?(mode)
    raise InvalidRequest, "requested_scope must be a JSON object" unless requested_scope.is_a?(Hash)
    raise InvalidRequest, "arguments must be a JSON object" unless arguments.nil? || arguments.is_a?(Hash)

    id_service = IdentityTokenService.new
    unless id_service.identity_active?("session", iid) && id_service.identity_active?("session", sid)
      audit_refusal!(session_id: sid, actor: iid, capability: cap, action: "file_access_request", error: "identity_closed", detail: "session identity is closed")
      raise IdentityClosed
    end

    limit = max_requests_per_session
    prior_count = AccessRequest.for_session(sid).count
    if prior_count >= limit
      audit_refusal!(
        session_id: sid,
        actor: iid,
        capability: cap,
        action: tool_name.presence || "file_access_request",
        error: "access_request_rate_limited",
        detail: "session #{sid} exceeded lifetime access request limit (#{limit})",
        extra: {prior_count: prior_count, limit: limit}
      )
      raise RateLimited, "session #{sid} exceeded lifetime access request limit (#{limit})"
    end

    pinned = PinnedSessionPolicy.find_by(session_id: sid)
    unless pinned
      audit_refusal!(session_id: sid, actor: iid, capability: cap, action: tool_name.presence || "file_access_request", error: "not_requestable", detail: "session has no pinned policy")
      raise NotRequestable, "session has no pinned policy"
    end

    effective_compartment = compartment.presence || pinned.compartment
    effective_project = project.presence || pinned.project
    if effective_compartment != pinned.compartment || effective_project != pinned.project
      audit_refusal!(
        session_id: sid,
        actor: iid,
        capability: cap,
        action: tool_name.presence || "file_access_request",
        error: "not_requestable",
        detail: "compartment or project does not match pinned session policy"
      )
      raise NotRequestable, "compartment or project does not match pinned session policy"
    end

    normalized_scope = deep_stringify(requested_scope)
    verify_requestable_scope!(
      pinned: pinned,
      capability: cap,
      tool_name: tool_name,
      requested_scope: normalized_scope,
      session_id: sid,
      actor: iid
    )

    if mode == "short_lived"
      unless ttl_seconds.is_a?(Integer) && ttl_seconds.positive? && ttl_seconds <= AccessRequest::MAX_SHORT_LIVED_TTL_SECONDS
        raise InvalidRequest, "ttl_seconds must be a positive integer <= #{AccessRequest::MAX_SHORT_LIVED_TTL_SECONDS} for short_lived grants"
      end
    else
      ttl_seconds = nil
    end

    req_expiry_seconds = if expires_in_seconds.nil?
      AccessRequest::DEFAULT_EXPIRY_SECONDS
    else
      unless expires_in_seconds.is_a?(Integer) && expires_in_seconds.positive? && expires_in_seconds <= AccessRequest::MAX_EXPIRY_SECONDS
        raise InvalidRequest, "expires_in_seconds must be a positive integer <= #{AccessRequest::MAX_EXPIRY_SECONDS}"
      end
      expires_in_seconds
    end

    canonical_args = AccessRequest.canonical_arguments_json(arguments || {})
    args_digest = AccessRequest.compute_arguments_sha256(canonical_args)

    provider = ApprovalProviders::Registry.current
    request = AccessRequest.new(
      request_id: "req_#{SecureRandom.hex(16)}",
      session_id: sid,
      identity_id: iid,
      project: effective_project,
      compartment: effective_compartment,
      capability: cap,
      tool_name: tool_name.presence,
      arguments_json: canonical_args,
      arguments_sha256: args_digest,
      requested_scope_json: JSON.generate(normalized_scope),
      grant_mode: mode,
      ttl_seconds: ttl_seconds,
      status: "pending",
      approval_provider: provider.provider_name,
      challenge_nonce: SecureRandom.hex(24),
      expires_at: at + req_expiry_seconds.seconds
    )

    challenge = provider.create_challenge(request)
    request.approval_url = challenge[:approval_url]
    request.external_challenge_id = challenge[:external_challenge_id]
    request.save!

    AuditLog.record!(
      event_type: "access_request",
      session_id: sid,
      actor: iid,
      capability: cap,
      action: tool_name.presence || cap,
      outcome: "recorded",
      details: {
        request_id: request.request_id,
        project: effective_project,
        compartment: effective_compartment,
        tool_name: request.tool_name,
        arguments_sha256: args_digest,
        grant_mode: mode,
        ttl_seconds: ttl_seconds,
        approval_provider: provider.provider_name,
        expires_at: request.expires_at.utc.iso8601(6)
      }.compact
    )

    DispatcherSyncService.sync_access_request!(request)
    request
  rescue ActiveRecord::RecordInvalid => e
    raise InvalidRequest, e.message
  end

  def expire_pending!(at: Time.current)
    expired_ids = []
    AccessRequest.pending.where("expires_at <= ?", at).find_each do |req|
      updated = AccessRequest.where(id: req.id, status: "pending")
        .update_all(status: "expired", decided_at: at, updated_at: at)
      next unless updated == 1

      expired_ids << req.request_id
      req.status = "expired"
      req.decided_at = at
      AuditLog.record!(
        event_type: "decision",
        session_id: req.session_id,
        actor: "broker",
        capability: req.capability,
        action: req.tool_name.presence || req.capability,
        outcome: "rejected",
        details: {
          request_id: req.request_id,
          reason: "request_expired"
        }
      )
      DispatcherSyncService.sync_access_request!(req)
    end
    expired_ids
  end

  def decide!(request_id:, payload:, at: Time.current)
    req = AccessRequest.find_by(request_id: request_id.to_s)
    raise NotFound unless req

    expired_now = false
    result = req.with_lock do
      req.reload

      if req.pending? && req.expired_by_clock?(at: at)
        req.update!(status: "expired", decided_at: at)
        AuditLog.record!(
          event_type: "decision",
          session_id: req.session_id,
          actor: "broker",
          capability: req.capability,
          action: req.tool_name.presence || req.capability,
          outcome: "rejected",
          details: {request_id: req.request_id, reason: "request_expired"}
        )
        expired_now = true
        next
      end

      raise RequestExpired if req.status == "expired"
      raise AlreadyDecided unless req.pending?

      provider = ApprovalProviders::Registry.for(req.approval_provider)
      begin
        verification = provider.verify_decision(req, payload)
      rescue ApprovalProviders::Base::Error => e
        audit_refusal!(
          session_id: req.session_id,
          actor: payload.is_a?(Hash) ? (payload.dig("assertion", "credential_id") || payload.dig("hardware_proof", "credential_id") || "operator") : "operator",
          capability: req.capability,
          action: "decide_access_request",
          error: e.code,
          detail: e.message,
          extra: {request_id: req.request_id, provider: req.approval_provider}
        )
        raise
      end

      if verification[:decision] == "deny"
        req.update!(
          status: "denied",
          decided_by_authenticator_id: verification[:authenticator_id],
          decided_at: at
        )
        AuditLog.record!(
          event_type: "decision",
          session_id: req.session_id,
          actor: verification[:authenticator_id],
          capability: req.capability,
          action: req.tool_name.presence || req.capability,
          outcome: "rejected",
          details: {
            request_id: req.request_id,
            provider: req.approval_provider,
            decision: "deny"
          }
        )
        return {access_request: req, grant: nil}
      end

      pinned = PinnedSessionPolicy.find_by(session_id: req.session_id)
      unless pinned && pinned.project == req.project && pinned.compartment == req.compartment
        audit_refusal!(
          session_id: req.session_id,
          actor: verification[:authenticator_id],
          capability: req.capability,
          action: "approve_access_request",
          error: "not_requestable",
          detail: "pinned policy no longer matches request project/compartment",
          extra: {request_id: req.request_id}
        )
        raise NotRequestable, "pinned policy no longer matches request project/compartment"
      end

      verify_requestable_scope!(
        pinned: pinned,
        capability: req.capability,
        tool_name: req.tool_name,
        requested_scope: req.requested_scope,
        session_id: req.session_id,
        actor: verification[:authenticator_id]
      )

      grant_scope = build_grant_scope(req)
      grant = CapabilityGrantService.issue!(
        identity_type: "session",
        identity_id: req.identity_id,
        session_id: req.session_id,
        compartment: req.compartment,
        capability: req.capability,
        scope: grant_scope,
        source: "approved_access_request",
        single_use: req.single_use?,
        tool_name: req.tool_name,
        arguments_sha256: req.single_use? ? req.arguments_sha256 : nil,
        access_request_id: req.request_id,
        ttl_seconds: req.short_lived? ? req.ttl_seconds : nil,
        at: at
      )

      req.update!(
        status: "approved",
        approved_grant_id: grant.grant_id,
        decided_by_authenticator_id: verification[:authenticator_id],
        decided_at: at
      )

      AuditLog.record!(
        event_type: "approval",
        session_id: req.session_id,
        actor: verification[:authenticator_id],
        capability: req.capability,
        action: req.tool_name.presence || req.capability,
        outcome: "approved",
        details: {
          request_id: req.request_id,
          grant_id: grant.grant_id,
          grant_mode: req.grant_mode,
          single_use: req.single_use?,
          arguments_sha256: req.arguments_sha256,
          provider: req.approval_provider,
          authenticator_id: verification[:authenticator_id],
          expires_at: grant.expires_at&.utc&.iso8601(6)
        }.compact
      )

      {access_request: req, grant: grant}
    end
    raise RequestExpired if expired_now

    DispatcherSyncService.sync_access_request!(result[:access_request]) if result.is_a?(Hash) && result[:access_request]
    result
  end

  private

  def max_requests_per_session
    raw = ENV["BROKER_MAX_ACCESS_REQUESTS_PER_SESSION"].to_s.strip
    return DEFAULT_MAX_REQUESTS_PER_SESSION if raw.empty?

    parsed = Integer(raw, 10, exception: false)
    parsed&.positive? ? parsed : DEFAULT_MAX_REQUESTS_PER_SESSION
  end

  def verify_requestable_scope!(pinned:, capability:, tool_name:, requested_scope:, session_id:, actor:)
    grants = pinned.resolved_grants

    case capability
    when "mcp"
      verify_mcp_requestable!(grants, tool_name: tool_name, requested_scope: requested_scope, session_id: session_id, actor: actor)
    else
      verify_generic_requestable!(grants, capability: capability, tool_name: tool_name, requested_scope: requested_scope, session_id: session_id, actor: actor)
    end
  end

  def verify_mcp_requestable!(grants, tool_name:, requested_scope:, session_id:, actor:)
    mcp_section = grants["mcp"]
    if !mcp_section.is_a?(Hash) || mcp_section["sandbox"] == true
      refuse_not_requestable!(session_id: session_id, actor: actor, capability: "mcp", action: tool_name, detail: "mcp is not requestable on this session")
    end

    server = requested_scope["server"].presence || requested_scope["toolkit"].presence
    unless server.is_a?(String) && !server.strip.empty?
      raise InvalidRequest, "requested_scope.server is required for mcp access requests"
    end

    cfg = mcp_section[server]
    if !cfg.is_a?(Hash) || cfg["sandbox"] == true
      refuse_not_requestable!(session_id: session_id, actor: actor, capability: "mcp", action: tool_name, detail: "mcp server #{server} is not requestable")
    end

    requestable_tools = Array(cfg["requestable"]).select { |t| t.is_a?(String) }
    forbidden_tools = Array(cfg["forbidden"]).select { |t| t.is_a?(String) }

    requested_tools = if requested_scope["tools"].is_a?(Array) && !requested_scope["tools"].empty?
      requested_scope["tools"].map(&:to_s)
    elsif tool_name.present?
      [tool_name.to_s]
    else
      []
    end

    if requested_tools.empty?
      raise InvalidRequest, "tool_name or requested_scope.tools is required for mcp access requests"
    end
    if tool_name.present? && !requested_tools.include?(tool_name.to_s)
      raise InvalidRequest, "tool_name must be included in requested_scope.tools"
    end

    requested_tools.each do |tool|
      if matches_any_pattern?(forbidden_tools, tool)
        refuse_not_requestable!(session_id: session_id, actor: actor, capability: "mcp", action: tool, detail: "tool #{tool} is forbidden")
      end
      unless matches_any_pattern?(requestable_tools, tool)
        refuse_not_requestable!(session_id: session_id, actor: actor, capability: "mcp", action: tool, detail: "tool #{tool} is not in requestable scope for #{server}")
      end
    end
  end

  def verify_generic_requestable!(grants, capability:, tool_name:, requested_scope:, session_id:, actor:)
    cap_cfg = grants[capability]
    if !cap_cfg.is_a?(Hash) || cap_cfg["sandbox"] == true
      refuse_not_requestable!(session_id: session_id, actor: actor, capability: capability, action: tool_name, detail: "#{capability} is not requestable on this session")
    end

    requestable_policy = cap_cfg["requestable"]
    if requestable_policy.nil?
      refuse_not_requestable!(session_id: session_id, actor: actor, capability: capability, action: tool_name, detail: "#{capability} has no requestable scope")
    end

    validated_scope = begin
      NativeScopeValidator.validate!(capability: capability, scope: requested_scope)
    rescue NativeScopeValidator::Error => e
      raise InvalidRequest.new(e.message, code: e.error_code)
    end

    if requestable_policy.is_a?(Hash)
      unless CapabilityGrantService.new.scope_within?(capability, validated_scope, requestable_policy)
        refuse_not_requestable!(session_id: session_id, actor: actor, capability: capability, action: tool_name, detail: "requested #{capability} scope exceeds pinned requestable scope")
      end
    elsif requestable_policy.is_a?(Array)
      unless tool_name.present? && matches_any_pattern?(requestable_policy.map(&:to_s), tool_name.to_s)
        refuse_not_requestable!(session_id: session_id, actor: actor, capability: capability, action: tool_name, detail: "requested #{capability} action is not in requestable list")
      end
    else
      refuse_not_requestable!(session_id: session_id, actor: actor, capability: capability, action: tool_name, detail: "unsupported requestable policy for #{capability}")
    end
  end

  def build_grant_scope(req)
    scope = req.requested_scope
    if req.capability == "mcp"
      server = scope["server"].presence || scope["toolkit"].presence
      tools = if req.single_use? && req.tool_name.present?
        [req.tool_name]
      else
        Array(scope["tools"]).presence || (req.tool_name.present? ? [req.tool_name] : [])
      end
      out = {"server" => server, "tools" => tools}
      out["resources"] = scope["resources"] if scope["resources"].is_a?(Array) && !scope["resources"].empty?
      out
    else
      scope
    end
  end

  def matches_any_pattern?(patterns, candidate)
    patterns.any? do |pattern|
      pattern == "*" || pattern == candidate || File.fnmatch?(pattern, candidate, File::FNM_DOTMATCH)
    end
  end

  def refuse_not_requestable!(session_id:, actor:, capability:, action:, detail:)
    audit_refusal!(
      session_id: session_id,
      actor: actor,
      capability: capability,
      action: action.presence || capability,
      error: "not_requestable",
      detail: detail
    )
    raise NotRequestable, detail
  end

  def audit_refusal!(session_id:, actor:, capability:, action:, error:, detail:, extra: {})
    AuditLog.record!(
      event_type: "refusal",
      session_id: session_id,
      actor: actor.presence || "broker",
      capability: capability,
      action: action,
      outcome: "refused",
      details: extra.merge(error: error, detail: detail).compact
    )
  end

  def deep_stringify(obj)
    case obj
    when Hash
      obj.each_with_object({}) { |(k, v), acc| acc[k.to_s] = deep_stringify(v) }
    when Array
      obj.map { |item| deep_stringify(item) }
    else
      obj
    end
  end
end
