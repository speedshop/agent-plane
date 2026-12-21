class McpGatewayAuthorizationService
  class Refusal < StandardError
    attr_reader :code, :http_status, :detail

    def initialize(code, http_status: 403, detail: nil)
      @code = code
      @http_status = http_status
      @detail = detail
      super(detail || code)
    end
  end

  class ApprovalRequired < Refusal
    attr_reader :access_request

    def initialize(access_request)
      @access_request = access_request
      super("approval_required", http_status: 202, detail: "approval required for #{access_request.tool_name || access_request.capability}")
    end
  end

  def self.authorize!(exchanged_token:, server:, tool: nil, method: nil, claimed_session_id: nil, mcp_token_raw: nil, arguments: nil, arguments_sha256: nil, settings: nil, include_sealed_auth: false, auto_request: false)
    new(settings: settings).authorize!(
      exchanged_token: exchanged_token,
      server: server,
      tool: tool,
      method: method,
      claimed_session_id: claimed_session_id,
      mcp_token_raw: mcp_token_raw,
      arguments: arguments,
      arguments_sha256: arguments_sha256,
      include_sealed_auth: include_sealed_auth,
      auto_request: auto_request
    )
  end

  def self.authorize_internal!(**kwargs)
    authorize!(**kwargs, include_sealed_auth: true)
  end

  def initialize(settings: nil)
    @settings = settings || BrokerSettings.current
  end

  def authorize!(exchanged_token:, server:, tool: nil, method: nil, claimed_session_id: nil, mcp_token_raw: nil, arguments: nil, arguments_sha256: nil, include_sealed_auth: false, auto_request: false)
    unless exchanged_token.is_a?(IdentityToken) && exchanged_token.dual_principal? && exchanged_token.session_id.present?
      refuse!("gateway_exchange_required", http_status: 403, session_id: exchanged_token&.session_id, actor: exchanged_token&.act_as_gateway || "gateway", server: server, tool: tool)
    end

    session_id = exchanged_token.session_id
    gateway_id = exchanged_token.act_as_gateway

    if claimed_session_id.present? && claimed_session_id != session_id
      refuse!("session_mismatch", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool, detail: "claimed session does not match exchanged token")
    end

    unless server.is_a?(String) && !server.strip.empty?
      refuse!("invalid_request", http_status: 400, session_id: session_id, actor: gateway_id, server: server, tool: tool)
    end

    mcp_token = nil
    if mcp_token_raw.present?
      mcp_token = McpToken.authenticate(mcp_token_raw)
      if mcp_token.nil? || mcp_token.revoked? || mcp_token.expired?
        refuse!("invalid_mcp_token", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool)
      end
      if mcp_token.session_id != session_id
        refuse!("session_mismatch", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool, detail: "mcp_token belongs to a different session")
      end
      if mcp_token.toolkit != server
        refuse!("toolkit_mismatch", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool)
      end
    end

    pinned = ActiveRecord::Base.connection.data_source_exists?("pinned_session_policies") ?
      PinnedSessionPolicy.find_by(session_id: session_id) : nil

    if pinned && !mcp_token&.plane_provided?
      allowed_tools, forbidden_tools, mcp_grant = enforce_pinned_grants!(
        pinned: pinned,
        server: server,
        tool: tool,
        method: method,
        session_id: session_id,
        identity_id: exchanged_token.identity_id,
        compartment: exchanged_token.compartment,
        gateway_id: gateway_id,
        arguments: arguments,
        arguments_sha256: arguments_sha256,
        auto_request: auto_request
      )
    elsif mcp_token
      enforce_mcp_token_grants!(
        mcp_token: mcp_token,
        tool: tool,
        method: method,
        session_id: session_id,
        gateway_id: gateway_id,
        server: server
      )
      allowed_tools = mcp_token.allowed_tools
      forbidden_tools = mcp_token.forbidden_tools
      mcp_grant = {}
    else
      refuse!("grant_denied", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool, detail: "no grant covers this MCP call")
    end

    upstream_url = nil
    authorization = nil

    if mcp_token&.plane_provided?
      upstream_url = mcp_token.upstream_url
      authorization = mint_plane_capability_authorization(mcp_token)
    else
      upstream_url = McpToken.env_upstream_url(server) || mcp_token&.upstream_url || mcp_grant["upstream_url"]
      connection_name = mcp_token&.connection_name || mcp_grant["connection"]

      if connection_name.present? && ActiveRecord::Base.connection.data_source_exists?("connections")
        connection = Connection.active.find_by(name: connection_name, compartment: exchanged_token.compartment)
        connection ||= Connection.active.find_by(name: connection_name, compartment: @settings.compartment) if @settings
        if connection
          upstream_url ||= connection.metadata["upstream_url"]
          authorization = resolve_upstream_authorization!(connection)
        end
      end
    end

    AuditLog.record!(
      event_type: "decision",
      session_id: session_id,
      actor: gateway_id,
      capability: "mcp",
      action: tool.presence || method.presence || "authorize",
      outcome: "allowed",
      details: {
        gateway: gateway_id,
        server: server,
        tool: tool,
        method: method,
        dual_principal: true,
        compartment: exchanged_token.compartment
      }.compact
    )

    result = {
      "authorized" => true,
      "session_id" => session_id,
      "gateway" => gateway_id,
      "server" => server,
      "toolkit" => server,
      "tool" => tool,
      "allowed_tools" => allowed_tools,
      "forbidden_tools" => forbidden_tools,
      "credential_configured" => authorization.present?
    }
    result["upstream_url"] = upstream_url if upstream_url.present?
    result["sealed_authorization"] = authorization.present? ? SealedSecret.new(authorization) : nil if include_sealed_auth
    result
  end

  private

  def enforce_pinned_grants!(pinned:, server:, tool:, method:, session_id:, identity_id:, compartment:, gateway_id:, arguments: nil, arguments_sha256: nil, auto_request: false)
    mcp_grant = pinned.resolved_grants.dig("mcp", server)
    unless mcp_grant.is_a?(Hash)
      refuse!("grant_denied", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool, detail: "server #{server} is not granted to session")
    end

    allowed_tools = Array(mcp_grant["granted"]).select { |t| t.is_a?(String) }
    forbidden_tools = Array(mcp_grant["forbidden"]).select { |t| t.is_a?(String) }
    requestable_tools = Array(mcp_grant["requestable"]).select { |t| t.is_a?(String) }

    if tool.present? || method == "tools/call"
      unless tool.is_a?(String) && !tool.strip.empty?
        refuse!("grant_denied", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool, detail: "tool name required")
      end
      if matches_any?(forbidden_tools, tool)
        refuse!("grant_denied", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool, detail: "tool #{tool} is forbidden by session grant")
      end
      unless matches_any?(allowed_tools, tool)
        authorize_via_approved_grant!(
          session_id: session_id,
          identity_id: identity_id,
          compartment: compartment,
          server: server,
          tool: tool,
          gateway_id: gateway_id,
          arguments: arguments,
          arguments_sha256: arguments_sha256,
          requestable: matches_any?(requestable_tools, tool),
          auto_request: auto_request
        )
      end
    end

    [allowed_tools, forbidden_tools, mcp_grant]
  end

  def authorize_via_approved_grant!(session_id:, identity_id:, compartment:, server:, tool:, gateway_id:, arguments:, arguments_sha256:, requestable: false, auto_request: false)
    unless ActiveRecord::Base.connection.data_source_exists?("capability_grants")
      refuse!("grant_denied", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool, detail: "tool #{tool} is not granted to session")
    end

    target = {"server" => server, "tool" => tool}
    target["arguments"] = arguments unless arguments.nil?
    target["arguments_sha256"] = arguments_sha256 if arguments_sha256.present?

    grants = CapabilityGrant.for_identity("session", identity_id)
      .for_capability("mcp")
      .where(compartment: compartment, source: "approved_access_request")
      .order(:id).to_a

    now = Time.current
    matched = grants.find { |g| g.active?(at: now) && g.matches_request?(target) }
    if matched
      if matched.single_use?
        begin
          matched.consume_single_use!(at: now)
        rescue CapabilityGrant::GrantAlreadyConsumed => e
          refuse!("grant_already_consumed", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool, detail: e.message)
        end
      end
      return matched
    end

    matching_any = grants.select { |g| g.matches_request?(target) }
    if matching_any.any?(&:consumed?)
      refuse!("grant_already_consumed", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool, detail: "approved single-use grant for #{tool} has already been consumed")
    elsif matching_any.any? { |g| g.expired?(at: now) }
      refuse!("grant_expired", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool, detail: "approved grant for #{tool} has expired")
    elsif auto_request && requestable
      req = AccessRequestService.file!(
        identity_type: "session",
        identity_id: identity_id,
        session_id: session_id,
        compartment: compartment,
        capability: "mcp",
        tool_name: tool,
        arguments: arguments.is_a?(Hash) ? arguments : {},
        requested_scope: {"server" => server, "tool" => tool},
        grant_mode: "single_use"
      )
      raise ApprovalRequired.new(req)
    else
      refuse!("grant_denied", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool, detail: "tool #{tool} is not granted to session")
    end
  end

  def enforce_mcp_token_grants!(mcp_token:, tool:, method:, session_id:, gateway_id:, server:)
    return unless tool.present? || method == "tools/call"

    unless tool.is_a?(String) && !tool.strip.empty?
      refuse!("grant_denied", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool)
    end
    if mcp_token.tool_forbidden?(tool) || !mcp_token.tool_allowed?(tool)
      refuse!("grant_denied", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool)
    end
  end

  def matches_any?(patterns, tool_name)
    patterns.any? do |pattern|
      pattern == "*" || pattern == tool_name || File.fnmatch?(pattern, tool_name, File::FNM_DOTMATCH)
    end
  end

  def self.active_harness_claims(session_id)
    return {} if session_id.blank?

    harness_lease = HarnessLease.where(session_id: session_id).order(id: :desc).first
    return {} unless harness_lease

    claims = {}
    claims["harness"] = harness_lease.harness if harness_lease.harness.present?
    claims["model"] = harness_lease.model_id if harness_lease.model_id.present?
    claims
  end

  def mint_plane_capability_authorization(mcp_token)
    now = Time.now.to_i
    grant = mcp_token.sandbox_grant
    snapshot_status = grant["snapshot_status"].is_a?(String) && !grant["snapshot_status"].strip.empty? ? grant["snapshot_status"] : "base"
    cap_payload = {
      "session_id" => mcp_token.session_id,
      "toolkit" => mcp_token.toolkit,
      "compartment" => grant["compartment"].presence || mcp_token.compartment,
      "project" => grant["project"].presence || @settings&.project,
      "template" => grant["template"].presence,
      "repository" => grant["repository"].presence || @settings&.repository,
      "default_sandbox_id" => grant["default_sandbox_id"],
      "max_cpus" => grant["max_cpus"] || BrokerSettings::CPU_RANGE.max,
      "max_memory_mib" => grant["max_memory_mib"] || BrokerSettings::MEMORY_RANGE.max,
      "max_concurrent" => grant["max_concurrent"] || 4,
      "allowed_features" => Array(grant["allowed_features"]),
      "snapshot_status" => snapshot_status,
      "can_propose_catalog_change" => grant["can_propose_catalog_change"] == true,
      "broker_id" => @settings&.broker_id,
      "iat" => now,
      "exp" => now + SandboxCapabilityToken::DEFAULT_TTL_SECONDS
    }
    cap_payload.merge!(self.class.active_harness_claims(mcp_token.session_id))
    cap_payload["network"] = grant["network"] if grant["network"].is_a?(Hash) || grant["network"].is_a?(String)
    cap_payload["requestable"] = grant["requestable"] if grant["requestable"].is_a?(Hash)
    cap_payload["allowed_tools"] = mcp_token.allowed_tools if mcp_token.toolkit == McpToken::DISPATCHER_TOOLKIT || mcp_token.toolkit == McpToken::CLIENT_TOOLKIT
    cap_secret = if mcp_token.toolkit == McpToken::DISPATCHER_TOOLKIT || mcp_token.toolkit == McpToken::CLIENT_TOOLKIT
      @settings&.dispatcher_token.presence
    end
    cap_token = SandboxCapabilityToken.mint(cap_payload, secret: cap_secret)
    "Bearer #{cap_token}"
  end

  def resolve_upstream_authorization!(connection)
    case connection.kind
    when "oauth"
      OauthConnectionManager.authorization_header!(connection)
    when "static_token"
      raw_secret = connection.secret
      return nil if raw_secret.blank?

      scheme = connection.metadata["auth_scheme"]
      if scheme.is_a?(String)
        trimmed = scheme.strip
        return raw_secret if trimmed.empty? || trimmed.casecmp("none").zero?
        "#{trimmed} #{raw_secret}"
      else
        "Bearer #{raw_secret}"
      end
    when "github_app"
      minted = GithubAppMinter.mint!(connection)
      "Bearer #{minted.fetch(:token)}"
    end
  end

  def refuse!(code, http_status:, session_id:, actor:, server:, tool:, detail: nil)
    AuditLog.record!(
      event_type: "refusal",
      session_id: session_id,
      actor: actor || "gateway",
      capability: "mcp",
      action: tool.presence || "authorize",
      outcome: "refused",
      details: {
        error: code,
        detail: detail,
        server: server,
        tool: tool,
        status: http_status
      }.compact
    )
    raise Refusal.new(code, http_status: http_status, detail: detail)
  end
end
