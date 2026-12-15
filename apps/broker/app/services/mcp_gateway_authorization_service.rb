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

  def self.authorize!(exchanged_token:, server:, tool: nil, method: nil, claimed_session_id: nil, mcp_token_raw: nil, settings: nil)
    new(settings: settings).authorize!(
      exchanged_token: exchanged_token,
      server: server,
      tool: tool,
      method: method,
      claimed_session_id: claimed_session_id,
      mcp_token_raw: mcp_token_raw
    )
  end

  def initialize(settings: nil)
    @settings = settings || BrokerSettings.current
  end

  def authorize!(exchanged_token:, server:, tool: nil, method: nil, claimed_session_id: nil, mcp_token_raw: nil)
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

    if pinned
      allowed_tools, forbidden_tools, mcp_grant = enforce_pinned_grants!(
        pinned: pinned,
        server: server,
        tool: tool,
        method: method,
        session_id: session_id,
        gateway_id: gateway_id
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

    upstream_url = mcp_token&.upstream_url || mcp_grant["upstream_url"]
    connection_name = mcp_token&.connection_name || mcp_grant["connection"]
    authorization = nil

    if connection_name.present? && ActiveRecord::Base.connection.data_source_exists?("connections")
      connection = Connection.active.find_by(name: connection_name, compartment: exchanged_token.compartment)
      connection ||= Connection.active.find_by(name: connection_name, compartment: @settings.compartment) if @settings
      if connection
        upstream_url ||= connection.metadata["upstream_url"]
        authorization = resolve_upstream_authorization!(connection)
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
      "forbidden_tools" => forbidden_tools
    }
    result["upstream_url"] = upstream_url if upstream_url.present?
    result["authorization"] = authorization if authorization.present?
    result
  end

  private

  def enforce_pinned_grants!(pinned:, server:, tool:, method:, session_id:, gateway_id:)
    mcp_grant = pinned.resolved_grants.dig("mcp", server)
    unless mcp_grant.is_a?(Hash)
      refuse!("grant_denied", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool, detail: "server #{server} is not granted to session")
    end

    allowed_tools = Array(mcp_grant["granted"]).select { |t| t.is_a?(String) }
    forbidden_tools = Array(mcp_grant["forbidden"]).select { |t| t.is_a?(String) }

    if tool.present? || method == "tools/call"
      unless tool.is_a?(String) && !tool.strip.empty?
        refuse!("grant_denied", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool, detail: "tool name required")
      end
      if matches_any?(forbidden_tools, tool)
        refuse!("grant_denied", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool, detail: "tool #{tool} is forbidden by session grant")
      end
      unless matches_any?(allowed_tools, tool)
        refuse!("grant_denied", http_status: 403, session_id: session_id, actor: gateway_id, server: server, tool: tool, detail: "tool #{tool} is not granted to session")
      end
    end

    [allowed_tools, forbidden_tools, mcp_grant]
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
