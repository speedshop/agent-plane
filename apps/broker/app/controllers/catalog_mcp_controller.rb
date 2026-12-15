require "json"

class CatalogMcpController < ActionController::API
  MAX_BODY_BYTES = 262_144
  TOOL_NAME = "propose_catalog_change".freeze

  before_action :authenticate_catalog_token

  def handle
    raw = request.body.read(MAX_BODY_BYTES + 1)
    if raw.nil? || raw.empty? || raw.bytesize > MAX_BODY_BYTES
      return render json: jsonrpc_error(nil, -32700, "Invalid or oversized request body"), status: :bad_request
    end

    body = JSON.parse(raw)
    unless body.is_a?(Hash) && body["jsonrpc"] == "2.0" && body["method"].is_a?(String)
      return render json: jsonrpc_error(body.is_a?(Hash) ? body["id"] : nil, -32600, "Invalid JSON-RPC 2.0 request"), status: :bad_request
    end

    id = body["id"]
    method = body["method"]
    params = body["params"].is_a?(Hash) ? body["params"] : {}

    case method
    when "initialize"
      render json: jsonrpc_result(id, {
        "protocolVersion" => "2024-11-05",
        "capabilities" => {"tools" => {}},
        "serverInfo" => {"name" => "agent-plane-catalog", "version" => "1.0.0"}
      })
    when "notifications/initialized"
      head :no_content
    when "tools/list"
      render json: jsonrpc_result(id, {"tools" => tool_definitions})
    when "tools/call"
      tool_name = params["name"]
      arguments = params["arguments"] || {}
      unless tool_name.is_a?(String) && !tool_name.empty?
        return render json: jsonrpc_error(id, -32602, "Missing tool name")
      end

      unless tool_name == TOOL_NAME
        return render_tool_error(id, "unknown_tool", "Unknown tool: #{tool_name}")
      end

      if @mcp_token && (@mcp_token.tool_forbidden?(tool_name) || !@mcp_token.tool_allowed?(tool_name))
        return render_tool_error(id, "forbidden", "Tool #{tool_name} is not granted")
      end

      unless arguments.is_a?(Hash)
        return render_tool_error(id, "invalid_arguments", "arguments must be an object")
      end

      if arguments.key?("project") && arguments["project"] != @grant["project"]
        return render_tool_error(id, "forbidden", "Proposal is scoped strictly to the session's own project")
      end
      if arguments.key?("template") && arguments["template"] != @grant["template"]
        return render_tool_error(id, "forbidden", "Proposal is scoped strictly to the session's own template")
      end

      begin
        proposal = CatalogProposalService.propose!(
          session_id: @grant["session_id"],
          compartment: @grant["compartment"],
          project: @grant["project"],
          template: @grant["template"],
          target_kind: arguments["target_kind"],
          changes: arguments["changes"],
          reason: arguments["reason"],
          settings: @settings
        )
        result = proposal.to_api_hash
        render json: jsonrpc_result(id, {
          "content" => [{"type" => "text", "text" => JSON.generate(result)}],
          "structuredContent" => result,
          "isError" => false
        })
      rescue CatalogProposalService::Forbidden => e
        render_tool_error(id, "forbidden", e.message)
      rescue CatalogProposalService::PolicyViolation => e
        render_tool_error(id, "policy_violation", e.message)
      rescue CatalogProposalService::InvalidProposal, ActiveRecord::RecordInvalid => e
        render_tool_error(id, "invalid_proposal", e.message)
      end
    else
      render json: jsonrpc_error(id, -32601, "Method not found: #{method}")
    end
  rescue JSON::ParserError
    render json: jsonrpc_error(nil, -32700, "Parse error"), status: :bad_request
  end

  private

  def authenticate_catalog_token
    response.headers["Cache-Control"] = "no-store"
    @settings = BrokerSettings.current
    token = /\ABearer\s+(\S+)\z/i.match(request.authorization.to_s)&.[](1)

    if token
      mcp_token = McpToken.authenticate(token)
      if mcp_token && mcp_token.active? && mcp_token.toolkit == McpToken::CATALOG_TOOLKIT && @settings.authorized_compartment?(mcp_token.compartment)
        meta = mcp_token.metadata
        @mcp_token = mcp_token
        @grant = {
          "session_id" => mcp_token.session_id,
          "compartment" => meta["compartment"].presence || mcp_token.compartment,
          "project" => meta["project"].presence || @settings.project,
          "template" => meta["template"].presence
        }
        return
      end

      cap = SandboxCapabilityToken.verify(token)
      if cap && cap["session_id"].is_a?(String)
        @grant = {
          "session_id" => cap["session_id"],
          "compartment" => cap["compartment"].presence || @settings.compartment,
          "project" => cap["project"].presence || @settings.project,
          "template" => cap["template"].presence
        }
        return
      end
    end

    response.headers["WWW-Authenticate"] = "Bearer"
    render json: {error: "unauthorized"}, status: :unauthorized
  end

  def tool_definitions
    [
      {
        "name" => TOOL_NAME,
        "description" => "Submit a structured catalog change proposal scoped strictly to the session's own template (any field in templates/<template>.yml except name) or project setup/resume in projects.yml for operator approval.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[target_kind changes reason],
          "properties" => {
            "target_kind" => {
              "type" => "string",
              "enum" => %w[project template],
              "description" => "'template' to patch templates/<template>.yml, or 'project' to update setup/resume in projects.yml."
            },
            "changes" => {
              "type" => "object",
              "description" => "For 'template': top-level YAML fields to merge into templates/<template>.yml (e.g. description, skills, harnesses, git_co_author, grants) or shorthand 'sandbox' for grants.sandbox.granted. Null values delete keys. For 'project': 'setup' and/or 'resume' scripts."
            },
            "reason" => {"type" => "string", "description" => "Short human-readable explanation of why this change is needed."}
          }
        }
      }
    ]
  end

  def render_tool_error(id, code, message)
    err_payload = {"error" => code, "message" => message}
    render json: jsonrpc_result(id, {
      "content" => [{"type" => "text", "text" => JSON.generate(err_payload)}],
      "structuredContent" => err_payload,
      "isError" => true
    })
  end

  def jsonrpc_result(id, result)
    {"jsonrpc" => "2.0", "id" => id, "result" => result}
  end

  def jsonrpc_error(id, code, message)
    {"jsonrpc" => "2.0", "id" => id, "error" => {"code" => code, "message" => message}}
  end
end
