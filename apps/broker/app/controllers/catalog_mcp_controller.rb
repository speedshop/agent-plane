require "json"

class CatalogMcpController < ActionController::API
  MAX_BODY_BYTES = 262_144
  TOOL_NAME = "propose_catalog_change".freeze
  READ_TOOL_NAME = "get_catalog_config".freeze
  ALLOWED_TOOLS = [READ_TOOL_NAME, TOOL_NAME].freeze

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
        "serverInfo" => {"name" => "agent-plane-catalog", "version" => "1.0.0"},
        "instructions" => build_instructions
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

      unless ALLOWED_TOOLS.include?(tool_name)
        return render_tool_error(id, "unknown_tool", "Unknown tool: #{tool_name}")
      end

      if @mcp_token && (@mcp_token.tool_forbidden?(tool_name) || !@mcp_token.tool_allowed?(tool_name))
        return render_tool_error(id, "forbidden", "Tool #{tool_name} is not granted")
      end

      if tool_name == READ_TOOL_NAME
        return handle_get_catalog_config(id)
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

  def build_instructions
    project = @grant["project"]
    template = @grant["template"]
    [
      "You have the catalog MCP tools (`get_catalog_config` and `propose_catalog_change`) scoped strictly to your own project (`#{project}`) and template (`#{template}`).",
      "If your sandbox fails to start (for example, a failing setup script or missing dependency) or lacks tools, network access, env grants, or compute bounds needed for the user's request, call `get_catalog_config` to inspect your current `projects.yml` entry and `templates/#{template}.yml`, then proactively call `propose_catalog_change` with a concrete fix for operator approval instead of stopping to ask the user to paste the config."
    ].join(" ")
  end

  def handle_get_catalog_config(id)
    catalog = @settings&.catalog
    unless @settings&.catalog_path && catalog
      return render_tool_error(id, "invalid_request", "Catalog path is not configured")
    end

    project = @grant["project"]
    template = @grant["template"]
    compartment = @grant["compartment"]
    tpl = catalog.templates[template]
    unless tpl && tpl.allowed_for?(project: project, compartment: compartment) && tpl.propose_catalog_change_granted?
      return render_tool_error(id, "forbidden", "Template #{template} does not grant catalog access for project #{project}")
    end

    root = File.expand_path(@settings.catalog_path)
    project_config = nil
    projects_path = File.join(root, "projects.yml")
    if File.file?(projects_path)
      parsed = YAML.safe_load(File.read(projects_path), permitted_classes: [], permitted_symbols: [], aliases: false)
      if parsed.is_a?(Hash) && parsed["projects"].is_a?(Array)
        entry = parsed["projects"].find { |item| item.is_a?(Hash) && item["name"] == project && item["compartment"] == compartment }
        project_config = entry if entry
      end
    end

    template_yaml = nil
    if template.is_a?(String) && CatalogProposalService::TEMPLATE_NAME_FORMAT.match?(template)
      tpl_path = File.expand_path(File.join(root, "templates", "#{template}.yml"))
      if tpl_path.start_with?("#{root}/") && File.file?(tpl_path)
        template_yaml = File.read(tpl_path)
      end
    end

    result = {
      "project" => project,
      "template" => template,
      "compartment" => compartment,
      "project_config" => project_config,
      "template_path" => "templates/#{template}.yml",
      "template_yaml" => template_yaml
    }
    render json: jsonrpc_result(id, {
      "content" => [{"type" => "text", "text" => JSON.generate(result)}],
      "structuredContent" => result,
      "isError" => false
    })
  end

  def tool_definitions
    [
      {
        "name" => READ_TOOL_NAME,
        "description" => "Read the current catalog configuration for this session's own project (its projects.yml entry including setup/resume) and its own template file (templates/<template>.yml). Call this before propose_catalog_change so you can inspect the exact current setup script and template YAML.",
        "inputSchema" => {
          "type" => "object",
          "properties" => {}
        }
      },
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
