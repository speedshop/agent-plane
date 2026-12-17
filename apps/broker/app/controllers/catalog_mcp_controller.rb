require "json"

class CatalogMcpController < ApplicationController
  MAX_BODY_BYTES = 262_144
  TOOL_NAME = "propose_catalog_change".freeze
  READ_TOOL_NAME = "get_catalog_config".freeze
  NEW_PROJECT_TOOL_NAME = "propose_new_project".freeze
  COVERAGE_TOOL_NAME = "check_connection_coverage".freeze
  ALLOWED_TOOLS = [READ_TOOL_NAME, TOOL_NAME, NEW_PROJECT_TOOL_NAME, COVERAGE_TOOL_NAME].freeze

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
      render json: jsonrpc_result(id, {"tools" => visible_tool_definitions})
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

      case tool_name
      when READ_TOOL_NAME
        return handle_get_catalog_config(id)
      when COVERAGE_TOOL_NAME
        return handle_check_connection_coverage(id, arguments)
      when NEW_PROJECT_TOOL_NAME
        return handle_propose_new_project(id, arguments)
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

  def current_template
    @settings&.catalog&.templates&.fetch(@grant["template"], nil)
  end

  def tool_permitted?(tool_name)
    if @mcp_token
      return !@mcp_token.tool_forbidden?(tool_name) && @mcp_token.tool_allowed?(tool_name)
    end

    tpl = current_template
    return false unless tpl

    tpl.catalog_mcp_tools.include?(tool_name)
  end

  def build_instructions
    project = @grant["project"]
    template = @grant["template"]
    parts = [
      "You have the catalog MCP tools (`get_catalog_config` and `propose_catalog_change`) scoped strictly to your own project (`#{project}`) and template (`#{template}`).",
      "If your sandbox fails to start (for example, a failing setup script or missing dependency) or lacks tools, network access, env grants, or compute bounds needed for the user's request, call `get_catalog_config` to inspect your current `projects.yml` entry and `templates/#{template}.yml`, then proactively call `propose_catalog_change` with a concrete fix for operator approval instead of stopping to ask the user to paste the config."
    ]
    if tool_permitted?(COVERAGE_TOOL_NAME)
      parts << "You also have `check_connection_coverage` to verify whether a GitHub App or token connection in a compartment covers a specific `owner/repo` and permission set (returning a Broker connect link when uncovered, with zero secret exposure)."
    end
    if tool_permitted?(NEW_PROJECT_TOOL_NAME)
      parts << "You also have `propose_new_project` to propose adding a new declared project to `projects.yml` for operator approval. When onboarding a repository, verify GitHub coverage with `check_connection_coverage`, inspect existing templates and compartments via `get_catalog_config`, test any `setup` script in a sandbox when possible, and include the returned `approval_url` in your reply."
    end
    parts.join(" ")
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
    unless tpl && tpl.allowed_for?(project: project, compartment: compartment) && !tpl.catalog_mcp_tools.empty?
      return render_tool_error(id, "forbidden", "Template #{template} does not grant catalog access for project #{project}")
    end

    root = File.expand_path(@settings.catalog_path)
    project_config = nil
    slug = catalog.project_slugs[project]
    if slug
      proj_path = File.expand_path(File.join(root, "projects", slug, "project.yml"))
      if proj_path.start_with?("#{root}/") && File.file?(proj_path)
        parsed = YAML.safe_load(File.read(proj_path), permitted_classes: [], permitted_symbols: [], aliases: false)
        project_config = parsed if parsed.is_a?(Hash)
      end
    else
      projects_path = File.join(root, "projects.yml")
      if File.file?(projects_path)
        parsed = YAML.safe_load(File.read(projects_path), permitted_classes: [], permitted_symbols: [], aliases: false)
        if parsed.is_a?(Hash) && parsed["projects"].is_a?(Array)
          entry = parsed["projects"].find { |item| item.is_a?(Hash) && item["name"] == project && item["compartment"] == compartment }
          project_config = entry if entry
        end
      end
    end

    source_info = catalog.template_sources[template]
    template_rel_path = source_info ? source_info[:path] : "templates/#{template}.yml"
    template_yaml = nil
    if template.is_a?(String) && CatalogProposalService::TEMPLATE_NAME_FORMAT.match?(template)
      tpl_path = File.expand_path(File.join(root, template_rel_path))
      if tpl_path.start_with?("#{root}/") && File.file?(tpl_path)
        template_yaml = File.read(tpl_path)
      end
    end

    result = {
      "project" => project,
      "template" => template,
      "compartment" => compartment,
      "project_config" => project_config,
      "template_path" => template_rel_path,
      "template_yaml" => template_yaml
    }

    if tool_permitted?(NEW_PROJECT_TOOL_NAME)
      result["declared_projects"] = catalog.projects.keys.sort
      result["available_templates"] = catalog.templates.keys.sort
      result["compartments"] = (
        catalog.projects.values.map(&:compartment) +
        catalog.project_rules.map(&:compartment) +
        [compartment]
      ).compact.uniq.sort
    end

    render json: jsonrpc_result(id, {
      "content" => [{"type" => "text", "text" => JSON.generate(result)}],
      "structuredContent" => result,
      "isError" => false
    })
  end

  def handle_check_connection_coverage(id, arguments)
    unless arguments.is_a?(Hash)
      return render_tool_error(id, "invalid_arguments", "arguments must be an object")
    end

    catalog = @settings&.catalog
    project = @grant["project"]
    template = @grant["template"]
    compartment = @grant["compartment"]
    tpl = catalog&.templates&.fetch(template, nil)
    unless tpl && tpl.allowed_for?(project: project, compartment: compartment) && tpl.check_connection_coverage_granted?
      return render_tool_error(id, "forbidden", "Template #{template} does not grant check_connection_coverage")
    end

    target_compartment = arguments["compartment"].presence || compartment
    if !tpl.propose_new_project_granted? && target_compartment != compartment
      return render_tool_error(id, "forbidden", "Connection coverage check is scoped to compartment #{compartment}")
    end

    result = ConnectionCoverageService.check(
      compartment: target_compartment,
      service: arguments["service"].presence || "github",
      repository: arguments["repository"],
      permissions: arguments["permissions"],
      settings: @settings
    )
    render json: jsonrpc_result(id, {
      "content" => [{"type" => "text", "text" => JSON.generate(result)}],
      "structuredContent" => result,
      "isError" => false
    })
  rescue ConnectionCoverageService::InvalidRequest => e
    render_tool_error(id, "invalid_arguments", e.message)
  end

  def handle_propose_new_project(id, arguments)
    unless arguments.is_a?(Hash)
      return render_tool_error(id, "invalid_arguments", "arguments must be an object")
    end

    project_spec = arguments["project"]
    unless project_spec.is_a?(Hash) && !project_spec.empty?
      return render_tool_error(id, "invalid_arguments", "project must be a non-empty object")
    end

    proposal = CatalogProposalService.propose!(
      session_id: @grant["session_id"],
      compartment: @grant["compartment"],
      project: @grant["project"],
      template: @grant["template"],
      target_kind: "new_project",
      changes: project_spec,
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

  def visible_tool_definitions
    all_tool_definitions.select { |defn| tool_permitted?(defn.fetch("name")) }
  end

  def all_tool_definitions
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
        "description" => "Submit a structured catalog change proposal scoped strictly to the session's own template (any field in templates/<template>.yml except name) or project setup/resume/git_author in projects.yml for operator approval.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[target_kind changes reason],
          "properties" => {
            "target_kind" => {
              "type" => "string",
              "enum" => %w[project template],
              "description" => "'template' to patch templates/<template>.yml, or 'project' to update setup/resume/git_author in projects.yml."
            },
            "changes" => {
              "type" => "object",
              "description" => "For 'template': top-level YAML fields to merge into templates/<template>.yml (e.g. description, skills, harnesses, git_co_author, grants) or shorthand 'sandbox' for grants.sandbox.granted. Null values delete keys. For 'project': 'setup', 'resume', and/or 'git_author'."
            },
            "reason" => {"type" => "string", "description" => "Short human-readable explanation of why this change is needed."}
          }
        }
      },
      {
        "name" => NEW_PROJECT_TOOL_NAME,
        "description" => "Propose declaring a new project in projects.yml for operator approval. Returns the proposal diff and approval_url when configured.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[project reason],
          "properties" => {
            "project" => {
              "type" => "object",
              "required" => %w[name compartment default_template],
              "properties" => {
                "name" => {"type" => "string", "description" => "Project slug or owner/repo (e.g. puma/puma)."},
                "title" => {"type" => "string", "description" => "Human-friendly display title (e.g. Puma)."},
                "compartment" => {"type" => "string", "description" => "Target compartment name (e.g. personal, speedshop)."},
                "inference_policy" => {"type" => "string", "description" => "Inference policy (e.g. unrestricted, usa-no-train)."},
                "repositories" => {
                  "type" => "array",
                  "description" => "List of repository objects ({url, path}) to check out in the sandbox."
                },
                "default_template" => {"type" => "string", "description" => "Existing template name to use by default."},
                "git_author" => {"type" => "string", "description" => "Git author identity (e.g. 'Jane Doe <jane@example.com>')."},
                "setup" => {"type" => "string", "description" => "Verified shell script to install dependencies and compile the repo for snapshots."},
                "resume" => {"type" => "string", "description" => "Optional shell script run on sandbox resume."},
                "pinned" => {"type" => "boolean", "description" => "Whether to pin this project in GUI clients such as T3 Code."}
              }
            },
            "reason" => {"type" => "string", "description" => "Short human-readable explanation of why this project is being added."}
          }
        }
      },
      {
        "name" => COVERAGE_TOOL_NAME,
        "description" => "Check whether an active GitHub connection in a compartment covers a specific owner/repo and permission set, without exposing secrets or enumerating other repositories.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[repository],
          "properties" => {
            "repository" => {"type" => "string", "description" => "GitHub repository in owner/repo format (e.g. puma/puma)."},
            "compartment" => {"type" => "string", "description" => "Compartment to check (defaults to the session's compartment)."},
            "service" => {"type" => "string", "enum" => %w[github], "description" => "Upstream service (defaults to github)."},
            "permissions" => {
              "type" => "object",
              "description" => "Required permissions map (defaults to {contents: 'write', pull_requests: 'write'})."
            }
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
