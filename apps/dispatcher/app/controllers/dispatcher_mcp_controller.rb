# frozen_string_literal: true

require "base64"
require "json"
require "openssl"
require "securerandom"

class DispatcherMcpController < ActionController::API
  MAX_BODY_BYTES = 262_144
  MAX_PROMPT_BYTES = 256 * 1024
  MAX_TRANSCRIPT_LIMIT = 200
  DEFAULT_TRANSCRIPT_LIMIT = 50

  ALL_TOOLS = %w[
    list_projects
    list_sessions
    get_session
    read_transcript
    get_usage
    start_session
    prompt_session
    end_session
    trigger_snapshot
  ].freeze

  def handle
    response.headers["Cache-Control"] = "no-store"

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
    requested_tool = method == "tools/call" ? params["name"] : nil

    return unless authenticate_dispatcher_mcp(method: method, tool_name: requested_tool)

    case method
    when "initialize"
      render json: jsonrpc_result(id, {
        "protocolVersion" => "2024-11-05",
        "capabilities" => {"tools" => {}},
        "serverInfo" => {"name" => "agent-plane-dispatcher", "version" => "1.0.0"},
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

      unless ALL_TOOLS.include?(tool_name)
        return render_tool_error(id, "unknown_tool", "Unknown tool: #{tool_name}")
      end

      unless tool_permitted?(tool_name)
        return render_tool_error(id, "forbidden", "Tool #{tool_name} is not granted")
      end

      unless arguments.is_a?(Hash)
        return render_tool_error(id, "invalid_arguments", "arguments must be an object")
      end

      dispatch_tool(id, tool_name, arguments)
    else
      render json: jsonrpc_error(id, -32601, "Method not found: #{method}")
    end
  rescue JSON::ParserError
    render json: jsonrpc_error(nil, -32700, "Parse error"), status: :bad_request
  end

  private

  def configuration
    @configuration ||= Rails.configuration.x.dispatcher
  end

  def broker
    @broker ||= BrokerClient.new(configuration)
  end

  def authenticate_dispatcher_mcp(method:, tool_name:)
    token = /\ABearer\s+(\S+)\z/i.match(request.authorization.to_s)&.[](1)
    if token.blank?
      response.headers["WWW-Authenticate"] = "Bearer"
      render json: {error: "unauthorized"}, status: :unauthorized
      return false
    end

    if token.start_with?("ap_mcp_")
      status, reply = broker.authorize_mcp(
        mcp_token: token,
        toolkit: "dispatcher",
        method: method,
        tool_name: tool_name
      )
      if status == 200 && reply.is_a?(Hash) && reply["authorized"] == true
        cap_header = reply["authorization"].to_s
        cap_token = cap_header.sub(/\ABearer\s+/i, "")
        claims = decode_capability_claims_unverified(cap_token)
        if claims && claims["compartment"].present?
          @grant = {
            "session_id" => claims["session_id"],
            "compartment" => claims["compartment"],
            "project" => claims["project"],
            "template" => claims["template"],
            "allowed_tools" => Array(reply["allowed_tools"])
          }
          return true
        end
      end
      render json: {error: "unauthorized"}, status: :unauthorized
      return false
    end

    claims = verify_capability_token(token)
    if claims && claims["session_id"].is_a?(String) && claims["compartment"].is_a?(String)
      @grant = {
        "session_id" => claims["session_id"],
        "compartment" => claims["compartment"],
        "project" => claims["project"],
        "template" => claims["template"],
        "allowed_tools" => Array(claims["allowed_tools"])
      }
      return true
    end

    response.headers["WWW-Authenticate"] = "Bearer"
    render json: {error: "unauthorized"}, status: :unauthorized
    false
  rescue StandardError
    render json: {error: "unauthorized"}, status: :unauthorized
    false
  end

  def capability_signing_key
    raw = ENV["BROKER_SANDBOX_CAPABILITY_KEY"].to_s.strip
    raw = configuration.broker_token.to_s.strip if raw.empty?
    return nil if raw.empty?

    OpenSSL::Digest::SHA256.digest("ap-sandbox-capability-v1:#{raw}")
  end

  def verify_capability_token(token)
    return nil unless token.is_a?(String) && token.start_with?("ap_cap_")

    rest = token.delete_prefix("ap_cap_")
    payload_b64, sig_b64 = rest.split(".", 2)
    return nil if payload_b64.blank? || sig_b64.blank?

    key = capability_signing_key
    return nil unless key

    expected = Base64.urlsafe_encode64(OpenSSL::HMAC.digest("SHA256", key, payload_b64), padding: false)
    return nil unless sig_b64.bytesize == expected.bytesize && ActiveSupport::SecurityUtils.secure_compare(sig_b64, expected)

    claims = JSON.parse(Base64.urlsafe_decode64(payload_b64))
    return nil unless claims.is_a?(Hash) && claims["exp"].is_a?(Integer) && claims["exp"] > Time.now.to_i

    claims
  rescue ArgumentError, JSON::ParserError
    nil
  end

  def decode_capability_claims_unverified(token)
    return nil unless token.is_a?(String) && token.start_with?("ap_cap_")

    payload_b64, _sig = token.delete_prefix("ap_cap_").split(".", 2)
    return nil if payload_b64.blank?

    parsed = JSON.parse(Base64.urlsafe_decode64(payload_b64))
    parsed.is_a?(Hash) ? parsed : nil
  rescue ArgumentError, JSON::ParserError
    nil
  end

  def tool_permitted?(tool_name)
    allowed = @grant["allowed_tools"]
    return false unless allowed.is_a?(Array)

    allowed.include?("*") || allowed.include?(tool_name)
  end

  def build_instructions
    comp = @grant["compartment"]
    tools = visible_tool_definitions.map { |t| t["name"] }.join(", ")
    "You have the Dispatcher MCP tools (#{tools}) scoped strictly to compartment `#{comp}`. " \
      "Use them to inspect projects, sessions, transcripts, and usage, or to start/prompt/end sessions and trigger snapshots within `#{comp}`."
  end

  def dispatch_tool(id, tool_name, arguments)
    result = case tool_name
    when "list_projects" then handle_list_projects
    when "list_sessions" then handle_list_sessions(arguments)
    when "get_session" then handle_get_session(arguments)
    when "read_transcript" then handle_read_transcript(arguments)
    when "get_usage" then handle_get_usage(arguments)
    when "start_session" then handle_start_session(arguments)
    when "prompt_session" then handle_prompt_session(arguments)
    when "end_session" then handle_end_session(arguments)
    when "trigger_snapshot" then handle_trigger_snapshot(arguments)
    end

    render json: jsonrpc_result(id, {
      "content" => [{"type" => "text", "text" => JSON.generate(result)}],
      "structuredContent" => result,
      "isError" => false
    })
  rescue ToolError => e
    render_tool_error(id, e.code, e.message)
  end

  class ToolError < StandardError
    attr_reader :code

    def initialize(code, message)
      super(message)
      @code = code
    end
  end

  def compartment_placements
    HostedPlacement.where(broker_id: configuration.broker_id, compartment: @grant["compartment"])
  end

  def latest_placement_for!(session_id)
    unless session_id.is_a?(String) && !session_id.strip.empty?
      raise ToolError.new("invalid_arguments", "session_id is required")
    end

    placement = compartment_placements.where(session_id: session_id).order(:id).last
    raise ToolError.new("not_found", "Session #{session_id} not found in compartment #{@grant["compartment"]}") unless placement

    placement
  end

  def handle_list_projects
    catalog = configuration.catalog
    projects = []
    if catalog
      catalog.projects.each_value do |proj|
        next unless proj.compartment == @grant["compartment"]

        projects << {
          "name" => proj.name,
          "title" => proj.title,
          "compartment" => proj.compartment,
          "inference_policy" => proj.inference_policy,
          "default_template" => proj.default_template,
          "repositories" => proj.repositories,
          "has_setup" => proj.setup_script.present?,
          "pinned" => proj.pinned == true
        }
      end
    end
    {"compartment" => @grant["compartment"], "projects" => projects.sort_by { |p| p["name"] }}
  end

  def handle_list_sessions(arguments)
    scope = compartment_placements.order(:id)
    if arguments["project"].is_a?(String) && !arguments["project"].strip.empty?
      scope = scope.where(project: arguments["project"].strip)
    end

    by_session = {}
    scope.each { |p| by_session[p.session_id] = p }

    state_filter = arguments["state"].is_a?(String) && !arguments["state"].strip.empty? ? arguments["state"].strip : nil
    sessions = by_session.values.filter_map do |p|
      state_record = SessionState.find_by(session_id: p.session_id, broker_id: configuration.broker_id)
      effective_state = state_record&.state || p.status
      next if state_filter && effective_state != state_filter

      {
        "session_id" => p.session_id,
        "project" => p.project,
        "compartment" => p.compartment,
        "template" => p.template_name,
        "harness" => p.harness,
        "model_id" => p.model_id,
        "status" => p.status,
        "state" => effective_state,
        "created_at" => p.created_at&.utc&.iso8601,
        "updated_at" => p.updated_at&.utc&.iso8601
      }
    end

    {"compartment" => @grant["compartment"], "sessions" => sessions}
  end

  def handle_get_session(arguments)
    p = latest_placement_for!(arguments["session_id"])
    state_record = SessionState.find_by(session_id: p.session_id, broker_id: configuration.broker_id)
    latest_inv = SessionInvocation.where(session_id: p.session_id, broker_id: configuration.broker_id).order(:id).last
    sandboxes = SandboxOperation.where(session_id: p.session_id, broker_id: configuration.broker_id).order(:id).map do |sb|
      {"sandbox_id" => sb.sandbox_id, "status" => sb.status, "role" => sb.role}
    end
    usage = aggregate_usage([p.session_id])

    {
      "session_id" => p.session_id,
      "project" => p.project,
      "compartment" => p.compartment,
      "template" => p.template_name,
      "harness" => p.harness,
      "model_id" => p.model_id,
      "status" => p.status,
      "state" => state_record&.state || p.status,
      "sandboxes" => sandboxes,
      "latest_invocation" => latest_inv&.as_api_json,
      "usage" => usage,
      "created_at" => p.created_at&.utc&.iso8601,
      "updated_at" => p.updated_at&.utc&.iso8601
    }
  end

  def handle_read_transcript(arguments)
    p = latest_placement_for!(arguments["session_id"])
    limit = arguments["limit"].is_a?(Integer) ? arguments["limit"] : DEFAULT_TRANSCRIPT_LIMIT
    limit = limit.clamp(1, MAX_TRANSCRIPT_LIMIT)

    entries = TranscriptEntry.where(broker_id: configuration.broker_id, session_id: p.session_id)
      .order(sequence: :desc).limit(limit).to_a.reverse
    if entries.empty?
      entries = SessionTranscript.where(broker_id: configuration.broker_id, session_id: p.session_id)
        .order(sequence: :desc).limit(limit).to_a.reverse
    end

    {
      "session_id" => p.session_id,
      "project" => p.project,
      "compartment" => p.compartment,
      "entries" => entries.map(&:as_api_json)
    }
  end

  def handle_get_usage(arguments)
    session_ids = if arguments["session_id"].is_a?(String) && !arguments["session_id"].strip.empty?
      p = latest_placement_for!(arguments["session_id"].strip)
      [p.session_id]
    elsif arguments["project"].is_a?(String) && !arguments["project"].strip.empty?
      compartment_placements.where(project: arguments["project"].strip).distinct.pluck(:session_id)
    else
      compartment_placements.distinct.pluck(:session_id)
    end

    {
      "compartment" => @grant["compartment"],
      "session_count" => session_ids.size,
      "usage" => aggregate_usage(session_ids)
    }
  end

  def handle_start_session(arguments)
    project_name = arguments["project"]
    prompt = arguments["prompt"]
    unless project_name.is_a?(String) && !project_name.strip.empty?
      raise ToolError.new("invalid_arguments", "project is required")
    end
    unless prompt.is_a?(String) && !prompt.strip.empty? && prompt.bytesize <= MAX_PROMPT_BYTES
      raise ToolError.new("invalid_arguments", "prompt must be a non-empty string")
    end

    catalog = configuration.catalog
    proj = catalog&.projects&.fetch(project_name, nil)
    unless proj
      raise ToolError.new("not_found", "Unknown project: #{project_name}")
    end
    unless proj.compartment == @grant["compartment"]
      raise ToolError.new("forbidden", "Project #{project_name} belongs to compartment #{proj.compartment}, not #{@grant["compartment"]}")
    end

    template_name = arguments["template"].presence || proj.default_template
    tpl = catalog.templates[template_name]
    unless tpl && tpl.allowed_for?(project: proj.name, compartment: proj.compartment)
      raise ToolError.new("invalid_arguments", "Template #{template_name} is not allowed for project #{proj.name}")
    end

    harness = arguments["harness"].presence || tpl.harnesses.first || "pi"
    model_id = arguments["model"].presence || tpl.default_model || "default"
    session_id = SecureRandom.hex(16)
    operation_id = SecureRandom.hex(16)
    owner = compartment_placements.where(session_id: @grant["session_id"]).pick(:owner) || "operator"
    primary_repo = proj.repositories.first.is_a?(Hash) ? proj.repositories.first["url"].to_s : proj.repositories.first.to_s
    repo_slug = primary_repo[%r{github\.com[/:]([^/]+/[^/]+?)(?:\.git)?\z}, 1] || proj.name

    placement = HostedPlacement.create!(
      owner: owner,
      broker_id: configuration.broker_id,
      operation_id: operation_id,
      launch_digest: "followup:#{session_id}:#{operation_id}",
      session_id: session_id,
      harness_id: SecureRandom.hex(16),
      project: proj.name,
      compartment: proj.compartment,
      policy_revision: catalog.resolved_revision || configuration.policy_revision,
      repository: repo_slug,
      repositories_json: JSON.generate(proj.repositories),
      harness: harness,
      interface: "rpc",
      model_id: model_id,
      template_name: template_name,
      started_by_type: "session",
      started_by_id: @grant["session_id"],
      started_by_client: "dispatcher_mcp",
      status: "starting"
    )

    invocation = SessionInvocation.submit!(
      placement: placement,
      prompt: prompt,
      attachments: []
    )
    SessionTranscript.append!(
      placement: placement,
      role: "user",
      content: invocation.prompt,
      invocation_id: invocation.invocation_id
    )

    {
      "session_id" => placement.session_id,
      "invocation_id" => invocation.invocation_id,
      "project" => placement.project,
      "compartment" => placement.compartment,
      "template" => template_name,
      "harness" => harness,
      "model_id" => model_id,
      "status" => placement.status
    }
  end

  def handle_prompt_session(arguments)
    p = latest_placement_for!(arguments["session_id"])
    prompt = arguments["prompt"]
    unless prompt.is_a?(String) && !prompt.strip.empty? && prompt.bytesize <= MAX_PROMPT_BYTES
      raise ToolError.new("invalid_arguments", "prompt must be a non-empty string")
    end
    if p.ended?
      raise ToolError.new("conflict", "Session #{p.session_id} has ended")
    end

    invocation = SessionInvocation.submit!(
      placement: p,
      prompt: prompt,
      attachments: []
    )
    SessionTranscript.append!(
      placement: p,
      role: "user",
      content: invocation.prompt,
      invocation_id: invocation.invocation_id
    )

    {
      "session_id" => p.session_id,
      "invocation_id" => invocation.invocation_id,
      "status" => invocation.status
    }
  rescue SessionInvocation::Conflict => e
    raise ToolError.new("conflict", e.message)
  end

  def handle_end_session(arguments)
    p = latest_placement_for!(arguments["session_id"])
    reason = arguments["reason"].presence || "ended_by_dispatcher_mcp"
    p.update!(status: "exited", ended_at: Time.current, end_reason: reason.to_s.slice(0, 256))
    {
      "session_id" => p.session_id,
      "status" => "ended",
      "reason" => reason
    }
  end

  def handle_trigger_snapshot(arguments)
    project_name = arguments["project"]
    unless project_name.is_a?(String) && !project_name.strip.empty?
      raise ToolError.new("invalid_arguments", "project is required")
    end

    catalog = configuration.catalog
    proj = catalog&.projects&.fetch(project_name, nil)
    unless proj
      raise ToolError.new("not_found", "Unknown project: #{project_name}")
    end
    unless proj.compartment == @grant["compartment"]
      raise ToolError.new("forbidden", "Project #{project_name} belongs to compartment #{proj.compartment}, not #{@grant["compartment"]}")
    end

    snapshot_id = SecureRandom.hex(16)
    operation_id = SecureRandom.hex(16)
    owner = compartment_placements.where(session_id: @grant["session_id"]).pick(:owner) || "operator"
    primary_repo = proj.repositories.first.is_a?(Hash) ? proj.repositories.first["url"].to_s : proj.repositories.first.to_s
    repo_slug = primary_repo[%r{github\.com[/:]([^/]+/[^/]+?)(?:\.git)?\z}, 1] || proj.name

    op = SandboxOperation.create!(
      owner: owner,
      broker_id: configuration.broker_id,
      operation_id: operation_id,
      launch_digest: "snapshot:#{proj.name}:#{operation_id}",
      project: proj.name,
      compartment: proj.compartment,
      policy_revision: catalog.resolved_revision || configuration.policy_revision,
      repository: repo_slug,
      repositories_json: JSON.generate(proj.repositories),
      sandbox_runtime: configuration.sandbox_runtime,
      compute_surface: configuration.compute_surface,
      started_by_type: "session",
      started_by_id: @grant["session_id"],
      started_by_client: "dispatcher_mcp",
      snapshot_build: true,
      sandbox_id: snapshot_id,
      status: "starting",
      role: "standalone",
      identity_state: "open"
    )

    {
      "snapshot_request_id" => op.sandbox_id,
      "operation_id" => op.operation_id,
      "project" => op.project,
      "compartment" => op.compartment,
      "status" => op.status
    }
  end

  def aggregate_usage(session_ids)
    return {"input_tokens" => 0, "output_tokens" => 0, "cost_usd_micros" => 0, "requests" => 0} if session_ids.empty?

    records = SessionUsage.where(broker_id: configuration.broker_id, session_id: session_ids)
    {
      "input_tokens" => records.sum(:input_tokens),
      "output_tokens" => records.sum(:output_tokens),
      "cost_usd_micros" => records.sum(:cost_usd_micros),
      "requests" => records.count
    }
  end

  def visible_tool_definitions
    all_tool_definitions.select { |defn| tool_permitted?(defn.fetch("name")) }
  end

  def all_tool_definitions
    [
      {
        "name" => "list_projects",
        "description" => "List declared projects in this compartment.",
        "inputSchema" => {"type" => "object", "properties" => {}}
      },
      {
        "name" => "list_sessions",
        "description" => "List sessions in this compartment, optionally filtered by project or state.",
        "inputSchema" => {
          "type" => "object",
          "properties" => {
            "project" => {"type" => "string"},
            "state" => {"type" => "string"}
          }
        }
      },
      {
        "name" => "get_session",
        "description" => "Get metadata, sandboxes, latest invocation, and usage for a session in this compartment.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[session_id],
          "properties" => {"session_id" => {"type" => "string"}}
        }
      },
      {
        "name" => "read_transcript",
        "description" => "Read recent transcript entries for a session in this compartment.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[session_id],
          "properties" => {
            "session_id" => {"type" => "string"},
            "limit" => {"type" => "integer", "minimum" => 1, "maximum" => MAX_TRANSCRIPT_LIMIT}
          }
        }
      },
      {
        "name" => "get_usage",
        "description" => "Get aggregated token and cost usage for a session, project, or this compartment.",
        "inputSchema" => {
          "type" => "object",
          "properties" => {
            "session_id" => {"type" => "string"},
            "project" => {"type" => "string"}
          }
        }
      },
      {
        "name" => "start_session",
        "description" => "Start a new isolated session in a project belonging to this compartment (inherits zero grants).",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[project prompt],
          "properties" => {
            "project" => {"type" => "string"},
            "prompt" => {"type" => "string"},
            "template" => {"type" => "string"},
            "harness" => {"type" => "string"},
            "model" => {"type" => "string"}
          }
        }
      },
      {
        "name" => "prompt_session",
        "description" => "Submit a new invocation to an existing session in this compartment.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[session_id prompt],
          "properties" => {
            "session_id" => {"type" => "string"},
            "prompt" => {"type" => "string"}
          }
        }
      },
      {
        "name" => "end_session",
        "description" => "End a session in this compartment.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[session_id],
          "properties" => {
            "session_id" => {"type" => "string"},
            "reason" => {"type" => "string"}
          }
        }
      },
      {
        "name" => "trigger_snapshot",
        "description" => "Queue a fresh snapshot build for a project in this compartment.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[project],
          "properties" => {"project" => {"type" => "string"}}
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
