# frozen_string_literal: true

require "base64"
require "json"
require "openssl"
require "securerandom"

class DispatcherMcpController < ActionController::API
  include McpControllerBase

  MAX_BODY_BYTES = 262_144
  MAX_PROMPT_BYTES = 256 * 1024
  MAX_TRANSCRIPT_LIMIT = 200
  DEFAULT_TRANSCRIPT_LIMIT = 50
  DEFAULT_TRANSCRIPT_VIEWER_URL = "https://transcripts.speedshop.co".freeze

  ALL_TOOLS = %w[
    list_projects
    list_sessions
    get_session
    read_transcript
    share_transcript
    get_usage
    start_session
    prompt_session
    end_session
    trigger_snapshot
  ].freeze

  private

  def authorize_mcp_request(method:, tool_name:)
    authenticate_dispatcher_mcp(method: method, tool_name: tool_name)
  end

  def mcp_server_info
    {"name" => "agent-plane-dispatcher", "version" => "1.0.0"}
  end

  def mcp_instructions
    build_instructions
  end

  def mcp_tools_list
    visible_tool_definitions
  end

  def call_mcp_tool(id, tool_name, arguments)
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
  end

  def configuration
    @configuration ||= Rails.configuration.x.dispatcher
  end

  def broker
    @broker ||= BrokerClient.new(configuration)
  end

  def authenticate_dispatcher_mcp(method:, tool_name:)
    token = extract_bearer_token
    if token.blank?
      render_mcp_unauthorized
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

    render_mcp_unauthorized
    false
  rescue StandardError
    render json: {error: "unauthorized"}, status: :unauthorized
    false
  end

  def verify_capability_token(token)
    CapabilityTokenVerifier.verify(token, configuration: configuration)
  end

  def decode_capability_claims_unverified(token)
    CapabilityTokenVerifier.decode_unverified(token)
  end

  def tool_permitted?(tool_name)
    allowed = @grant["allowed_tools"]
    return false unless allowed.is_a?(Array)

    allowed.include?("*") || allowed.include?(tool_name)
  end

  def build_instructions
    comp = @grant["compartment"]
    tools = visible_tool_definitions.map { |t| t["name"] }.join(", ")
    lines = [
      "You have the Dispatcher MCP tools (#{tools}) scoped strictly to compartment `#{comp}`."
    ]
    if tool_permitted?("share_transcript")
      viewer_base = (ENV["AP_TRANSCRIPT_VIEWER_URL"].presence || DEFAULT_TRANSCRIPT_VIEWER_URL).chomp("/")
      lines << "Call `share_transcript` to publish this session's canonical transcript to a GitHub Gist and get a shareable `#{viewer_base}#gist=<id>` viewer link."
    end
    other_tools = visible_tool_definitions.map { |t| t["name"] } - ["share_transcript"]
    unless other_tools.empty?
      lines << "Use them to inspect projects, sessions, transcripts, and usage, or to start/prompt/end sessions and trigger snapshots within `#{comp}`."
    end
    lines.join(" ")
  end

  def dispatch_tool(id, tool_name, arguments)
    result = case tool_name
    when "list_projects" then handle_list_projects
    when "list_sessions" then handle_list_sessions(arguments)
    when "get_session" then handle_get_session(arguments)
    when "read_transcript" then handle_read_transcript(arguments)
    when "share_transcript" then handle_share_transcript(arguments)
    when "get_usage" then handle_get_usage(arguments)
    when "start_session" then handle_start_session(arguments)
    when "prompt_session" then handle_prompt_session(arguments)
    when "end_session" then handle_end_session(arguments)
    when "trigger_snapshot" then handle_trigger_snapshot(arguments)
    end

    render_tool_result(id, result)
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

  DEFAULT_LIST_SESSIONS_LIMIT = 20
  MAX_LIST_SESSIONS_LIMIT = 100

  def handle_list_sessions(arguments)
    scope = compartment_placements.order(id: :desc)
    if arguments["project"].is_a?(String) && !arguments["project"].strip.empty?
      scope = scope.where(project: arguments["project"].strip)
    end

    by_session = {}
    scope.each { |p| by_session[p.session_id] ||= p }
    HostedPlacement.reconcile_transitional!(by_session.values, broker: broker)

    states_by_session = if by_session.empty?
      {}
    else
      SessionState.where(session_id: by_session.keys, broker_id: configuration.broker_id).index_by(&:session_id)
    end

    status_filter = arguments["status"].is_a?(String) && !arguments["status"].strip.empty? ? arguments["status"].strip : nil
    state_filter = arguments["state"].is_a?(String) && !arguments["state"].strip.empty? ? arguments["state"].strip : nil
    matched = by_session.values.filter_map do |p|
      next if status_filter && p.status != status_filter

      state_record = states_by_session[p.session_id]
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

    raw_limit = arguments["limit"]
    limit = if raw_limit.is_a?(Integer) && raw_limit > 0
      raw_limit.clamp(1, MAX_LIST_SESSIONS_LIMIT)
    else
      DEFAULT_LIST_SESSIONS_LIMIT
    end
    page = matched.first(limit)

    {
      "compartment" => @grant["compartment"],
      "sessions" => page,
      "total" => matched.length,
      "truncated" => matched.length > page.length
    }
  end

  def handle_get_session(arguments)
    p = latest_placement_for!(arguments["session_id"])
    HostedPlacement.reconcile_transitional!([p], broker: broker)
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

  def handle_share_transcript(arguments)
    requested_sid = arguments["session_id"]
    target_session_id = if requested_sid.nil? || (requested_sid.is_a?(String) && requested_sid.strip.empty?)
      @grant["session_id"]
    elsif requested_sid.is_a?(String)
      requested_sid.strip
    else
      raise ToolError.new("invalid_arguments", "session_id must be a string")
    end

    if target_session_id != @grant["session_id"] && !tool_permitted?("read_transcript")
      raise ToolError.new(
        "forbidden",
        "share_transcript can only share the current session unless read_transcript is also granted"
      )
    end

    if arguments.key?("public") && !arguments["public"].nil? &&
        arguments["public"] != true && arguments["public"] != false
      raise ToolError.new("invalid_arguments", "public must be a boolean")
    end

    placement = latest_placement_for!(target_session_id)
    doc = TranscriptExporter.export(
      owner: placement.owner,
      broker_id: configuration.broker_id,
      session_id: placement.session_id,
      configuration: configuration
    )

    custom_desc = arguments["description"]
    desc = if custom_desc.is_a?(String) && !custom_desc.strip.empty?
      custom_desc.strip
    else
      title = doc.dig("session", "title")
      title.is_a?(String) && !title.strip.empty? ? "Agent Plane transcript: #{title.strip}" : "Agent Plane transcript #{placement.session_id}"
    end

    status, reply = broker.publish_transcript_gist(
      session_id: placement.session_id,
      compartment: @grant["compartment"],
      filename: "transcript.json",
      content: "#{JSON.pretty_generate(doc)}\n",
      description: desc,
      public: arguments["public"] == true
    )

    unless [200, 201].include?(status) && reply.is_a?(Hash) && reply["gist_id"].present?
      code = reply.is_a?(Hash) && reply["error"].present? ? reply["error"].to_s : "gist_publish_failed"
      detail = reply.is_a?(Hash) && reply["detail"].present? ? reply["detail"].to_s : "Broker failed to publish transcript gist (HTTP #{status})"
      raise ToolError.new(code, detail)
    end

    gist_id = reply["gist_id"].to_s
    gist_url = reply["gist_url"].to_s
    viewer_base = (ENV["AP_TRANSCRIPT_VIEWER_URL"].presence || DEFAULT_TRANSCRIPT_VIEWER_URL).chomp("/")

    {
      "session_id" => placement.session_id,
      "gist_id" => gist_id,
      "gist_url" => gist_url,
      "viewer_url" => "#{viewer_base}#gist=#{gist_id}",
      "public" => reply["public"] == true
    }
  rescue BrokerClient::Unconfirmed => e
    raise ToolError.new("broker_unavailable", "Failed to publish transcript gist via Broker: #{e.message}")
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

    harness = arguments["harness"].presence || tpl.harness
    adapter = HarnessAdapterRegistry.fetch(harness)
    interface = adapter&.interfaces&.find { |name| %w[rpc stream-json].include?(name) }
    unless interface && tpl.allows_harness?(harness)
      raise ToolError.new("invalid_arguments", "Template requires a supported structured harness")
    end
    repo_slug = proj.repositories.first || proj.name
    begin
      resolved = catalog.verify_binding!(
        project: proj.name, compartment: proj.compartment, repository: repo_slug, template: template_name
      )
      selection = catalog.validate_model_selection(
        resolved: resolved, harness: harness, model_id: arguments["model"].presence || tpl.default_model,
        models_dev: ModelsDevCatalog.default
      )
      model_id = selection.fetch("model")
    rescue TemplateCatalog::Error => error
      raise ToolError.new("invalid_arguments", error.message)
    end
    session_id = SecureRandom.hex(16)
    operation_id = SecureRandom.hex(16)
    owner = compartment_placements.where(session_id: @grant["session_id"]).pick(:owner) || "operator"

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
      interface: interface,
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

    repo_slug = proj.repositories.first || proj.name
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
        "description" => "List sessions in this compartment (newest first), optionally filtered by project, status, or state.",
        "inputSchema" => {
          "type" => "object",
          "properties" => {
            "project" => {"type" => "string"},
            "status" => {"type" => "string"},
            "state" => {"type" => "string"},
            "limit" => {"type" => "integer", "minimum" => 1, "maximum" => MAX_LIST_SESSIONS_LIMIT, "default" => DEFAULT_LIST_SESSIONS_LIMIT}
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
        "name" => "share_transcript",
        "description" => "Publish this session's canonical transcript to a GitHub Gist and return a shareable transcripts.speedshop.co viewer URL.",
        "inputSchema" => {
          "type" => "object",
          "properties" => {
            "session_id" => {"type" => "string", "description" => "Optional session ID (defaults to the current session)."},
            "public" => {"type" => "boolean", "default" => false, "description" => "Whether to create a public GitHub Gist (defaults to secret gist)."},
            "description" => {"type" => "string", "description" => "Optional GitHub Gist description."}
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

end
