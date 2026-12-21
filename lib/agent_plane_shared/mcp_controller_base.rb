# frozen_string_literal: true

require "json"

module McpControllerBase
  extend ActiveSupport::Concern

  PROTOCOL_VERSION = "2024-11-05"
  DEFAULT_MAX_BODY_BYTES = 262_144

  included do
    before_action :set_mcp_no_store_header
  end

  def handle
    body = parse_mcp_request_body
    return unless body

    id = body["id"]
    method = body["method"]
    params = body["params"].is_a?(Hash) ? body["params"] : {}
    requested_tool = method == "tools/call" ? params["name"] : nil

    return unless authorize_mcp_request(method: method, tool_name: requested_tool)

    case method
    when "initialize"
      payload = {
        "protocolVersion" => PROTOCOL_VERSION,
        "capabilities" => {"tools" => {}},
        "serverInfo" => mcp_server_info
      }
      instructions = mcp_instructions
      payload["instructions"] = instructions unless instructions.nil?
      render json: jsonrpc_result(id, payload)
    when "notifications/initialized"
      head :no_content
    when "tools/list"
      render json: jsonrpc_result(id, {"tools" => mcp_tools_list})
    when "tools/call"
      handle_mcp_tools_call(id, params)
    else
      render json: jsonrpc_error(id, -32601, "Method not found: #{method}")
    end
  end

  private

  def set_mcp_no_store_header
    response.headers["Cache-Control"] = "no-store"
  end

  def mcp_max_body_bytes
    self.class.const_defined?(:MAX_BODY_BYTES, false) ? self.class::MAX_BODY_BYTES : DEFAULT_MAX_BODY_BYTES
  end

  def parse_mcp_request_body
    limit = mcp_max_body_bytes
    raw = request.body.read(limit + 1)
    if raw.nil? || raw.empty? || raw.bytesize > limit
      render json: jsonrpc_error(nil, -32700, "Invalid or oversized request body"), status: :bad_request
      return nil
    end

    body = JSON.parse(raw)
    unless body.is_a?(Hash) && body["jsonrpc"] == "2.0" && body["method"].is_a?(String)
      render json: jsonrpc_error(body.is_a?(Hash) ? body["id"] : nil, -32600, "Invalid JSON-RPC 2.0 request"), status: :bad_request
      return nil
    end

    body
  rescue JSON::ParserError
    render json: jsonrpc_error(nil, -32700, "Parse error"), status: :bad_request
    nil
  end

  def authorize_mcp_request(method:, tool_name:)
    true
  end

  def mcp_server_info
    raise NotImplementedError, "#{self.class.name} must implement #mcp_server_info"
  end

  def mcp_instructions
    nil
  end

  def mcp_tools_list
    raise NotImplementedError, "#{self.class.name} must implement #mcp_tools_list"
  end

  def handle_mcp_tools_call(id, params)
    tool_name = params["name"]
    arguments = params["arguments"] || {}
    unless tool_name.is_a?(String) && !tool_name.empty?
      return render json: jsonrpc_error(id, -32602, "Missing tool name")
    end

    call_mcp_tool(id, tool_name, arguments)
  end

  def call_mcp_tool(id, tool_name, arguments)
    raise NotImplementedError, "#{self.class.name} must implement #call_mcp_tool"
  end

  def extract_bearer_token
    /\ABearer\s+(\S+)\z/i.match(request.authorization.to_s)&.[](1)
  end

  def render_mcp_unauthorized
    response.headers["WWW-Authenticate"] = "Bearer"
    render json: {error: "unauthorized"}, status: :unauthorized
  end

  def render_tool_result(id, result)
    render json: jsonrpc_result(id, {
      "content" => [{"type" => "text", "text" => JSON.generate(result)}],
      "structuredContent" => result,
      "isError" => false
    })
  end

  def render_tool_error(id, code, message)
    err_payload = {"error" => code, "message" => message}
    render json: jsonrpc_result(id, {
      "content" => [{"type" => "text", "text" => JSON.generate(err_payload)}],
      "structuredContent" => err_payload,
      "isError" => true
    })
  end

  def render_text_tool_error(id, message)
    render json: jsonrpc_result(id, {
      "content" => [{"type" => "text", "text" => message}],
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
