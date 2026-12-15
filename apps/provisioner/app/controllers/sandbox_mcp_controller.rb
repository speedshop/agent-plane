require "json"

class SandboxMcpController < ActionController::API
  MAX_BODY_BYTES = 1_048_576

  before_action :authenticate_capability_token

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
        "serverInfo" => {"name" => "agent-plane-sandbox", "version" => "1.0.0"},
        "instructions" => SandboxMcpService.build_instructions(@grant)
      })
    when "notifications/initialized"
      head :no_content
    when "tools/list"
      render json: jsonrpc_result(id, {"tools" => SandboxMcpService.tool_definitions})
    when "tools/call"
      tool_name = params["name"]
      arguments = params["arguments"] || {}
      unless tool_name.is_a?(String) && !tool_name.empty?
        return render json: jsonrpc_error(id, -32602, "Missing tool name")
      end

      begin
        result = SandboxMcpService.new(@grant).call_tool(tool_name, arguments)
        render json: jsonrpc_result(id, {
          "content" => [{"type" => "text", "text" => JSON.generate(result)}],
          "structuredContent" => result,
          "isError" => false
        })
      rescue SandboxMcpService::ToolError => e
        err_payload = {"error" => e.code, "message" => e.message}
        render json: jsonrpc_result(id, {
          "content" => [{"type" => "text", "text" => JSON.generate(err_payload)}],
          "structuredContent" => err_payload,
          "isError" => true
        })
      end
    else
      render json: jsonrpc_error(id, -32601, "Method not found: #{method}")
    end
  rescue JSON::ParserError
    render json: jsonrpc_error(nil, -32700, "Parse error"), status: :bad_request
  end

  private

  def authenticate_capability_token
    response.headers["Cache-Control"] = "no-store"
    auth = request.authorization.to_s
    match = /\ABearer\s+(\S+)\z/.match(auth)
    token = match && match[1]
    @grant = token ? SandboxCapabilityToken.verify(token) : nil
    return if @grant

    response.headers["WWW-Authenticate"] = "Bearer"
    render json: {error: "unauthorized"}, status: :unauthorized
  end

  def jsonrpc_result(id, result)
    {"jsonrpc" => "2.0", "id" => id, "result" => result}
  end

  def jsonrpc_error(id, code, message)
    {"jsonrpc" => "2.0", "id" => id, "error" => {"code" => code, "message" => message}}
  end
end
