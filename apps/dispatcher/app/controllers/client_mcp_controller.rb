# frozen_string_literal: true

require "base64"
require "json"
require "openssl"
require "securerandom"

class ClientMcpController < ActionController::API
  MAX_BODY_BYTES = 262_144
  ALLOWED_TOOLKITS = %w[client t3].freeze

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

    return unless authenticate_client_mcp(method: method, tool_name: requested_tool)

    case method
    when "initialize"
      render json: jsonrpc_result(id, {
        "protocolVersion" => "2024-11-05",
        "capabilities" => {"tools" => {}},
        "serverInfo" => {"name" => "agent-plane-client-mcp", "version" => "1.0.0"}
      })
    when "notifications/initialized"
      head :no_content
    when "tools/list"
      relay_tools_list(id)
    when "tools/call"
      tool_name = params["name"]
      arguments = params["arguments"] || {}
      unless tool_name.is_a?(String) && !tool_name.strip.empty?
        return render_tool_error(id, "Tool name is required")
      end
      unless arguments.is_a?(Hash)
        return render_tool_error(id, "arguments must be an object")
      end

      relay_tools_call(id, tool_name.strip, arguments)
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

  def authenticate_client_mcp(method:, tool_name:)
    token = /\ABearer\s+(\S+)\z/i.match(request.authorization.to_s)&.[](1)
    if token.blank?
      response.headers["WWW-Authenticate"] = "Bearer"
      render json: {error: "unauthorized"}, status: :unauthorized
      return false
    end

    if token.start_with?("ap_mcp_")
      status, reply = broker.authorize_mcp(
        mcp_token: token,
        toolkit: "client",
        method: method,
        tool_name: tool_name
      )
      unless status == 200 && reply.is_a?(Hash) && reply["authorized"] == true
        render json: {error: reply.is_a?(Hash) ? (reply["error"] || "forbidden") : "forbidden"}, status: :forbidden
        return false
      end
      @grant = {
        "session_id" => reply["session_id"].to_s,
        "toolkit" => reply["toolkit"].to_s,
        "allowed_tools" => Array(reply["allowed_tools"])
      }
      return true
    end

    @grant = verify_capability_token(token)
    if @grant && ALLOWED_TOOLKITS.include?(@grant["toolkit"])
      return true
    end

    response.headers["WWW-Authenticate"] = "Bearer"
    render json: {error: "unauthorized"}, status: :unauthorized
    false
  end

  def verify_capability_token(token)
    parts = token.to_s.split(".", 3)
    return nil unless parts.length == 3 && parts[0] == "v1"

    signing_input = "#{parts[0]}.#{parts[1]}"
    secrets = [configuration.broker_token, ENV["BROKER_SANDBOX_CAPABILITY_KEY"]].compact.reject(&:empty?).uniq
    return nil if secrets.empty?

    valid_sig = secrets.any? do |secret|
      expected = OpenSSL::HMAC.hexdigest("SHA256", secret, signing_input)
      expected.bytesize == parts[2].bytesize && ActiveSupport::SecurityUtils.secure_compare(expected, parts[2])
    end
    return nil unless valid_sig

    payload = JSON.parse(Base64.urlsafe_decode64(parts[1]))
    return nil unless payload.is_a?(Hash)
    return nil if payload["exp"].is_a?(Integer) && payload["exp"] < Time.now.to_i

    payload
  rescue ArgumentError, JSON::ParserError
    nil
  end

  def find_active_placement(session_id)
    HostedPlacement.where(broker_id: configuration.broker_id, session_id: session_id).order(id: :desc).first
  end

  def relay_tools_list(id)
    session_id = @grant["session_id"].to_s
    client_id = ClientToolBroker.active_client_id(session_id: session_id)
    unless client_id
      return render json: jsonrpc_result(id, {"tools" => []})
    end

    placement = find_active_placement(session_id)
    unless placement
      return render json: jsonrpc_result(id, {"tools" => []})
    end

    call_id = SecureRandom.hex(16)
    ClientToolBroker.register(session_id: session_id, call_id: call_id)
    SessionEvent.append!(
      placement: placement,
      event_type: "client_tool_request",
      payload: {
        "call_id" => call_id,
        "method" => "tools/list",
        "client_id" => client_id
      }
    )

    outcome = ClientToolBroker.wait(session_id: session_id, call_id: call_id)
    if outcome[:error]
      render json: jsonrpc_result(id, {"tools" => []})
    else
      tools = outcome[:result].is_a?(Hash) ? Array(outcome[:result]["tools"]) : []
      render json: jsonrpc_result(id, {"tools" => tools})
    end
  end

  def relay_tools_call(id, tool_name, arguments)
    session_id = @grant["session_id"].to_s
    client_id = ClientToolBroker.active_client_id(session_id: session_id)
    unless client_id
      return render_tool_error(id, "No client with MCP tools is currently attached to this session")
    end

    placement = find_active_placement(session_id)
    unless placement
      return render_tool_error(id, "Active session not found for client MCP tool call")
    end

    call_id = SecureRandom.hex(16)
    ClientToolBroker.register(session_id: session_id, call_id: call_id)
    SessionEvent.append!(
      placement: placement,
      event_type: "client_tool_request",
      payload: {
        "call_id" => call_id,
        "method" => "tools/call",
        "tool" => tool_name,
        "arguments" => arguments,
        "client_id" => client_id
      }
    )

    outcome = ClientToolBroker.wait(session_id: session_id, call_id: call_id)
    if outcome[:error]
      render_tool_error(id, outcome[:error].to_s)
    else
      result = outcome[:result]
      if result.is_a?(Hash) && result["content"].is_a?(Array)
        render json: jsonrpc_result(id, result)
      else
        render json: jsonrpc_result(id, {
          "content" => [{"type" => "text", "text" => result.is_a?(String) ? result : JSON.generate(result || {})}],
          "isError" => false
        })
      end
    end
  end

  def jsonrpc_result(id, result)
    {"jsonrpc" => "2.0", "id" => id, "result" => result}
  end

  def jsonrpc_error(id, code, message)
    {"jsonrpc" => "2.0", "id" => id, "error" => {"code" => code, "message" => message}}
  end

  def render_tool_error(id, message)
    render json: jsonrpc_result(id, {
      "content" => [{"type" => "text", "text" => message}],
      "isError" => true
    })
  end
end
