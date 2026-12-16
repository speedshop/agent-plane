# frozen_string_literal: true

require "base64"
require "json"
require "openssl"
require "securerandom"

class T3McpController < ActionController::API
  MAX_BODY_BYTES = 262_144

  TOOL_DEFINITIONS = [
    {
      "name" => "html_preview",
      "description" => "Render an inline HTML preview card directly in the user's T3 Code thread.",
      "inputSchema" => {
        "type" => "object",
        "properties" => {
          "html" => {"type" => "string", "description" => "Self-contained inline HTML markup to preview"},
          "title" => {"type" => "string", "description" => "Optional short title for the preview"}
        },
        "required" => ["html"]
      }
    },
    {
      "name" => "html_render",
      "description" => "Render an inline HTML document in the user's T3 Code thread.",
      "inputSchema" => {
        "type" => "object",
        "properties" => {
          "html" => {"type" => "string", "description" => "Self-contained inline HTML markup to render"},
          "title" => {"type" => "string", "description" => "Optional short title"}
        },
        "required" => ["html"]
      }
    },
    {
      "name" => "send_to_user",
      "description" => "Send a structured notification or message directly to the user in T3 Code.",
      "inputSchema" => {
        "type" => "object",
        "properties" => {
          "message" => {"type" => "string", "description" => "Message text to display to the user"}
        },
        "required" => ["message"]
      }
    },
    {
      "name" => "link_pull_request",
      "description" => "Link a pull request URL to the current T3 Code thread.",
      "inputSchema" => {
        "type" => "object",
        "properties" => {
          "url" => {"type" => "string", "description" => "Pull request URL"}
        },
        "required" => ["url"]
      }
    },
    {
      "name" => "unlink_pull_request",
      "description" => "Unlink a pull request URL from the current T3 Code thread.",
      "inputSchema" => {
        "type" => "object",
        "properties" => {
          "url" => {"type" => "string", "description" => "Pull request URL"}
        },
        "required" => ["url"]
      }
    },
    {
      "name" => "list_thread_pull_requests",
      "description" => "List pull requests linked to the current T3 Code thread.",
      "inputSchema" => {"type" => "object", "properties" => {}}
    },
    {
      "name" => "t3_thread_organize",
      "description" => "Organize the current T3 Code thread (tags, grouping, or status).",
      "inputSchema" => {
        "type" => "object",
        "properties" => {
          "action" => {"type" => "string"},
          "value" => {"type" => "string"}
        }
      }
    },
    {
      "name" => "t3_thread_update",
      "description" => "Update metadata on the current T3 Code thread (such as renaming its title).",
      "inputSchema" => {
        "type" => "object",
        "properties" => {
          "action" => {"type" => "string", "description" => "Update action (e.g. rename)"},
          "title" => {"type" => "string", "description" => "New thread title"}
        }
      }
    },
    {
      "name" => "t3_queue",
      "description" => "Read or list queued items for the current T3 Code thread.",
      "inputSchema" => {
        "type" => "object",
        "properties" => {
          "action" => {"type" => "string", "enum" => ["list", "read"]}
        }
      }
    }
  ].freeze

  ALL_TOOLS = TOOL_DEFINITIONS.map { |t| t.fetch("name") }.freeze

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

    return unless authenticate_ui_mcp(method: method, tool_name: requested_tool)

    case method
    when "initialize"
      render json: jsonrpc_result(id, {
        "protocolVersion" => "2024-11-05",
        "capabilities" => {"tools" => {}},
        "serverInfo" => {"name" => "agent-plane-t3-ui", "version" => "1.0.0"}
      })
    when "notifications/initialized"
      head :no_content
    when "tools/list"
      allowed = Array(@grant["allowed_tools"])
      tools = if allowed.empty? || allowed.include?("*")
        TOOL_DEFINITIONS
      else
        TOOL_DEFINITIONS.select { |t| allowed.include?(t["name"]) }
      end
      render json: jsonrpc_result(id, {"tools" => tools})
    when "tools/call"
      tool_name = params["name"]
      arguments = params["arguments"] || {}
      unless tool_name.is_a?(String) && ALL_TOOLS.include?(tool_name)
        return render_tool_error(id, "Unknown tool: #{tool_name}")
      end
      unless arguments.is_a?(Hash)
        return render_tool_error(id, "arguments must be an object")
      end

      dispatch_client_tool(id, tool_name, arguments)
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

  def authenticate_ui_mcp(method:, tool_name:)
    token = /\ABearer\s+(\S+)\z/i.match(request.authorization.to_s)&.[](1)
    if token.blank?
      response.headers["WWW-Authenticate"] = "Bearer"
      render json: {error: "unauthorized"}, status: :unauthorized
      return false
    end

    if token.start_with?("ap_mcp_")
      status, reply = broker.authorize_mcp(
        mcp_token: token,
        toolkit: "t3",
        method: method,
        tool_name: tool_name
      )
      if status == 200 && reply.is_a?(Hash) && reply["authorized"] == true
        cap_header = reply["authorization"].to_s
        cap_token = cap_header.sub(/\ABearer\s+/i, "")
        claims = decode_capability_claims_unverified(cap_token)
        if claims && claims["session_id"].present?
          @grant = {
            "session_id" => claims["session_id"],
            "compartment" => claims["compartment"],
            "allowed_tools" => Array(reply["allowed_tools"])
          }
          return true
        end
      end
      render json: {error: "forbidden"}, status: :forbidden
      return false
    end

    claims = verify_capability_token(token)
    if claims && claims["session_id"].is_a?(String) && claims["toolkit"] == "t3"
      @grant = {
        "session_id" => claims["session_id"],
        "compartment" => claims["compartment"],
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

    payload_b64, sig_b64 = token.delete_prefix("ap_cap_").split(".", 2)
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

  def dispatch_client_tool(id, tool_name, arguments)
    session_id = @grant["session_id"].to_s
    placement = HostedPlacement.where(broker_id: configuration.broker_id, session_id: session_id).order(id: :desc).first
    unless placement
      return render_tool_error(id, "Active session not found for UI tool call")
    end

    call_id = SecureRandom.hex(16)
    ClientToolBroker.register(session_id: session_id, call_id: call_id)
    SessionEvent.append!(
      placement: placement,
      event_type: "client_tool_request",
      payload: {
        "call_id" => call_id,
        "tool" => tool_name,
        "arguments" => arguments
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
