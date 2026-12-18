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
      "description" => "Check a self-contained inline HTML page before html_render. Returns PNG, contentHeight, and console output. Inline HTML only (local file paths and external URLs are not supported).",
      "inputSchema" => {
        "type" => "object",
        "additionalProperties" => false,
        "properties" => {
          "html" => {"type" => "string", "minLength" => 1, "maxLength" => 512_000, "description" => "Self-contained inline HTML markup to preview"},
          "width" => {"type" => "integer", "minimum" => 240, "maximum" => 1600, "description" => "Optional viewport width in CSS pixels (240-1600, default 728)"},
          "appearance" => {"type" => "string", "enum" => ["dark", "light"], "description" => "Optional color scheme for preview rendering (default dark)"}
        },
        "required" => ["html"]
      }
    },
    {
      "name" => "html_render",
      "description" => "Show a finished self-contained inline HTML page (chart, diagram, mockup) inline in the user's T3 Code thread. Inline HTML only (local file paths and external URLs are not supported).",
      "inputSchema" => {
        "type" => "object",
        "additionalProperties" => false,
        "properties" => {
          "html" => {"type" => "string", "minLength" => 1, "maxLength" => 512_000, "description" => "Self-contained inline HTML markup to render"},
          "title" => {"type" => "string", "minLength" => 1, "maxLength" => 200, "description" => "Short title for the rendered HTML"},
          "height" => {"type" => "integer", "minimum" => 80, "maximum" => 2000, "description" => "Frame height in CSS pixels (80-2000). Use contentHeight from html_preview when available."}
        },
        "required" => ["html", "title", "height"]
      }
    },
    {
      "name" => "send_to_user",
      "description" => "Show the user a Markdown message in this T3 Code thread verbatim before your turn ends.",
      "inputSchema" => {
        "type" => "object",
        "additionalProperties" => false,
        "properties" => {
          "message" => {"type" => "string", "minLength" => 1, "description" => "Markdown message text shown verbatim to the user"}
        },
        "required" => ["message"]
      }
    },
    {
      "name" => "link_pull_request",
      "description" => "Link a pull request to this T3 Code thread. Pass a PR `url`, or pass `repository` and `number` (optionally with `host`). For non-standard HTTP(S) PR URLs, pass `url` together with `repository` and `number`.",
      "inputSchema" => {
        "type" => "object",
        "additionalProperties" => false,
        "properties" => {
          "url" => {"type" => "string", "minLength" => 1, "description" => "Pull request URL"},
          "repository" => {"type" => "string", "minLength" => 1, "description" => "Repository slug (e.g. owner/repo). Use with `number` when omitting `url` or for non-standard PR URLs."},
          "number" => {"type" => "integer", "minimum" => 1, "description" => "Pull request number. Use with `repository` when omitting `url` or for non-standard PR URLs."},
          "host" => {"type" => "string", "minLength" => 1, "description" => "Optional forge host (default: this project's host)"}
        }
      }
    },
    {
      "name" => "unlink_pull_request",
      "description" => "Remove a pull request link from this T3 Code thread. Pass `url`, or `repository` and `number` (optionally with `host`).",
      "inputSchema" => {
        "type" => "object",
        "additionalProperties" => false,
        "properties" => {
          "url" => {"type" => "string", "minLength" => 1, "description" => "Pull request URL"},
          "repository" => {"type" => "string", "minLength" => 1, "description" => "Repository slug (e.g. owner/repo). Use with `number` when omitting `url`."},
          "number" => {"type" => "integer", "minimum" => 1, "description" => "Pull request number. Use with `repository` when omitting `url`."},
          "host" => {"type" => "string", "minLength" => 1, "description" => "Optional forge host (default: this project's host)"}
        }
      }
    },
    {
      "name" => "list_thread_pull_requests",
      "description" => "List pull requests linked to this T3 Code thread, with last known state and stack order.",
      "inputSchema" => {
        "type" => "object",
        "additionalProperties" => false,
        "properties" => {
          "states" => {
            "type" => "array",
            "items" => {"type" => "string", "enum" => ["open", "closed", "merged"]},
            "description" => "Optional filter by pull request state"
          },
          "cursor" => {"type" => "string", "description" => "Optional pagination cursor from a previous call"}
        }
      }
    },
    {
      "name" => "t3_thread_organize",
      "description" => "Pin, snooze, settle, archive, or mark this T3 Code thread unread. `snooze` requires `snoozedUntil` (ISO-8601 timestamp).",
      "inputSchema" => {
        "type" => "object",
        "additionalProperties" => false,
        "properties" => {
          "action" => {
            "type" => "string",
            "enum" => ["pin", "unpin", "snooze", "unsnooze", "settle", "unsettle", "archive", "unarchive", "mark_unread"],
            "description" => "Organization action to apply to this thread"
          },
          "snoozedUntil" => {
            "type" => "string",
            "description" => "ISO-8601 date-time until which the thread is snoozed (required when action is 'snooze')"
          }
        },
        "required" => ["action"]
      }
    },
    {
      "name" => "t3_thread_update",
      "description" => "Rename this T3 Code thread (`action: 'rename'` with `title`) or regenerate its title (`action: 'regenerate_title'`).",
      "inputSchema" => {
        "type" => "object",
        "additionalProperties" => false,
        "properties" => {
          "action" => {
            "type" => "string",
            "enum" => ["rename", "regenerate_title"],
            "description" => "Update action"
          },
          "title" => {
            "type" => "string",
            "minLength" => 1,
            "maxLength" => 512,
            "description" => "New concise display title (required when action is 'rename'; omit for 'regenerate_title')"
          },
          "clientRequestId" => {
            "type" => "string",
            "minLength" => 1,
            "maxLength" => 256,
            "description" => "Optional idempotency key for retrying this update"
          }
        },
        "required" => ["action"]
      }
    },
    {
      "name" => "t3_queue",
      "description" => "List or read queued messages for this T3 Code thread (read-only).",
      "inputSchema" => {
        "type" => "object",
        "additionalProperties" => false,
        "properties" => {
          "action" => {
            "type" => "string",
            "enum" => ["list", "read"],
            "description" => "Queue read action ('list' or 'read')"
          },
          "queuedRunId" => {
            "type" => "string",
            "description" => "Queued run ID (required when action is 'read')"
          },
          "cursor" => {
            "type" => "integer",
            "minimum" => 0,
            "description" => "Optional non-negative pagination offset for 'list'"
          },
          "limit" => {
            "type" => "integer",
            "minimum" => 1,
            "maximum" => 100,
            "description" => "Optional page size (1-100) for 'list'"
          }
        },
        "required" => ["action"]
      }
    }
  ].freeze

  TOOL_DEFINITIONS_BY_NAME = TOOL_DEFINITIONS.each_with_object({}) { |t, acc| acc[t.fetch("name")] = t }.freeze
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

      validated, validation_error = validate_and_coerce_arguments(tool_name, arguments)
      if validation_error
        return render_tool_error(id, validation_error)
      end

      dispatch_client_tool(id, tool_name, validated)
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

  def verify_capability_token(token)
    CapabilityTokenVerifier.verify(token, configuration: configuration)
  end

  def decode_capability_claims_unverified(token)
    CapabilityTokenVerifier.decode_unverified(token)
  end

  def validate_and_coerce_arguments(tool_name, raw_args)
    schema = TOOL_DEFINITIONS_BY_NAME.fetch(tool_name).fetch("inputSchema")
    properties = schema.fetch("properties")
    required = Array(schema["required"])
    coerced = {}

    if schema["additionalProperties"] == false
      unknown_key = raw_args.keys.find { |k| !properties.key?(k) }
      if unknown_key
        accepted = properties.keys
        hint = accepted.empty? ? "none" : accepted.join(", ")
        return [nil, "Invalid parameters for tool '#{tool_name}': Unknown argument #{unknown_key.inspect}. Accepted arguments: #{hint}."]
      end
    end

    required.each do |req_key|
      if !raw_args.key?(req_key) || raw_args[req_key].nil?
        return [nil, "Invalid parameters for tool '#{tool_name}': Missing required argument #{req_key.inspect}."]
      end
    end

    raw_args.each do |key, value|
      next if value.nil?

      prop = properties[key]
      next unless prop

      val, err = validate_property(tool_name, key, value, prop)
      return [nil, err] if err

      coerced[key] = val
    end

    [coerced, nil]
  end

  def validate_property(tool_name, key, value, prop)
    case prop["type"]
    when "string"
      unless value.is_a?(String)
        return [nil, "Invalid parameters for tool '#{tool_name}': Expected string at [#{key.inspect}]."]
      end
      if prop["enum"] && !prop["enum"].include?(value)
        allowed = prop["enum"].map(&:inspect).join(" | ")
        return [nil, "Invalid parameters for tool '#{tool_name}': Expected #{allowed} at [#{key.inspect}]."]
      end
      if prop["minLength"] && value.length < prop["minLength"]
        return [nil, "Invalid parameters for tool '#{tool_name}': Argument #{key.inspect} must be at least #{prop["minLength"]} characters."]
      end
      if prop["maxLength"] && value.length > prop["maxLength"]
        return [nil, "Invalid parameters for tool '#{tool_name}': Argument #{key.inspect} must be at most #{prop["maxLength"]} characters."]
      end
      [value, nil]
    when "integer"
      int_val = if value.is_a?(Integer)
        value
      elsif value.is_a?(String) && /\A\s*\d+\s*\z/.match?(value)
        value.strip.to_i
      else
        return [nil, "Invalid parameters for tool '#{tool_name}': Expected integer at [#{key.inspect}]."]
      end
      if prop["minimum"] && int_val < prop["minimum"]
        return [nil, "Invalid parameters for tool '#{tool_name}': Argument #{key.inspect} must be >= #{prop["minimum"]}."]
      end
      if prop["maximum"] && int_val > prop["maximum"]
        return [nil, "Invalid parameters for tool '#{tool_name}': Argument #{key.inspect} must be <= #{prop["maximum"]}."]
      end
      [int_val, nil]
    when "array"
      unless value.is_a?(Array)
        return [nil, "Invalid parameters for tool '#{tool_name}': Expected array at [#{key.inspect}]."]
      end
      item_schema = prop["items"]
      if item_schema
        checked = []
        value.each_with_index do |item, idx|
          v, err = validate_property(tool_name, "#{key}[#{idx}]", item, item_schema)
          return [nil, err] if err

          checked << v
        end
        return [checked, nil]
      end
      [value, nil]
    else
      [value, nil]
    end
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
