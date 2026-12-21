# frozen_string_literal: true

class SandboxMcpController < ActionController::API
  include McpControllerBase

  MAX_BODY_BYTES = 1_048_576

  before_action :authenticate_capability_token

  private

  def mcp_server_info
    {"name" => "agent-plane-sandbox", "version" => "1.0.0"}
  end

  def mcp_instructions
    SandboxMcpService.build_instructions(@grant)
  end

  def mcp_tools_list
    SandboxMcpService.tool_definitions
  end

  def call_mcp_tool(id, tool_name, arguments)
    result = SandboxMcpService.new(@grant).call_tool(tool_name, arguments)
    render_tool_result(id, result)
  rescue SandboxMcpService::ToolError => e
    render_tool_error(id, e.code, e.message)
  end

  def authenticate_capability_token
    token = extract_bearer_token
    @grant = token ? SandboxCapabilityToken.verify(token) : nil
    return if @grant

    render_mcp_unauthorized
  end
end
