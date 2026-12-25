# frozen_string_literal: true

require "json"
require "set"

class HarnessEventNormalizer
  LOCAL_SANDBOX_TOOLS = Set.new(%w[bash read write edit]).freeze
  CLIENT_MCP_SERVERS = Set.new(%w[client ap_client agent_plane_client]).freeze
  BARE_TOOLS = LOCAL_SANDBOX_TOOLS

  INTERNAL_SERVERS = Set.new(%w[
    agent_plane
    agent-plane
    sandbox
    local
    default
  ]).freeze

  META_TOOLS = Set.new(%w[
    call_mcp_tool
    mcp_call
    invoke_mcp_tool
  ]).freeze

  GENERIC_RESULT_NAMES = Set.new([
    "",
    "tool_result",
    "tool_output",
    "function_call_output",
    "function_result",
    "mcp_tool_call",
    "mcp_tool_result",
    "call_mcp_tool",
    "unknown"
  ]).freeze

  TOOL_ALIASES = {
    "bash" => "bash",
    "shell" => "bash",
    "run_command" => "bash",
    "command_execution" => "bash",
    "read" => "read",
    "read_file" => "read",
    "write" => "write",
    "write_file" => "write",
    "edit" => "edit",
    "edit_file" => "edit"
  }.freeze

  STATE_MAP = {
    "running" => "running",
    "in_progress" => "running",
    "working" => "running",
    "started" => "running",
    "needs_input" => "needs_input",
    "needs input" => "needs_input",
    "waiting_for_input" => "needs_input",
    "input_requested" => "needs_input",
    "needs_approval" => "needs_approval",
    "needs approval" => "needs_approval",
    "awaiting_approval" => "needs_approval",
    "approval_requested" => "needs_approval",
    "permission_request" => "needs_approval",
    "finished" => "finished",
    "completed" => "finished",
    "done" => "finished",
    "idle" => "finished",
    "failed" => "failed",
    "error" => "failed"
  }.freeze

  DELIMITED_RE = /\A([A-Za-z0-9_-]+)[\/:]([A-Za-z0-9_.-]+)\z/
  DUNDER_RE = /\A([A-Za-z0-9-]+)__([A-Za-z0-9_.-]+)\z/
  CODEX_RECONNECTING_RE = /\AReconnecting\.\.\.\s*\d+\/\d+/i
  AGY_ERROR_STATES = Set.new(%w[ERROR FAILED CANCELED CANCELLED DENIED REJECTED]).freeze
  AGY_TERMINAL_STATES = (AGY_ERROR_STATES | Set.new(%w[DONE COMPLETED])).freeze

  attr_reader :harness

  def initialize(harness)
    unless HarnessAdapterRegistry.supported?(harness)
      raise ArgumentError,
        "Unsupported harness #{harness.inspect}. Expected one of: #{HarnessAdapterRegistry.supported_harnesses.join(", ")}"
    end

    @harness = harness
    reset
  end

  def reset
    @pending_calls = {}
    @streamed_item_ids = Set.new
    @streamed_reasoning_ids = Set.new
    @emitted_pi_errors = Set.new
    @agy_steps = {}
    @saw_pi_thinking_delta = false
    @saw_claude_stream_delta = false
    @saw_claude_thinking_delta = false
    @saw_agy_text_delta = false
    @synthetic_call_counter = 0
  end

  def push_line(line)
    return push_event(line) unless line.is_a?(String)

    trimmed = line.strip
    return [] if trimmed.empty?

    begin
      parsed = JSON.parse(trimmed)
    rescue JSON::ParserError => error
      return [{"type" => "error", "message" => "Invalid JSON line: #{error.message}"}]
    end
    push_event(parsed)
  end

  def push_event(ev)
    unless ev.is_a?(Hash)
      return [{"type" => "error", "message" => "Expected JSON object event"}]
    end

    case @harness
    when "pi" then handle_pi_event(ev)
    when "claude" then handle_claude_event(ev)
    when "codex" then handle_codex_event(ev)
    else handle_agy_event(ev)
    end
  end

  def self.direct_message(harness, event)
    return unless harness == "pi" && event["type"] == "message_end"

    message = event["message"]
    return unless message.is_a?(Hash)

    content = message["content"]
    text = if content.is_a?(Array)
      content.filter_map { |block| block["text"] if block.is_a?(Hash) && block["type"] == "text" }.join
    else
      content
    end
    return unless text.is_a?(String) && !text.empty?

    case message["role"]
    when "user"
      {kind: "user_prompt", payload: {"role" => "user", "prompt" => text}}
    when "assistant"
      {kind: "assistant_message", payload: {"role" => "assistant", "text" => text, "harness" => harness, "model" => message["model"]}.compact}
    end
  end

  def self.unwrap_tool_call(raw_tool, raw_args = {}, explicit_server = nil)
    args_obj = parse_args_object(raw_args)
    tool_name = raw_tool.is_a?(String) ? raw_tool.strip : ""

    if META_TOOLS.include?(tool_name.downcase)
      server = first_present(args_obj, "ServerName", "server_name", "server", "toolkit", fallback: explicit_server).to_s.strip
      inner_tool = first_present(args_obj, "ToolName", "tool_name", "tool", "name").to_s.strip
      inner_args = parse_args_object(first_present(args_obj, "Arguments", "arguments", "args", "input", fallback: {}))
      unless inner_tool.empty?
        return unwrap_tool_call(inner_tool, inner_args, server.empty? ? nil : server)
      end
      return {"tool" => tool_name, "args" => args_obj}
    end

    if explicit_server && !explicit_server.empty?
      server_lower = explicit_server.downcase
      return {"tool" => tool_name, "args" => args_obj} if CLIENT_MCP_SERVERS.include?(server_lower)

      bare = canonical_bare_tool(tool_name)
      return {"tool" => bare, "args" => args_obj} if bare && INTERNAL_SERVERS.include?(server_lower)

      if INTERNAL_SERVERS.include?(server_lower) && tool_name.include?("__")
        nested_toolkit, nested_tool = tool_name.split("__", 2)
        if !nested_toolkit.empty? && !nested_tool.to_s.empty?
          return {"tool" => nested_tool, "args" => args_obj} if CLIENT_MCP_SERVERS.include?(nested_toolkit.downcase)

          return {"toolkit" => nested_toolkit, "tool" => nested_tool, "args" => args_obj}
        end
      end

      return {"toolkit" => explicit_server, "tool" => tool_name, "args" => args_obj}
    end

    if tool_name.start_with?("mcp__")
      rest = tool_name.delete_prefix("mcp__")
      sep_index = rest.index("__")
      if sep_index && sep_index > 0 && sep_index < rest.length - 2
        server = rest[0...sep_index]
        inner_tool = rest[(sep_index + 2)..]
        return unwrap_tool_call(inner_tool, args_obj, server)
      end
    end

    if (match = DELIMITED_RE.match(tool_name))
      return unwrap_tool_call(match[2], args_obj, match[1])
    end

    if (match = DUNDER_RE.match(tool_name))
      return unwrap_tool_call(match[2], args_obj, match[1])
    end

    bare = canonical_bare_tool(tool_name)
    return {"tool" => bare, "args" => args_obj} if bare

    {"tool" => tool_name.empty? ? "unknown" : tool_name, "args" => args_obj}
  end

  def self.build_diff_metadata(tool:, args: {}, raw_diff: nil, is_error: false)
    return nil if is_error || (tool != "write" && tool != "edit")

    diff_obj = raw_diff.is_a?(Hash) ? raw_diff : {}
    raw_unified =
      if raw_diff.is_a?(String)
        raw_diff
      elsif diff_obj["unified"].is_a?(String)
        diff_obj["unified"]
      elsif diff_obj["patch"].is_a?(String)
        diff_obj["patch"]
      elsif diff_obj["diff"].is_a?(String)
        diff_obj["diff"]
      end

    path = first_non_nil(
      diff_obj["path"], diff_obj["file_path"], diff_obj["filePath"],
      args["path"], args["file_path"], args["filePath"], args["Path"]
    )
    return nil unless path.is_a?(String) && !path.strip.empty?

    before = first_non_nil(diff_obj["before"], diff_obj["oldText"], diff_obj["old_string"], diff_obj["old_str"])
    after = first_non_nil(diff_obj["after"], diff_obj["newText"], diff_obj["new_string"], diff_obj["new_str"])

    if tool == "edit"
      before = first_non_nil(args["oldText"], args["old_string"], args["old_str"], args["Target"], args["before"]) if before.nil?
      after = first_non_nil(args["newText"], args["new_string"], args["new_str"], args["Replacement"], args["after"]) if after.nil?
    elsif tool == "write"
      after = first_non_nil(args["content"], args["Content"], args["text"], args["after"]) if after.nil?
    end

    diff = {"path" => path.strip}
    diff["before"] = before if before.is_a?(String)
    diff["after"] = after if after.is_a?(String)

    if raw_unified.is_a?(String) && !raw_unified.empty?
      diff["unified"] = raw_unified
    elsif after.is_a?(String) || before.is_a?(String)
      diff["unified"] = generate_unified_diff(diff["path"], diff["before"], diff["after"])
    end

    diff
  end

  class << self
    def normalize_state(raw)
      return nil unless raw.is_a?(String)

      STATE_MAP[raw.strip.downcase.tr("-", "_")]
    end

    def parse_args_object(raw)
      return {} if raw.nil?

      if raw.is_a?(String)
        trimmed = raw.strip
        return {} if trimmed.empty?

        begin
          parsed = JSON.parse(trimmed)
          return parsed.is_a?(Hash) ? parsed : {"value" => parsed}
        rescue JSON::ParserError
          return {"raw" => trimmed}
        end
      end

      return raw if raw.is_a?(Hash)

      {"value" => raw}
    end

    def canonical_bare_tool(name)
      return nil unless name.is_a?(String)

      aliased = TOOL_ALIASES[name.strip.downcase]
      aliased && BARE_TOOLS.include?(aliased) ? aliased : nil
    end

    def extract_text_output(value)
      return "" if value.nil?
      return value if value.is_a?(String)

      if value.is_a?(Array)
        return value.map do |part|
          if part.is_a?(String)
            part
          elsif part.is_a?(Hash)
            if part["text"].is_a?(String)
              part["text"]
            elsif part["content"].is_a?(String)
              part["content"]
            else
              JSON.generate(part)
            end
          else
            JSON.generate(part)
          end
        end.join
      end

      if value.is_a?(Hash)
        return extract_text_output(value["content"]) if value["content"].is_a?(Array)
        return value["text"] if value["text"].is_a?(String)
        return value["output"] if value["output"].is_a?(String)

        if value["stdout"].is_a?(String) || value["stderr"].is_a?(String)
          stdout = value["stdout"].is_a?(String) ? value["stdout"] : ""
          stderr = value["stderr"].is_a?(String) ? value["stderr"] : ""
          return stderr.empty? ? stdout : (stdout.empty? ? stderr : "#{stdout}\n#{stderr}")
        end

        return JSON.generate(value)
      end

      value.to_s
    end

    def normalize_usage(raw, extra_cost_usd: nil)
      return nil unless raw.is_a?(Hash)

      input_tokens = first_non_nil(raw["input_tokens"], raw["inputTokens"], raw["prompt_tokens"], raw["input"])
      output_tokens = first_non_nil(raw["output_tokens"], raw["outputTokens"], raw["completion_tokens"], raw["output"])
      total_tokens = first_non_nil(raw["total_tokens"], raw["totalTokens"])
      inclusive_cached = first_non_nil(raw["cached_input_tokens"], raw["cachedInputTokens"])
      disjoint_cache_read = first_non_nil(raw["cache_read_input_tokens"], raw["cache_read_tokens"], raw["cacheReadTokens"], raw["cacheRead"])
      cache_creation = first_non_nil(raw["cache_creation_input_tokens"], raw["cache_creation_tokens"], raw["cache_write_tokens"], raw["cacheWriteTokens"], raw["cacheWrite"])
      raw_cost = raw["cost_usd"]
      if raw_cost.nil? && raw["cost"].is_a?(Hash)
        raw_cost = first_non_nil(raw["cost"]["total"], raw["cost"]["amount"])
      end
      raw_cost = extra_cost_usd if raw_cost.nil?

      usage = {}
      usage["input_tokens"] = input_tokens if input_tokens.is_a?(Numeric)
      usage["output_tokens"] = output_tokens if output_tokens.is_a?(Numeric)
      if total_tokens.is_a?(Numeric)
        usage["total_tokens"] = total_tokens
      elsif input_tokens.is_a?(Numeric) && output_tokens.is_a?(Numeric)
        usage["total_tokens"] = input_tokens + output_tokens
      end
      if inclusive_cached.is_a?(Numeric)
        usage["cached_input_tokens"] = inclusive_cached
      elsif disjoint_cache_read.is_a?(Numeric)
        usage["cache_read_tokens"] = disjoint_cache_read
      end
      usage["cache_creation_input_tokens"] = cache_creation if cache_creation.is_a?(Numeric)
      usage["cost_usd"] = raw_cost if raw_cost.is_a?(Numeric) && raw_cost.finite? && raw_cost.positive?

      usage.empty? ? nil : usage
    end

    private

    def first_present(hash, *keys, fallback: nil)
      keys.each do |key|
        return hash[key] unless hash[key].nil?
      end
      fallback
    end

    def first_non_nil(*values)
      values.each { |v| return v unless v.nil? }
      nil
    end

    def split_lines(text)
      return [] if text == ""

      lines = text.gsub("\r\n", "\n").split("\n", -1)
      lines.pop if lines.last == ""
      lines
    end

    def generate_unified_diff(path, before, after)
      after_lines = after.is_a?(String) ? split_lines(after) : []
      unless before.is_a?(String)
        header = [
          "--- /dev/null",
          "+++ b/#{path}",
          "@@ -0,0 +1,#{after_lines.length} @@"
        ]
        return (header + after_lines.map { |line| "+#{line}" }).join("\n")
      end

      before_lines = split_lines(before)
      header = [
        "--- a/#{path}",
        "+++ b/#{path}",
        "@@ -1,#{before_lines.length} +1,#{after_lines.length} @@"
      ]
      (header + before_lines.map { |line| "-#{line}" } + after_lines.map { |line| "+#{line}" }).join("\n")
    end
  end

  private

  def next_call_id
    @synthetic_call_counter += 1
    "#{@harness}-call-#{@synthetic_call_counter}"
  end

  def record_tool_call(call_id:, raw_tool:, raw_args:, explicit_server: nil)
    id = call_id.is_a?(String) && !call_id.empty? ? call_id : next_call_id
    unwrapped = self.class.unwrap_tool_call(raw_tool, raw_args, explicit_server)
    entry = {"tool" => unwrapped["tool"], "args" => unwrapped["args"]}
    entry["toolkit"] = unwrapped["toolkit"] if unwrapped["toolkit"]
    @pending_calls[id] = entry

    event = {
      "type" => "tool_call",
      "call_id" => id,
      "tool" => entry["tool"],
      "args" => entry["args"]
    }
    event["toolkit"] = entry["toolkit"] if entry["toolkit"]
    event
  end

  def build_tool_result(call_id:, raw_tool:, output:, explicit_server: nil, is_error: false, raw_diff: nil)
    id = call_id.is_a?(String) && !call_id.empty? ? call_id : next_call_id
    tracked = @pending_calls.delete(id)

    args = {}
    if tracked
      tool = tracked["tool"]
      toolkit = tracked["toolkit"]
      args = tracked["args"]
    elsif raw_tool.is_a?(String) && !GENERIC_RESULT_NAMES.include?(raw_tool.strip.downcase)
      unwrapped = self.class.unwrap_tool_call(raw_tool, {}, explicit_server)
      tool = unwrapped["tool"]
      toolkit = unwrapped["toolkit"]
    else
      tool = "unknown"
      toolkit = nil
    end

    normalized_error = !!is_error
    diff = self.class.build_diff_metadata(
      tool: tool,
      args: args,
      raw_diff: raw_diff,
      is_error: normalized_error
    )

    event = {
      "type" => "tool_result",
      "call_id" => id,
      "tool" => tool,
      "output" => self.class.extract_text_output(output),
      "is_error" => normalized_error
    }
    event["toolkit"] = toolkit if toolkit
    event["diff"] = diff if diff
    event
  end

  def push_text_delta(events, text)
    return false unless text.is_a?(String) && !text.empty?

    events << {"type" => "text_delta", "text" => text}
    true
  end

  def push_thinking_delta(events, text)
    return false unless text.is_a?(String) && !text.empty?

    events << {"type" => "thinking_delta", "text" => text}
    true
  end

  def extract_pi_message_errors(messages)
    errors = []
    messages.each do |msg|
      next unless msg.is_a?(Hash) && msg["stopReason"] == "error" && msg["errorMessage"].is_a?(String) && !msg["errorMessage"].empty?
      next if @emitted_pi_errors.include?(msg["errorMessage"])

      @emitted_pi_errors.add(msg["errorMessage"])
      errors << {"type" => "error", "message" => msg["errorMessage"]}
    end
    errors
  end

  def handle_pi_event(ev)
    events = []
    case ev["type"]
    when "agent_start"
      @emitted_pi_errors.clear
      events << {"type" => "state_change", "state" => "running"}
    when "turn_start", "message_start"
      @saw_pi_thinking_delta = false
      events << {"type" => "state_change", "state" => "running"} if ev["type"] == "turn_start"
    when "message_end"
      msg = ev["message"].is_a?(Hash) ? ev["message"] : ev
      if !@saw_pi_thinking_delta && msg["content"].is_a?(Array)
        msg["content"].each do |block|
          push_thinking_delta(events, block["thinking"]) if block.is_a?(Hash) && block["type"] == "thinking"
        end
      end
      @saw_pi_thinking_delta = false
      events.concat(extract_pi_message_errors([msg]))
    when "message_update"
      sub = ev["assistantMessageEvent"] || ev["delta"] || ev
      if sub.is_a?(Hash)
        case sub["type"]
        when "text_delta"
          push_text_delta(events, sub["delta"].nil? ? sub["text"] : sub["delta"])
        when "thinking_delta", "thought_delta"
          text = sub["delta"].nil? ? (sub["thinking"].nil? ? sub["text"] : sub["thinking"]) : sub["delta"]
          @saw_pi_thinking_delta = true if push_thinking_delta(events, text)
        end
      end
    when "text_delta", "content_delta"
      push_text_delta(events, ev["text"].nil? ? ev["delta"] : ev["text"])
    when "thinking_delta", "thought_delta"
      text = ev["text"].nil? ? (ev["thinking"].nil? ? ev["delta"] : ev["thinking"]) : ev["text"]
      @saw_pi_thinking_delta = true if push_thinking_delta(events, text)
    when "tool_execution_start"
      events << record_tool_call(
        call_id: ev["toolCallId"] || ev["call_id"] || ev["id"],
        raw_tool: ev["toolName"] || ev["tool"] || ev["name"],
        raw_args: ev["args"] || ev["arguments"] || ev["input"]
      )
    when "tool_execution_end"
      result = ev["result"]
      raw_diff = ev["diff"] || (result.is_a?(Hash) ? result.dig("details", "diff") : nil) || (ev["details"].is_a?(Hash) ? ev["details"]["diff"] : nil)
      events << build_tool_result(
        call_id: ev["toolCallId"] || ev["call_id"] || ev["id"],
        raw_tool: ev["toolName"] || ev["tool"] || ev["name"],
        output: result.nil? ? ev["output"] : result,
        is_error: ev["isError"].nil? ? (ev["is_error"] || false) : ev["isError"],
        raw_diff: raw_diff
      )
    when "extension_ui_request"
      case ev["method"]
      when "confirm"
        events << {"type" => "state_change", "state" => "needs_approval"}
      when "input", "select", "editor"
        events << {"type" => "state_change", "state" => "needs_input"}
      end
    when "state_hook", "state_change", "status"
      state = self.class.normalize_state(ev["state"].nil? ? ev["status"] : ev["state"])
      events << {"type" => "state_change", "state" => state} if state
    when "agent_end", "invocation_complete"
      candidates = []
      candidates.concat(ev["messages"]) if ev["messages"].is_a?(Array)
      candidates << ev["message"] if ev["message"].is_a?(Hash)
      candidates << ev
      events.concat(extract_pi_message_errors(candidates))
      @emitted_pi_errors.clear

      usage = self.class.normalize_usage(ev["usage"])
      complete = {"type" => "invocation_complete"}
      complete["usage"] = usage if usage
      events << complete
      events << {"type" => "state_change", "state" => "finished"}
    when "response"
      if ev["success"] == false
        events << {"type" => "error", "message" => (ev["error"] || "Pi RPC command failed").to_s}
      end
    when "error"
      events << {"type" => "error", "message" => (ev["message"] || ev["error"] || "Unknown Pi error").to_s}
    end
    events
  end

  def handle_claude_event(ev)
    events = []
    case ev["type"]
    when "system"
      events << {"type" => "state_change", "state" => "running"} if ev["subtype"] == "init"
    when "stream_event"
      inner = ev["event"]
      if inner.is_a?(Hash)
        if inner["type"] == "content_block_delta" && inner["delta"].is_a?(Hash)
          if inner["delta"]["type"] == "text_delta"
            @saw_claude_stream_delta = true if push_text_delta(events, inner["delta"]["text"])
          elsif inner["delta"]["type"] == "thinking_delta"
            @saw_claude_thinking_delta = true if push_thinking_delta(events, inner["delta"]["thinking"])
          end
        elsif inner["type"] == "message_stop"
          @saw_claude_stream_delta = false
          @saw_claude_thinking_delta = false
        end
      end
    when "assistant"
      blocks = ev.dig("message", "content")
      if blocks.is_a?(Array)
        blocks.each do |block|
          next unless block.is_a?(Hash)

          case block["type"]
          when "thinking"
            push_thinking_delta(events, block["thinking"]) unless @saw_claude_thinking_delta
          when "text"
            push_text_delta(events, block["text"]) unless @saw_claude_stream_delta
          when "tool_use"
            events << record_tool_call(
              call_id: block["id"],
              raw_tool: block["name"],
              raw_args: block["input"]
            )
          end
        end
      end
      @saw_claude_stream_delta = false
      @saw_claude_thinking_delta = false
    when "user"
      blocks = ev.dig("message", "content")
      tur = ev["tool_use_result"]
      raw_diff = tur.is_a?(Hash) ? (tur["diff"] || (tur["filePath"] ? tur : nil)) : nil
      if blocks.is_a?(Array)
        blocks.each do |block|
          next unless block.is_a?(Hash) && block["type"] == "tool_result"

          events << build_tool_result(
            call_id: block["tool_use_id"] || block["id"],
            raw_tool: block["name"] || "tool_result",
            output: block["content"],
            is_error: block["is_error"] || false,
            raw_diff: block["diff"] || raw_diff
          )
        end
      end
    when "permission_request"
      events << {"type" => "state_change", "state" => "needs_approval"}
    when "state_hook", "state_change"
      state = self.class.normalize_state(ev["state"].nil? ? ev["status"] : ev["state"])
      events << {"type" => "state_change", "state" => state} if state
    when "result"
      is_err = !!ev["is_error"] || (ev["subtype"].is_a?(String) && ev["subtype"].start_with?("error"))
      if is_err
        events << {"type" => "error", "message" => (ev["error"] || ev["result"] || "Claude invocation failed").to_s}
        events << {"type" => "state_change", "state" => "failed"}
      else
        usage = self.class.normalize_usage(ev["usage"], extra_cost_usd: ev["total_cost_usd"])
        complete = {"type" => "invocation_complete"}
        complete["usage"] = usage if usage
        events << complete
        events << {"type" => "state_change", "state" => "finished"}
      end
    when "error"
      err = ev["error"]
      msg = (err.is_a?(Hash) ? err["message"] : nil) || ev["message"] || err || "Unknown Claude error"
      events << {"type" => "error", "message" => msg.to_s}
    end
    events
  end

  def handle_codex_event(ev)
    events = []
    case ev["type"]
    when "thread.started", "turn.started"
      events << {"type" => "state_change", "state" => "running"}
    when "item.delta", "response.output_text.delta", "agent_message_delta"
      if push_text_delta(events, ev["delta"].nil? ? ev["text"] : ev["delta"])
        @streamed_item_ids.add(ev["item_id"]) if ev["item_id"].is_a?(String)
      end
    when "reasoning_delta", "agent_reasoning_delta", "item.reasoning.delta",
      "response.reasoning_text.delta", "response.reasoning_summary_text.delta"
      text = ev["delta"].nil? ? (ev["text"].nil? ? ev["thinking"] : ev["text"]) : ev["delta"]
      if push_thinking_delta(events, text)
        @streamed_reasoning_ids.add(ev["item_id"]) if ev["item_id"].is_a?(String)
      end
    when "item.started"
      item = ev["item"].is_a?(Hash) ? ev["item"] : {}
      case item["type"]
      when "command_execution"
        events << record_tool_call(
          call_id: item["id"],
          raw_tool: "bash",
          raw_args: {"command" => item["command"] || ""}
        )
      when "mcp_tool_call"
        events << record_tool_call(
          call_id: item["id"],
          raw_tool: item["tool"] || item["name"],
          raw_args: item["arguments"] || item["args"],
          explicit_server: item["server"]
        )
      when "function_call"
        events << record_tool_call(
          call_id: item["call_id"] || item["id"],
          raw_tool: item["name"],
          raw_args: item["arguments"] || item["args"]
        )
      when "file_change"
        kind = %w[create write].include?(item["kind"]) ? "write" : "edit"
        raw_args = {"path" => item["path"]}
        raw_args["oldText"] = item["before"] if item["before"].is_a?(String)
        if item["after"].is_a?(String)
          raw_args["newText"] = item["after"]
          raw_args["content"] = item["after"]
        end
        events << record_tool_call(call_id: item["id"], raw_tool: kind, raw_args: raw_args)
      end
    when "item.completed"
      item = ev["item"].is_a?(Hash) ? ev["item"] : {}
      case item["type"]
      when "agent_message"
        push_text_delta(events, item["text"]) unless @streamed_item_ids.include?(item["id"])
        @streamed_item_ids.delete(item["id"])
      when "reasoning"
        unless @streamed_reasoning_ids.include?(item["id"])
          text =
            if item["text"].is_a?(String) && !item["text"].empty?
              item["text"]
            elsif item["summary"].is_a?(String) && !item["summary"].empty?
              item["summary"]
            elsif item["summary"].is_a?(Array)
              item["summary"].filter_map do |part|
                if part.is_a?(String)
                  part unless part.empty?
                elsif part.is_a?(Hash) && part["text"].is_a?(String) && !part["text"].empty?
                  part["text"]
                end
              end.join("\n")
            else
              ""
            end
          events << {"type" => "thinking_delta", "text" => text} unless text.empty?
        end
        @streamed_reasoning_ids.delete(item["id"])
      when "command_execution"
        is_err = item["exit_code"].is_a?(Numeric) ? item["exit_code"] != 0 : !!item["is_error"]
        events << build_tool_result(
          call_id: item["id"],
          raw_tool: "bash",
          output: item["aggregated_output"].nil? ? (item["output"] || "") : item["aggregated_output"],
          is_error: is_err
        )
      when "mcp_tool_call"
        output = item["result"].nil? ? (item["output"].nil? ? (item["error"] || "") : item["output"]) : item["result"]
        events << build_tool_result(
          call_id: item["id"],
          raw_tool: item["tool"] || item["name"] || "mcp_tool_call",
          explicit_server: item["server"],
          output: output,
          is_error: !!item["error"] || !!item["is_error"] || item["status"] == "failed",
          raw_diff: item["diff"]
        )
      when "function_call_output"
        output = item["output"].nil? ? (item["result"] || "") : item["output"]
        events << build_tool_result(
          call_id: item["call_id"] || item["id"],
          raw_tool: item["name"] || "function_call_output",
          output: output,
          is_error: !!item["is_error"],
          raw_diff: item["diff"]
        )
      when "file_change"
        kind = %w[create write].include?(item["kind"]) ? "write" : "edit"
        fallback_diff = {"path" => item["path"]}
        fallback_diff["before"] = item["before"] if item["before"].is_a?(String)
        fallback_diff["after"] = item["after"] if item["after"].is_a?(String)
        fallback_diff["unified"] = item["patch"] if item["patch"].is_a?(String)
        events << build_tool_result(
          call_id: item["id"],
          raw_tool: kind,
          output: item["summary"] || "Updated #{item["path"] || "file"}",
          is_error: item["status"] == "failed" || !!item["is_error"],
          raw_diff: item["diff"] || fallback_diff
        )
      end
    when "approval_requested", "exec_approval_request"
      events << {"type" => "state_change", "state" => "needs_approval"}
    when "input_requested"
      events << {"type" => "state_change", "state" => "needs_input"}
    when "state_hook", "state_change"
      state = self.class.normalize_state(ev["state"].nil? ? ev["status"] : ev["state"])
      events << {"type" => "state_change", "state" => state} if state
    when "turn.completed"
      usage = self.class.normalize_usage(ev["usage"])
      complete = {"type" => "invocation_complete"}
      complete["usage"] = usage if usage
      events << complete
      events << {"type" => "state_change", "state" => "finished"}
    when "turn.failed"
      err = ev["error"]
      msg = (err.is_a?(Hash) ? err["message"] : nil) || err || ev["message"] || "Codex turn failed"
      events << {"type" => "error", "message" => msg.to_s}
      events << {"type" => "state_change", "state" => "failed"}
    when "error"
      err = ev["error"]
      msg = (ev["message"] || (err.is_a?(Hash) ? err["message"] : nil) || err || "Unknown Codex error").to_s
      events << {"type" => "error", "message" => msg} unless CODEX_RECONNECTING_RE.match?(msg.strip)
    end
    events
  end

  def handle_agy_event(ev)
    events = []
    if ev["event"] == "init"
      @agy_steps.clear
      @saw_agy_text_delta = false
      events << {"type" => "state_change", "state" => "running"}
      return events
    end

    if ev["event"] == "step_update" && ev["step_update"].is_a?(Hash)
      su = ev["step_update"]
      push_thinking_delta(events, su["thinking_delta"].nil? ? su["thought_delta"] : su["thinking_delta"])
      @saw_agy_text_delta = true if push_text_delta(events, su["text_delta"])

      tool_info = su["tool_info"].is_a?(Hash) ? su["tool_info"] : nil
      raw_tool = tool_info ? tool_info["name"] : nil
      raw_tool ||= su["tool_name"]
      if raw_tool.is_a?(String) && !raw_tool.empty?
        step_key = su["step_index"].nil? ? "tool:#{raw_tool}:#{@agy_steps.size}" : "step:#{su["step_index"]}"
        step = @agy_steps[step_key]
        unless step
          call_id = su["step_index"].nil? ? next_call_id : "agy-step-#{su["step_index"]}"
          step = {call_id: call_id, raw_tool: raw_tool, started: false, ended: false}
          @agy_steps[step_key] = step
        end
        unless step[:started]
          step[:started] = true
          events << record_tool_call(
            call_id: step[:call_id],
            raw_tool: raw_tool,
            raw_args: (tool_info ? tool_info["parameters"] : nil) || su["parameters"] || su["args"]
          )
        end
        state_str = su["state"].is_a?(String) ? su["state"].strip.upcase : ""
        is_error_state = AGY_ERROR_STATES.include?(state_str)
        is_terminal_state = AGY_TERMINAL_STATES.include?(state_str)
        has_output = tool_info && (tool_info.key?("output") || tool_info.key?("error"))
        if !step[:ended] && (is_terminal_state || has_output)
          step[:ended] = true
          err_obj = tool_info ? tool_info["error"] : nil
          err_msg =
            if err_obj.is_a?(String)
              err_obj
            elsif err_obj.is_a?(Hash)
              err_obj["message"] || JSON.generate(err_obj)
            else
              ""
            end
          is_error = !!err_obj || is_error_state
          output = tool_info && !tool_info["output"].nil? ? tool_info["output"] : err_msg
          events << build_tool_result(
            call_id: step[:call_id],
            raw_tool: raw_tool,
            output: output,
            is_error: is_error
          )
        end
      end
      return events
    end

    if ev["event"] == "result" && ev["result"].is_a?(Hash)
      res = ev["result"]
      already_streamed = @saw_agy_text_delta
      @saw_agy_text_delta = false
      @agy_steps.clear
      if res["status"] == "ERROR" || res["error"]
        events << {"type" => "error", "message" => (res["error"] || "Unknown agy error").to_s}
        events << {"type" => "state_change", "state" => "failed"}
      else
        push_text_delta(events, res["response"]) unless already_streamed
        usage = self.class.normalize_usage(res["usage"])
        complete = {"type" => "invocation_complete"}
        complete["usage"] = usage if usage
        events << complete
        events << {"type" => "state_change", "state" => "finished"}
      end
      return events
    end

    case ev["type"]
    when "session_start", "turn_start", "invocation_start"
      events << {"type" => "state_change", "state" => "running"}
    when "text_delta", "assistant_delta", "content_delta"
      push_text_delta(events, ev["text"].nil? ? ev["delta"] : ev["text"])
    when "thinking_delta", "thought_delta", "reasoning_delta", "agent_thought_chunk"
      content_text = ev["content"].is_a?(Hash) ? ev["content"]["text"] : nil
      text = ev["text"].nil? ? (ev["delta"].nil? ? (ev["thinking"].nil? ? content_text : ev["thinking"]) : ev["delta"]) : ev["text"]
      push_thinking_delta(events, text)
    when "tool_call", "tool_use", "function_call"
      events << record_tool_call(
        call_id: ev["call_id"] || ev["id"],
        raw_tool: ev["tool"] || ev["name"],
        raw_args: ev["args"] || ev["arguments"] || ev["input"],
        explicit_server: ev["server"] || ev["toolkit"]
      )
    when "tool_result", "function_result"
      output = ev["output"].nil? ? (ev["result"].nil? ? (ev["content"] || "") : ev["result"]) : ev["output"]
      events << build_tool_result(
        call_id: ev["call_id"] || ev["id"],
        raw_tool: ev["tool"] || ev["name"] || "tool_result",
        explicit_server: ev["server"] || ev["toolkit"],
        output: output,
        is_error: ev["is_error"].nil? ? (ev["isError"] || false) : ev["is_error"],
        raw_diff: ev["diff"]
      )
    when "approval_request", "needs_approval"
      events << {"type" => "state_change", "state" => "needs_approval"}
    when "user_input_request", "needs_input"
      events << {"type" => "state_change", "state" => "needs_input"}
    when "state_hook", "state_change"
      state = self.class.normalize_state(ev["state"].nil? ? ev["status"] : ev["state"])
      events << {"type" => "state_change", "state" => state} if state
    when "invocation_complete", "turn_complete", "done"
      usage = self.class.normalize_usage(ev["usage"])
      complete = {"type" => "invocation_complete"}
      complete["usage"] = usage if usage
      events << complete
      events << {"type" => "state_change", "state" => "finished"}
    when "error"
      err = ev["error"]
      msg = ev["message"] || (err.is_a?(Hash) ? err["message"] : nil) || err || "Unknown agy error"
      events << {"type" => "error", "message" => msg.to_s}
    end
    events
  end
end
