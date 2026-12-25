class InferenceEvents
  MAX_EVENT = 1024 * 1024
  MESSAGE_TYPES = %w[message_start content_block_start content_block_delta content_block_stop message_delta message_stop ping].freeze

  attr_reader :usage

  def initialize(route, wire_protocol: :passthrough, model: nil)
    @chat = route == "chat/completions"
    @responses = route == "responses"
    @codex_responses = wire_protocol == :codex_responses
    @pending = +"".b
    @usage = {}
    @bytes = 0
    @response_id = "chatcmpl-codex"
    @response_model = model || "codex"
    @created = Time.now.to_i
    @role_sent = false
    @tool_calls_by_output_index = {}
    @tool_calls_by_item_id = {}
    @next_tool_index = 0
    @saw_tool_calls = false
  end

  def feed(chunk)
    @bytes += chunk.bytesize
    raise InferenceStream::Interrupted if @bytes > InferenceStream::MAX_RESPONSE
    @pending << chunk
    while (boundary = /\r?\n\r?\n/.match(@pending))
      raise InferenceStream::Interrupted if boundary.begin(0) > MAX_EVENT
      parse(@pending.slice!(0, boundary.end(0))) { |event| yield event }
    end
    raise InferenceStream::Interrupted if @pending.bytesize > MAX_EVENT
  end

  def complete? = @done && @pending.empty?

  private

  def parse(event, &block)
    name = nil
    lines = []
    event.each_line(chomp: true) do |line|
      next if line.empty? || line.start_with?(":")
      if line.start_with?("event:") && !name
        name = line.delete_prefix("event:").strip
      elsif line.start_with?("data:")
        lines << line.delete_prefix("data:").strip
      else
        raise InferenceStream::Interrupted
      end
    end
    return if lines.empty? && !name
    raise InferenceStream::Interrupted if @done
    raw = lines.join("\n")
    if @chat && !@codex_responses && !name && raw == "[DONE]" && @started
      @done = true
      yield "data: [DONE]\n\n"
      return
    end
    data = JSON.parse(raw, allow_duplicate_key: false)
    raise InferenceStream::Interrupted unless data.is_a?(Hash) && (!data.key?("error") || data["error"].nil?)
    if @responses
      parse_responses_passthrough(name, data, &block)
      return
    end
    if @codex_responses
      parse_codex_responses(name, data, &block)
      return
    end
    if @chat
      choices = data["choices"]
      unless !name && choices.is_a?(Array) && choices.all? { |choice| choice.is_a?(Hash) && !choice.key?("error") && choice["finish_reason"] != "error" }
        raise InferenceStream::Interrupted
      end
      @started = true if choices.any?
    else
      name ||= data["type"]
      unless MESSAGE_TYPES.include?(name) && data["type"] == name && (@started || %w[message_start ping].include?(name))
        raise InferenceStream::Interrupted
      end
      @started = true if name == "message_start"
      @done = true if name == "message_stop"
    end
    record_usage(data["usage"] || data["usageMetadata"] || (data["message"]["usage"] if data["message"].is_a?(Hash)))
    prefix = name ? "event: #{name}\n" : ""
    yield "#{prefix}data: #{JSON.generate(data)}\n\n"
  end

  def parse_responses_passthrough(name, data)
    type = data["type"] || name
    raise InferenceStream::Interrupted unless type.is_a?(String) && !type.empty?
    raise InferenceStream::Interrupted if name && data["type"] && name != data["type"]
    raise InferenceStream::Interrupted, "upstream sse event #{type}" if type == "response.failed" || type == "error" || !type.start_with?("response.")

    @started = true
    if type == "response.completed" || type == "response.incomplete"
      @done = true
      response = data["response"].is_a?(Hash) ? data["response"] : {}
      record_usage(response["usage"])
    end
    yield "event: #{type}\ndata: #{JSON.generate(data)}\n\n"
  end

  def parse_codex_responses(name, data)
    type = data["type"] || name
    raise InferenceStream::Interrupted unless type.is_a?(String) && !type.empty?
    raise InferenceStream::Interrupted, "upstream sse event #{type}" if type == "response.failed" || type == "error"

    case type
    when "response.created"
      @started = true
      update_response_metadata(data["response"])
    when "response.output_text.delta"
      @started = true
      delta_text = data["delta"]
      raise InferenceStream::Interrupted unless delta_text.is_a?(String)
      delta = @role_sent ? {"content" => delta_text} : {"role" => "assistant", "content" => delta_text}
      @role_sent = true
      yield chat_chunk(delta: delta)
    when "response.output_item.added"
      @started = true
      item = data["item"]
      return unless item.is_a?(Hash) && item["type"] == "function_call"

      tool_index = @next_tool_index
      @next_tool_index += 1
      @saw_tool_calls = true
      @tool_calls_by_output_index[data["output_index"]] = tool_index if data.key?("output_index")
      @tool_calls_by_item_id[item["id"]] = tool_index if item["id"].is_a?(String)

      call_id = item["call_id"] || item["id"] || "call_#{tool_index}"
      fn_name = item["name"].to_s
      fn_args = item["arguments"].is_a?(String) ? item["arguments"] : ""
      delta = {
        "tool_calls" => [{
          "index" => tool_index,
          "id" => call_id,
          "type" => "function",
          "function" => {"name" => fn_name, "arguments" => fn_args}
        }]
      }
      delta = {"role" => "assistant"}.merge(delta) unless @role_sent
      @role_sent = true
      yield chat_chunk(delta: delta)
    when "response.function_call_arguments.delta"
      @started = true
      delta_args = data["delta"]
      raise InferenceStream::Interrupted unless delta_args.is_a?(String)
      tool_index = @tool_calls_by_output_index[data["output_index"]] || @tool_calls_by_item_id[data["item_id"]] || 0
      delta = {
        "tool_calls" => [{
          "index" => tool_index,
          "function" => {"arguments" => delta_args}
        }]
      }
      yield chat_chunk(delta: delta)
    when "response.completed", "response.incomplete"
      @started = true
      @done = true
      response = data["response"].is_a?(Hash) ? data["response"] : {}
      update_response_metadata(response)
      raw_usage = response["usage"]
      record_usage(raw_usage)
      finish_reason = if type == "response.incomplete"
        "length"
      elsif @saw_tool_calls
        "tool_calls"
      else
        "stop"
      end
      yield chat_chunk(delta: {}, finish_reason: finish_reason, usage: openai_usage(raw_usage))
      yield "data: [DONE]\n\n"
    else
      @started = true if type.start_with?("response.")
    end
  end

  def update_response_metadata(response)
    return unless response.is_a?(Hash)
    @response_id = response["id"] if response["id"].is_a?(String) && !response["id"].empty?
    @response_model = response["model"] if response["model"].is_a?(String) && !response["model"].empty?
    @created = response["created_at"] if response["created_at"].is_a?(Integer)
  end

  def chat_chunk(delta:, finish_reason: nil, usage: nil)
    chunk = {
      "id" => @response_id,
      "object" => "chat.completion.chunk",
      "created" => @created,
      "model" => @response_model,
      "choices" => [{
        "index" => 0,
        "delta" => delta,
        "finish_reason" => finish_reason
      }]
    }
    chunk["usage"] = usage if usage
    "data: #{JSON.generate(chunk)}\n\n"
  end

  def openai_usage(usage)
    return nil unless usage.is_a?(Hash)
    prompt = usage["input_tokens"] || usage["prompt_tokens"]
    completion = usage["output_tokens"] || usage["completion_tokens"]
    return nil unless valid?(prompt) && valid?(completion)

    total = usage["total_tokens"]
    {
      "prompt_tokens" => prompt,
      "completion_tokens" => completion,
      "total_tokens" => valid?(total) ? total : prompt + completion
    }
  end

  def record_usage(usage)
    return unless usage.is_a?(Hash)
    input = usage["prompt_tokens"] || usage["input_tokens"] || usage["promptTokenCount"]
    output = usage["completion_tokens"] || usage["output_tokens"] || usage["candidatesTokenCount"]
    anthropic_cache = usage["cache_read_input_tokens"]
    inclusive_cache = usage["cachedContentTokenCount"] ||
      (usage["prompt_tokens_details"]["cached_tokens"] if usage["prompt_tokens_details"].is_a?(Hash)) ||
      (usage["input_tokens_details"]["cached_tokens"] if usage["input_tokens_details"].is_a?(Hash))
    cache_read = anthropic_cache || inclusive_cache
    cache_creation = usage["cache_creation_input_tokens"]
    @usage[:input_tokens] = input if valid?(input)
    @usage[:output_tokens] = output if valid?(output)
    @usage[:cache_read_tokens] = cache_read if valid?(cache_read)
    @usage[:cache_creation_tokens] = cache_creation if valid?(cache_creation)
    if !anthropic_cache.nil?
      @usage[:input_includes_cache_read] = false
    elsif !inclusive_cache.nil? || usage.key?("prompt_tokens") || usage.key?("promptTokenCount")
      @usage[:input_includes_cache_read] = true
    end
  end

  def valid?(value)
    value.is_a?(Integer) && value.between?(0, 2**31 - 1)
  end
end
