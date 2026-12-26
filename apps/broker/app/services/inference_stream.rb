require "httpx"
require "socket"

class InferenceStream
  class Interrupted < StandardError; end
  class Revoked < Interrupted; end

  class RateLimited < StandardError
    attr_reader :retry_after, :classification

    def initialize(retry_after: nil, classification: nil)
      super("upstream rate limited (429)")
      @retry_after = retry_after
      @classification = classification
    end
  end

  module LeaseTimer
    attr_writer :guard

    def next_tick
      @alarm ||= after(@guard.call) { @alarm = nil }
      super
    end
  end

  class Connection < HTTPX::Connection
    private

    def purge_after_closed
      io.socket&.close if io&.state == :idle
      super
    end
  end

  class Transport < HTTPX.plugin(:stream).class
    attr_accessor :guard

    private

    def receive_requests(requests, selector)
      guard.call
      selector.extend(LeaseTimer).guard = guard
      deadline = selector.after(CONNECT_TIMEOUT) { raise Interrupted }
      requests.fetch(0).on(:headers) { deadline.cancel }
      super
    ensure
      deadline&.cancel
      selector.each_connection.to_a.each { |connection| connection.force_close(true) }
    end
  end

  CONNECT_TIMEOUT = 5
  KEEPALIVE_INTERVAL = 15
  IDLE_TIMEOUT = 120
  KEEPALIVE = ": keepalive\n\n"
  MAX_RESPONSE = 16 * 1024 * 1024
  MAX_ERROR_BODY_BYTES = 4096
  RAILS_THREADS = ENV.fetch("RAILS_MAX_THREADS", "5")
  THREADS = [RAILS_THREADS, ENV["PUMA_MAX_THREADS"] || ENV["MAX_THREADS"] || RAILS_THREADS].map { |n| Integer(n, 10) }.min
  SLOTS = SizedQueue.new([1, (THREADS - 1) / 2].max)

  def self.reserve(settings, route, ticket, model)
    return unless THREADS >= 3 && SLOTS.push(true, timeout: 0)
    begin
      call = InferenceCall.consume!(settings, route, ticket, model)
      stream = new(call, settings)
    ensure
      SLOTS.pop unless stream
    end
  end

  def initialize(call, settings)
    @call = call
    @settings = settings
    @provider = InferenceCall.provider_for!(settings, call.harness_id, call.route, call.model_id)
    @events = SizedQueue.new(4)
    @parser = InferenceEvents.new(call.route, wire_protocol: @provider.wire_protocol, model: @provider.model)
    @outcome = "interrupted"
    @rate_limited = false
    @retry_after = nil
    @rate_limit_details = nil
    @auth_rejected = false
    @events_emitted = false
  end

  def harness_id = @call.harness_id
  def rate_limited? = @rate_limited
  def retry_after = @retry_after
  def rate_limit_details = @rate_limit_details
  def auth_rejected? = @auth_rejected

  CODEX_RESPONSES_DISALLOWED_FIELDS = %w[
    max_output_tokens
    service_tier
    prompt_cache_retention
    previous_response_id
    temperature
    top_p
    metadata
    user
    safety_identifier
    background
    truncation
  ].freeze

  def open(data)
    if @call.route == "responses"
      data["model"] = @provider.model
      data["stream"] = true
      if @provider.codex_responses_upstream?
        data["store"] = false
        sanitize_codex_responses_payload!(data)
      end
    elsif @provider.wire_protocol == :codex_responses
      data = translate_codex_responses_request(data)
    else
      data["model"] = @provider.model
      if @call.route == "chat/completions"
        data["stream_options"] = {"include_usage" => true}
        inject_vertex_thought_signatures!(data)
      elsif @call.route == "messages"
        ensure_claude_oauth_system!(data)
      end
    end
    @last_activity = monotonic_now
    @worker = Thread.new { receive(data) }
    @first = @events.pop(timeout: KEEPALIVE_INTERVAL)
    return true if @first
    unless @events.closed?
      @first = KEEPALIVE
      return true
    end
    close
    false
  end

  def each
    event = @first
    checked_at = nil
    loop do
      if event.nil?
        if @events.closed?
          event = begin
            @events.pop(true)
          rescue ThreadError
            nil
          end
          break if event.nil?
        else
          event = KEEPALIVE
        end
      end
      now = Time.now.to_i
      if checked_at != now
        active_lease!
        checked_at = now
      end
      raise Revoked if @outcome == "revoked"
      yield event
      event = @events.pop(timeout: KEEPALIVE_INTERVAL)
    end
    @worker.value
    raise Interrupted unless @parser.complete? && @outcome == "interrupted"
    @outcome = "completed"
  rescue Revoked
    @outcome = "revoked"
    raise IOError, "inference stream revoked", cause: nil
  rescue Interrupted
    raise IOError, "inference stream interrupted", cause: nil
  ensure
    close
  end

  def close
    return if @closed
    @closed = true
    begin
      @events.close
      @worker&.value
      usage_attrs = @parser.usage
      input_tokens = usage_attrs[:input_tokens]
      output_tokens = usage_attrs[:output_tokens]
      cache_read_tokens = usage_attrs[:cache_read_tokens].to_i
      cache_creation_tokens = usage_attrs[:cache_creation_tokens].to_i
      input_includes_cache_read = if usage_attrs.key?(:input_includes_cache_read)
        usage_attrs[:input_includes_cache_read]
      else
        @call.route != "messages"
      end
      pricing = ModelPricing.new(model_id: @call.model_id, settings: @settings, route_pricing: @provider.pricing)
      cost_usd_micros = pricing.cost_usd_micros(
        input_tokens: input_tokens,
        output_tokens: output_tokens,
        cache_read_tokens: cache_read_tokens,
        cache_creation_tokens: cache_creation_tokens,
        input_includes_cache_read: input_includes_cache_read
      )
      @call.update!(
        finished_at: Time.now,
        outcome: @outcome,
        input_tokens: input_tokens,
        output_tokens: output_tokens,
        cache_read_tokens: cache_read_tokens,
        cache_creation_tokens: cache_creation_tokens,
        cost_usd_micros: cost_usd_micros
      )
      session_usage = SessionUsage.record_call!(
        session_id: @call.session_id,
        input_tokens: input_tokens.to_i,
        output_tokens: output_tokens.to_i,
        cache_read_tokens: cache_read_tokens,
        cache_creation_tokens: cache_creation_tokens,
        cost_usd_micros: cost_usd_micros,
        request_count: 1
      )
      DispatcherUsageReporter.report!(
        settings: @settings,
        session_id: @call.session_id,
        input_tokens: input_tokens.to_i,
        output_tokens: output_tokens.to_i,
        cache_read_tokens: cache_read_tokens,
        cost_usd_micros: cost_usd_micros,
        request_count: 1,
        session_usage: session_usage
      )
      Rails.logger.info("inference #{@outcome} session_id=#{@call.session_id} request=#{@call.id} route=#{@provider.route_name} pricing=#{pricing.source} cost_usd_micros=#{cost_usd_micros}")
    ensure
      SLOTS.pop
    end
  end

  private

  def active_lease!
    HarnessLease.with_connection do
      HarnessLease.uncached do
        InferenceCall.active!(@settings, harness_id, @call.route, @call.model_id, Time.now.to_i)
      end
    end
  rescue InferenceCall::Forbidden
    raise Revoked
  end

  def guard
    raise Interrupted if @events.closed?
    raise Interrupted if monotonic_now - @last_activity >= IDLE_TIMEOUT
    active_lease!
    2
  end

  def monotonic_now
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def sanitize_codex_responses_payload!(data)
    CODEX_RESPONSES_DISALLOWED_FIELDS.each { |field| data.delete(field) }
    if !data["instructions"].is_a?(String) || data["instructions"].strip.empty?
      data["instructions"] = "You are a helpful assistant."
    end
    ensure_codex_prompt_cache_key!(data)
    data
  end

  def ensure_codex_prompt_cache_key!(payload, source: payload)
    candidate = source["prompt_cache_key"]
    key = if candidate.is_a?(String) && !candidate.strip.empty?
      candidate.strip
    elsif @call.session_id.present?
      @call.session_id.to_s
    end
    if key
      payload["prompt_cache_key"] = key
    else
      payload.delete("prompt_cache_key")
    end
  end

  def translate_codex_responses_request(data)
    instructions_parts = []
    input = []

    Array(data["messages"]).each do |msg|
      next unless msg.is_a?(Hash)
      role = msg["role"].to_s
      content = msg["content"]

      case role
      when "system", "developer"
        text = extract_message_text(content)
        instructions_parts << text unless text.empty?
      when "user"
        parts = convert_user_content_parts(content)
        input << {"role" => "user", "content" => parts}
      when "assistant"
        text_parts = convert_assistant_content_parts(content)
        input << {"type" => "message", "role" => "assistant", "content" => text_parts} unless text_parts.empty?
        Array(msg["tool_calls"]).each do |tc|
          next unless tc.is_a?(Hash)
          fn = tc["function"].is_a?(Hash) ? tc["function"] : {}
          args = fn["arguments"]
          input << {
            "type" => "function_call",
            "call_id" => tc["id"].to_s,
            "name" => fn["name"].to_s,
            "arguments" => args.is_a?(String) ? args : JSON.generate(args || {})
          }
        end
      when "tool"
        input << {
          "type" => "function_call_output",
          "call_id" => msg["tool_call_id"].to_s,
          "output" => extract_message_text(content)
        }
      end
    end

    instructions = instructions_parts.empty? ? "You are a helpful assistant." : instructions_parts.join("\n\n")
    payload = {
      "model" => @provider.model,
      "instructions" => instructions,
      "input" => input,
      "store" => false,
      "stream" => true
    }

    if data["tools"].is_a?(Array) && !data["tools"].empty?
      payload["tools"] = data["tools"].map do |tool|
        if tool.is_a?(Hash) && tool["type"] == "function" && tool["function"].is_a?(Hash)
          fn = tool["function"]
          converted = {"type" => "function", "name" => fn["name"]}
          converted["description"] = fn["description"] if fn.key?("description")
          converted["parameters"] = fn["parameters"] if fn.key?("parameters")
          converted["strict"] = fn["strict"] if fn.key?("strict")
          converted
        else
          tool
        end
      end
    end

    unless data["tool_choice"].nil?
      tc = data["tool_choice"]
      payload["tool_choice"] = if tc.is_a?(Hash) && tc["type"] == "function" && tc["function"].is_a?(Hash)
        {"type" => "function", "name" => tc["function"]["name"]}
      else
        tc
      end
    end

    ensure_codex_prompt_cache_key!(payload, source: data)
    payload
  end

  def extract_message_text(content)
    case content
    when String
      content
    when Array
      content.filter_map do |part|
        if part.is_a?(String)
          part
        elsif part.is_a?(Hash) && part["text"].is_a?(String)
          part["text"]
        end
      end.join("\n")
    else
      ""
    end
  end

  def convert_user_content_parts(content)
    case content
    when String
      [{"type" => "input_text", "text" => content}]
    when Array
      parts = content.filter_map do |part|
        if part.is_a?(String)
          {"type" => "input_text", "text" => part}
        elsif part.is_a?(Hash)
          case part["type"]
          when "text", "input_text"
            {"type" => "input_text", "text" => part["text"].to_s}
          when "image_url"
            url = part["image_url"].is_a?(Hash) ? part["image_url"]["url"] : part["image_url"]
            {"type" => "input_image", "image_url" => url} if url.is_a?(String)
          end
        end
      end
      parts.empty? ? [{"type" => "input_text", "text" => ""}] : parts
    else
      [{"type" => "input_text", "text" => ""}]
    end
  end

  def convert_assistant_content_parts(content)
    case content
    when String
      content.empty? ? [] : [{"type" => "output_text", "text" => content}]
    when Array
      content.filter_map do |part|
        if part.is_a?(String) && !part.empty?
          {"type" => "output_text", "text" => part}
        elsif part.is_a?(Hash) && part["text"].is_a?(String) && !part["text"].empty?
          {"type" => "output_text", "text" => part["text"]}
        end
      end
    else
      []
    end
  end

  CLAUDE_CODE_SYSTEM_PREFIX = "You are Claude Code, Anthropic's official CLI for Claude."
  VERTEX_SKIP_THOUGHT_SIGNATURE = "skip_thought_signature_validator"

  def inject_vertex_thought_signatures!(data)
    return unless @provider.url.include?("endpoints/openapi")
    return unless data["messages"].is_a?(Array)

    data["messages"].each do |msg|
      next unless msg.is_a?(Hash) && msg["role"] == "assistant" && msg["tool_calls"].is_a?(Array)
      msg["tool_calls"].each do |tc|
        next unless tc.is_a?(Hash)
        next if tc.dig("extra_content", "google", "thought_signature").is_a?(String)
        extra = tc["extra_content"].is_a?(Hash) ? tc["extra_content"].dup : {}
        google = extra["google"].is_a?(Hash) ? extra["google"].dup : {}
        google["thought_signature"] = VERTEX_SKIP_THOUGHT_SIGNATURE
        extra["google"] = google
        tc["extra_content"] = extra
      end
    end
  end

  def ensure_claude_oauth_system!(data)
    return unless @provider.headers["anthropic-beta"].to_s.include?("oauth-")

    existing = data["system"]
    blocks = case existing
    when Array then existing.dup
    when String then existing.empty? ? [] : [{"type" => "text", "text" => existing}]
    else []
    end
    first_text = blocks.first.is_a?(Hash) ? blocks.first["text"].to_s : ""
    unless first_text.start_with?(CLAUDE_CODE_SYSTEM_PREFIX)
      blocks.unshift({"type" => "text", "text" => CLAUDE_CODE_SYSTEM_PREFIX})
    end
    data["system"] = blocks
  end

  def receive(data)
    retry_policy = RateLimitRetry.new(env: @settings.route_env || ENV)
    attempt = 0
    auth_retried = false
    rejected_status = nil

    begin
      headers = {"Accept" => "text/event-stream", "Accept-Encoding" => "identity", "Connection" => "close"}
      headers.merge!(@provider.headers)
      if @provider.codex_responses_upstream?
        headers["session_id"] = @call.session_id if @call.session_id.present?
        if (turn_state = CodexTurnStateStore.fetch(@call.session_id))
          headers["x-codex-turn-state"] = turn_state
        end
      end
      session = Transport.new(headers: headers, connection_class: Connection, http1_class: BoundedHttp1, debug: Logger.new(nil),
        ip_families: resolve_ip_families(@provider.url),
        ssl: {alpn_protocols: ["http/1.1"]},
        timeout: {connect_timeout: CONNECT_TIMEOUT, write_timeout: 30, read_timeout: Float::INFINITY, total_request_timeout: Float::INFINITY},
        max_response_body_size: MAX_RESPONSE, decompress_response_body: false)
      session.guard = method(:guard)
      rejected_status = nil
      rejected_ct = nil
      rejected_headers = nil
      rejected_body = +""
      stream = session.post(@provider.url, json: data, stream: true)
      stream.request.on(:response_started) do |response|
        next if response.is_a?(HTTPX::ErrorResponse)
        @last_activity = monotonic_now
        SubscriptionQuotaService.record_headers(route_name: @provider.route_name, provider: @provider.provider_name, headers: response.headers)
        ct = response.headers["content-type"].to_s.split(";").first.to_s.strip
        valid_ct = ct == "text/event-stream" ||
          ((@provider.codex_responses_upstream? || @provider.wire_protocol == :codex_responses) && ct.empty?)
        if response.status == 200 && valid_ct
          if @provider.codex_responses_upstream?
            CodexTurnStateStore.write(@call.session_id, response.headers["x-codex-turn-state"])
          end
        else
          rejected_status = response.status
          rejected_ct = ct
          rejected_headers = response.headers
        end
      end
      begin
        stream.each do |chunk|
          @last_activity = monotonic_now
          if rejected_status
            remaining = MAX_ERROR_BODY_BYTES - rejected_body.bytesize
            rejected_body << chunk.to_s.byteslice(0, remaining) if remaining > 0
            break if rejected_body.bytesize >= MAX_ERROR_BODY_BYTES
            next
          end
          @parser.feed(chunk) do |event|
            active_lease!
            raise Revoked if @outcome == "revoked"
            raise Interrupted if @provider.disclosed_in?(event)
            @events_emitted = true
            raise Interrupted unless @events.push(event, timeout: 2)
          end
        end
      rescue HTTPX::HTTPError => err
        rejected_status ||= err.response&.status
        rejected_ct ||= err.response&.headers&.[]("content-type").to_s.split(";").first.to_s.strip
        rejected_headers ||= err.response&.headers
        if rejected_body.empty? && err.response
          rejected_body << err.response.body.to_s.byteslice(0, MAX_ERROR_BODY_BYTES)
        end
        raise unless rejected_status
      end
      if rejected_status == 429 && !@events_emitted
        classification = retry_policy.classify_429(headers: rejected_headers, body: rejected_body)
        Rails.logger.warn(
          "inference upstream_rate_limited session_id=#{@call.session_id} request=#{@call.id} " \
          "route=#{@provider.route_name} attempt=#{attempt} retryable=#{classification.retryable?} " \
          "error_type=#{classification.error_type.inspect} reset_after_s=#{classification.reset_after_seconds.inspect} " \
          "resets_at=#{classification.resets_at.inspect} retry_after=#{classification.retry_after_header.inspect}"
        )
        raise RateLimited.new(retry_after: classification.retry_after_header, classification: classification)
      end
      if rejected_status
        log_snippet = rejected_body.byteslice(0, 512)
        safe_body = @provider.disclosed_in?(rejected_body) ? "[redacted]" : log_snippet.encode(Encoding::UTF_8, invalid: :replace, undef: :replace).gsub(/\s+/, " ").strip
        Rails.logger.warn("inference upstream_rejected session_id=#{@call.session_id} request=#{@call.id} status=#{rejected_status} content_type=#{rejected_ct.inspect} url=#{@provider.url.inspect} model=#{@provider.model.inspect} body=#{safe_body.inspect}")
        if rejected_status == 401 && !@events_emitted && !auth_retried && @provider.codex_responses_upstream?
          refreshed = ModelRouteResolver.new(@settings).refresh_oauth_auth_header(
            route_name: @provider.route_name,
            provider: @provider.provider_name,
            auth_mode: @provider.auth_mode
          )
          if refreshed
            @provider = @provider.with_sealed_auth_header(refreshed)
            auth_retried = true
            @last_activity = monotonic_now
            Rails.logger.info("inference retry_401_refreshed session_id=#{@call.session_id} request=#{@call.id} route=#{@provider.route_name}")
            raise RateLimited.new(retry_after: :auth_refresh)
          end
        end
        if (rejected_status == 401 || rejected_status == 403) && !@events_emitted
          @auth_rejected = true
          @outcome = "auth_rejected" unless @events.closed?
        end
        raise Interrupted
      end
      raise Interrupted, "incomplete upstream stream" unless @parser.complete?
    rescue RateLimited => err
      if err.retry_after == :auth_refresh
        retry
      end
      classification = err.classification
      if !@events_emitted && (classification.nil? || classification.retryable?) && retry_policy.retryable?(attempt)
        delay = retry_policy.compute_delay(attempt: attempt, retry_after: err.retry_after)
        Rails.logger.info("inference retry_429 session_id=#{@call.session_id} request=#{@call.id} attempt=#{attempt + 1}/#{retry_policy.max_retries} delay_s=#{delay.round(4)}")
        sleep_with_guard(delay)
        @last_activity = monotonic_now
        attempt += 1
        retry
      end
      @rate_limited = true
      @retry_after = err.retry_after
      @rate_limit_details = build_rate_limit_details(classification)
      @outcome = "rate_limited" unless @events.closed?
    end
  rescue Revoked
    @outcome = "revoked"
  rescue HTTPX::Error, SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError, Interrupted, JSON::ParserError => err
    unless @events.closed?
      @outcome = "upstream_error" unless @auth_rejected
      unless rejected_status
        safe_msg = @provider.disclosed_in?(err.message.to_s) ? "[redacted]" : err.message.to_s.encode(Encoding::UTF_8, invalid: :replace, undef: :replace).gsub(/\s+/, " ").strip.byteslice(0, 256)
        Rails.logger.warn("inference upstream_error_detail session_id=#{@call.session_id} request=#{@call.id} error_class=#{err.class} url=#{@provider.url.inspect} model=#{@provider.model.inspect} message=#{safe_msg.inspect}")
      end
    end
  ensure
    @events.close
  end

  def build_rate_limit_details(classification)
    details = {
      route: @provider.route_name,
      message: RateLimitRetry.format_message(route: @provider.route_name, classification: classification)
    }
    return details unless classification

    details[:reason] = classification.error_type if classification.error_type
    if !classification.reset_after_seconds.nil?
      details[:retry_after_seconds] = classification.reset_after_seconds.ceil
    end
    details[:resets_at] = classification.resets_at if classification.resets_at
    details
  end

  def resolve_ip_families(url)
    host = URI.parse(url).host.to_s
    return [Socket::AF_INET6] if host.include?(":")

    [Socket::AF_INET]
  rescue URI::InvalidURIError
    [Socket::AF_INET]
  end

  def sleep_with_guard(delay)
    return if delay <= 0.0

    deadline = monotonic_now + delay
    loop do
      guard
      remaining = deadline - monotonic_now
      break if remaining <= 0.0
      sleep([remaining, 0.2].min)
    end
  end
end
