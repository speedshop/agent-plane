require "json"
require "time"

class RateLimitRetry
  DEFAULT_MAX_RETRIES = 4
  DEFAULT_BASE_DELAY_SECONDS = 1.0
  DEFAULT_MAX_DELAY_SECONDS = 30.0
  DEFAULT_JITTER_RATIO = 0.25
  MAX_ALLOWED_RETRIES = 10
  NON_RETRYABLE_ERROR_TYPES = %w[usage_limit_reached insufficient_quota quota_exceeded].freeze
  SAFE_ERROR_TYPE_PATTERN = /\A[a-z0-9_.-]{1,64}\z/

  Classification = Data.define(:error_type, :retry_after_header, :reset_after_seconds, :resets_at, :retryable) do
    def retryable?
      retryable
    end

    def quota_exhausted?
      !retryable
    end
  end

  attr_reader :max_retries, :base_delay, :max_delay, :jitter_ratio

  def initialize(env: ENV, max_retries: nil, base_delay: nil, max_delay: nil, jitter_ratio: nil)
    @max_retries = clamp_int(
      max_retries.nil? ? env.fetch("BROKER_429_MAX_RETRIES", DEFAULT_MAX_RETRIES).to_i : max_retries.to_i,
      0,
      MAX_ALLOWED_RETRIES
    )
    @base_delay = parse_non_negative_float(
      base_delay.nil? ? env.fetch("BROKER_429_BASE_DELAY_SECONDS", DEFAULT_BASE_DELAY_SECONDS) : base_delay,
      DEFAULT_BASE_DELAY_SECONDS
    )
    @max_delay = parse_non_negative_float(
      max_delay.nil? ? env.fetch("BROKER_429_MAX_DELAY_SECONDS", DEFAULT_MAX_DELAY_SECONDS) : max_delay,
      DEFAULT_MAX_DELAY_SECONDS
    )
    @jitter_ratio = clamp_float(
      parse_non_negative_float(
        jitter_ratio.nil? ? env.fetch("BROKER_429_JITTER_RATIO", DEFAULT_JITTER_RATIO) : jitter_ratio,
        DEFAULT_JITTER_RATIO
      ),
      0.0,
      1.0
    )
  end

  def retryable?(attempt)
    attempt < @max_retries
  end

  def max_retry_budget
    @max_retries.positive? ? @max_delay * @max_retries : 0.0
  end

  def classify_429(headers:, body:, now: Time.now)
    parsed = parse_json_object(body)
    error_type = extract_error_type(parsed)
    retry_after_raw = extract_header(headers, "retry-after")
    resets_at = extract_resets_at(headers, parsed)
    reset_after_seconds = extract_reset_after_seconds(headers, parsed, retry_after_raw, resets_at, now: now)

    effective_retry_after = if retry_after_raw && !retry_after_raw.empty?
      retry_after_raw
    elsif !reset_after_seconds.nil?
      reset_after_seconds.ceil.to_s
    end

    is_non_retryable = (!error_type.nil? && NON_RETRYABLE_ERROR_TYPES.include?(error_type)) ||
      (!reset_after_seconds.nil? && reset_after_seconds > max_retry_budget)

    Classification.new(
      error_type: error_type,
      retry_after_header: effective_retry_after,
      reset_after_seconds: reset_after_seconds,
      resets_at: resets_at,
      retryable: !is_non_retryable
    )
  end

  def self.format_message(route:, classification:)
    route_label = route.to_s.strip
    route_label = "unknown" if route_label.empty?
    return "Upstream model route '#{route_label}' is rate limited. Retry later." unless classification

    reset_parts = []
    if classification.reset_after_seconds && classification.reset_after_seconds > 0
      reset_parts << "in ~#{format_duration(classification.reset_after_seconds)}"
    end
    if classification.resets_at && classification.resets_at > 0
      reset_parts << "(#{Time.at(classification.resets_at).utc.iso8601})"
    end
    reset_suffix = reset_parts.empty? ? "" : " Resets #{reset_parts.join(" ")}."

    if classification.error_type && NON_RETRYABLE_ERROR_TYPES.include?(classification.error_type)
      "Upstream model route '#{route_label}' reached its usage limit (#{classification.error_type}).#{reset_suffix}"
    elsif classification.quota_exhausted?
      "Upstream model route '#{route_label}' is rate limited with a long reset window.#{reset_suffix}"
    else
      "Upstream model route '#{route_label}' is rate limited.#{reset_suffix.empty? ? " Retry later." : reset_suffix}"
    end
  end

  def self.format_duration(seconds)
    total = seconds.ceil
    days = total / 86_400
    hours = (total % 86_400) / 3600
    minutes = (total % 3600) / 60
    secs = total % 60
    return "#{days}d #{hours}h" if days.positive?
    return "#{hours}h #{minutes}m" if hours.positive?
    return "#{minutes}m" if minutes.positive?

    "#{secs}s"
  end

  def parse_retry_after(header_value, now: Time.now)
    return nil if header_value.nil?

    raw = header_value.to_s.strip
    return nil if raw.empty?

    if /\A\d+(?:\.\d+)?\z/.match?(raw)
      return [raw.to_f, 0.0].max
    end

    target = Time.httpdate(raw)
    [target - now, 0.0].max
  rescue ArgumentError
    nil
  end

  def compute_delay(attempt:, retry_after: nil, rng: Random)
    parsed_retry_after = retry_after.is_a?(Numeric) ? [retry_after.to_f, 0.0].max : parse_retry_after(retry_after)
    if !parsed_retry_after.nil?
      return [parsed_retry_after, @max_delay].min
    end

    exp = @base_delay * (2**attempt)
    jitter = @jitter_ratio.positive? ? (rng.rand * exp * @jitter_ratio) : 0.0
    [[exp + jitter, 0.0].max, @max_delay].min
  end

  private

  def parse_json_object(body)
    return nil unless body.is_a?(String) && !body.strip.empty?

    parsed = JSON.parse(body)
    parsed.is_a?(Hash) ? parsed : nil
  rescue JSON::ParserError
    nil
  end

  def extract_error_type(parsed)
    return nil unless parsed.is_a?(Hash)

    err = parsed["error"]
    raw = case err
    when Hash
      err["type"] || err["code"]
    when String
      err
    end
    normalized = raw.to_s.strip.downcase
    return nil unless SAFE_ERROR_TYPE_PATTERN.match?(normalized)

    normalized
  end

  def extract_header(headers, name)
    return nil unless headers

    val = if headers.respond_to?(:[])
      headers[name] || headers[name.downcase]
    end
    if val.nil? && headers.respond_to?(:find)
      val = headers.find { |k, _| k.to_s.downcase == name.downcase }&.last
    end
    val = val.first if val.is_a?(Array)
    str = val.to_s.strip
    str.empty? ? nil : str
  end

  def extract_resets_at(headers, parsed)
    candidates = [
      extract_header(headers, "x-codex-primary-reset-at"),
      parsed.is_a?(Hash) && parsed["error"].is_a?(Hash) ? parsed.dig("error", "resets_at") : nil
    ]
    candidates.each do |candidate|
      int_val = parse_positive_int(candidate)
      return int_val if int_val
    end
    nil
  end

  def extract_reset_after_seconds(headers, parsed, retry_after_raw, resets_at, now:)
    from_retry_after = parse_retry_after(retry_after_raw, now: now)
    return from_retry_after unless from_retry_after.nil?

    from_codex_header = parse_non_negative_number(extract_header(headers, "x-codex-primary-reset-after-seconds"))
    return from_codex_header unless from_codex_header.nil?

    if parsed.is_a?(Hash) && parsed["error"].is_a?(Hash)
      from_body = parse_non_negative_number(parsed.dig("error", "resets_in_seconds"))
      return from_body unless from_body.nil?
    end

    return [resets_at - now.to_i, 0].max.to_f if resets_at

    nil
  end

  def parse_non_negative_number(raw)
    return nil if raw.nil?

    val = Float(raw.to_s.strip)
    return nil unless val.finite? && val >= 0.0

    val
  rescue ArgumentError, TypeError
    nil
  end

  def parse_positive_int(raw)
    return nil if raw.nil?

    val = Integer(raw.to_s.strip, 10)
    val.positive? ? val : nil
  rescue ArgumentError, TypeError
    nil
  end

  def clamp_int(value, min_v, max_v)
    return min_v if value < min_v
    return max_v if value > max_v

    value
  end

  def clamp_float(value, min_v, max_v)
    return min_v if value < min_v
    return max_v if value > max_v

    value
  end

  def parse_non_negative_float(raw, fallback)
    val = Float(raw)
    return fallback unless val.finite? && val >= 0.0

    val
  rescue ArgumentError, TypeError
    fallback
  end
end
