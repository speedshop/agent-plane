require "time"

# Sidekiq-style exponential backoff with jitter for transient upstream 429
# rate limits on a chosen model route. Honors numeric and HTTP-date
# Retry-After headers when present and never spills across routes.
class RateLimitRetry
  DEFAULT_MAX_RETRIES = 4
  DEFAULT_BASE_DELAY_SECONDS = 1.0
  DEFAULT_MAX_DELAY_SECONDS = 30.0
  DEFAULT_JITTER_RATIO = 0.25
  MAX_ALLOWED_RETRIES = 10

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
