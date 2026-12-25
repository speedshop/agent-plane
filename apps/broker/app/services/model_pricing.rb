require "bigdecimal"

class ModelPricing
  DEFAULT_FALLBACK = {
    input_per_million_usd_micros: 3_000_000,
    output_per_million_usd_micros: 15_000_000,
    cache_read_per_million_usd_micros: 300_000,
    cache_write_per_million_usd_micros: 3_750_000
  }.freeze

  DEFAULT_PATTERNS = [
    [/gpt-6\.[23]-astra/i, {input_per_million_usd_micros: 8_000_000, output_per_million_usd_micros: 40_000_000, cache_read_per_million_usd_micros: 400_000, cache_write_per_million_usd_micros: 10_000_000, long_context_threshold: 272_000, long_context_multiplier: 2}],
    [/gpt-6\.1-sol/i, {input_per_million_usd_micros: 2_000_000, output_per_million_usd_micros: 10_000_000, cache_read_per_million_usd_micros: 100_000, cache_write_per_million_usd_micros: 2_500_000, long_context_threshold: 272_000, long_context_multiplier: 2}],
    [/gpt-6-astra/i, {input_per_million_usd_micros: 10_000_000, output_per_million_usd_micros: 50_000_000, cache_read_per_million_usd_micros: 1_000_000, cache_write_per_million_usd_micros: 12_500_000, long_context_threshold: 272_000, long_context_multiplier: 2}],
    [/claude-opus-5/i, {input_per_million_usd_micros: 4_000_000, output_per_million_usd_micros: 20_000_000, cache_read_per_million_usd_micros: 200_000, cache_write_per_million_usd_micros: 5_000_000}],
    [/claude-opus-4-[67]/i, {input_per_million_usd_micros: 5_000_000, output_per_million_usd_micros: 25_000_000, cache_read_per_million_usd_micros: 500_000, cache_write_per_million_usd_micros: 6_250_000}],
    [/claude-opus/i, {input_per_million_usd_micros: 15_000_000, output_per_million_usd_micros: 75_000_000, cache_read_per_million_usd_micros: 1_500_000, cache_write_per_million_usd_micros: 18_750_000}],
    [/claude-sonnet-5/i, {input_per_million_usd_micros: 2_000_000, output_per_million_usd_micros: 10_000_000, cache_read_per_million_usd_micros: 100_000, cache_write_per_million_usd_micros: 2_500_000}],
    [/claude-sonnet/i, {input_per_million_usd_micros: 3_000_000, output_per_million_usd_micros: 15_000_000, cache_read_per_million_usd_micros: 300_000, cache_write_per_million_usd_micros: 3_750_000}],
    [/claude-haiku-5/i, {input_per_million_usd_micros: 100_000, output_per_million_usd_micros: 500_000, cache_read_per_million_usd_micros: 10_000, cache_write_per_million_usd_micros: 125_000}],
    [/claude-haiku-4-5/i, {input_per_million_usd_micros: 1_000_000, output_per_million_usd_micros: 5_000_000, cache_read_per_million_usd_micros: 100_000, cache_write_per_million_usd_micros: 1_250_000}],
    [/claude-haiku/i, {input_per_million_usd_micros: 800_000, output_per_million_usd_micros: 4_000_000, cache_read_per_million_usd_micros: 80_000, cache_write_per_million_usd_micros: 1_000_000}],
    [/gpt-5/i, {input_per_million_usd_micros: 2_500_000, output_per_million_usd_micros: 10_000_000, cache_read_per_million_usd_micros: 250_000, cache_write_per_million_usd_micros: 2_500_000}],
    [/gpt-4o-mini/i, {input_per_million_usd_micros: 150_000, output_per_million_usd_micros: 600_000, cache_read_per_million_usd_micros: 75_000, cache_write_per_million_usd_micros: 150_000}],
    [/gpt-4o/i, {input_per_million_usd_micros: 2_500_000, output_per_million_usd_micros: 10_000_000, cache_read_per_million_usd_micros: 1_250_000, cache_write_per_million_usd_micros: 2_500_000}],
    [/gemini-2\.5-pro/i, {input_per_million_usd_micros: 1_250_000, output_per_million_usd_micros: 10_000_000, cache_read_per_million_usd_micros: 312_500, cache_write_per_million_usd_micros: 1_250_000}],
    [/gemini-2\.5-flash/i, {input_per_million_usd_micros: 150_000, output_per_million_usd_micros: 600_000, cache_read_per_million_usd_micros: 37_500, cache_write_per_million_usd_micros: 150_000}]
  ].freeze

  attr_reader :source

  def initialize(model_id:, settings:, route_pricing:)
    override = settings.model_pricing[model_id] || settings.model_pricing["default"]
    raw = override || route_pricing
    if raw
      @source = override ? "operator" : "catalog"
      @rates = normalize_rates(raw)
    else
      matched = DEFAULT_PATTERNS.find { |pattern, _| model_id.to_s.match?(pattern) }
      @source = matched ? "family_estimate" : "default_estimate"
      @rates = matched ? matched.last : DEFAULT_FALLBACK
    end
  end

  def configured_cost
    @configured_cost || {}
  end

  def cost_usd_micros(input_tokens:, output_tokens:, cache_read_tokens: 0, cache_creation_tokens: 0, input_includes_cache_read: false)
    in_tok = [input_tokens.to_i, 0].max
    out_tok = [output_tokens.to_i, 0].max
    cache_tok = [cache_read_tokens.to_i, 0].max
    cache_write_tok = [cache_creation_tokens.to_i, 0].max
    return 0 if in_tok.zero? && out_tok.zero? && cache_tok.zero? && cache_write_tok.zero?

    uncached_in_tok = input_includes_cache_read ? [in_tok - cache_tok, 0].max : in_tok
    cache_write_rate = @rates.fetch(:cache_write_per_million_usd_micros, @rates.fetch(:input_per_million_usd_micros))
    total_micros = (
      BigDecimal(uncached_in_tok) * BigDecimal(@rates.fetch(:input_per_million_usd_micros)) +
      BigDecimal(out_tok) * BigDecimal(@rates.fetch(:output_per_million_usd_micros)) +
      BigDecimal(cache_tok) * BigDecimal(@rates.fetch(:cache_read_per_million_usd_micros)) +
      BigDecimal(cache_write_tok) * BigDecimal(cache_write_rate)
    ) / BigDecimal(1_000_000)

    threshold = @rates[:long_context_threshold]
    if threshold && (uncached_in_tok + cache_tok + cache_write_tok) > threshold
      total_micros *= BigDecimal(@rates.fetch(:long_context_multiplier, 2))
    end

    return 0 if total_micros <= 0

    total_micros.ceil.to_i
  end

  private

  def normalize_rates(raw)
    input = extract_micros_rate(raw, "input_per_million_usd_micros", "input_per_1m_usd")
    output = extract_micros_rate(raw, "output_per_million_usd_micros", "output_per_1m_usd")
    cache_read = extract_micros_rate(raw, "cache_read_per_million_usd_micros", "cache_read_per_1m_usd")
    cache_write = extract_micros_rate(raw, "cache_write_per_million_usd_micros", "cache_write_per_1m_usd")
    @configured_cost = {"input" => input, "output" => output, "cache_read" => cache_read, "cache_write" => cache_write}.compact
      .transform_values { |micros| micros / 1_000_000.0 }
    @source += "_partial_estimate" unless input && output && cache_read
    input ||= DEFAULT_FALLBACK[:input_per_million_usd_micros]
    output ||= DEFAULT_FALLBACK[:output_per_million_usd_micros]
    cache_read ||= input / 10
    cache_write ||= (input * 5) / 4

    {
      input_per_million_usd_micros: input,
      output_per_million_usd_micros: output,
      cache_read_per_million_usd_micros: cache_read,
      cache_write_per_million_usd_micros: cache_write
    }
  end

  def extract_micros_rate(raw, micros_key, usd_key)
    if raw.key?(micros_key) || raw.key?(micros_key.to_sym)
      val = raw.key?(micros_key) ? raw[micros_key] : raw[micros_key.to_sym]
      return val if val.is_a?(Integer) && val >= 0
    end
    if raw.key?(usd_key) || raw.key?(usd_key.to_sym)
      val = raw.key?(usd_key) ? raw[usd_key] : raw[usd_key.to_sym]
      if val.is_a?(Numeric) || (val.is_a?(String) && /\A\d+(?:\.\d+)?\z/.match?(val.strip))
        return (BigDecimal(val.to_s) * 1_000_000).round.to_i
      end
    end
    nil
  end
end
