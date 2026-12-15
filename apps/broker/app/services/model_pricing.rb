require "bigdecimal"

class ModelPricing
  # Rates are in microdollars per 1,000,000 tokens (i.e., $1.00/1M = 1_000_000).
  DEFAULT_FALLBACK = {
    input_per_million_usd_micros: 3_000_000,
    output_per_million_usd_micros: 15_000_000,
    cache_read_per_million_usd_micros: 300_000
  }.freeze

  DEFAULT_PATTERNS = [
    [/claude-opus/i, {input_per_million_usd_micros: 15_000_000, output_per_million_usd_micros: 75_000_000, cache_read_per_million_usd_micros: 1_500_000}],
    [/claude-sonnet/i, {input_per_million_usd_micros: 3_000_000, output_per_million_usd_micros: 15_000_000, cache_read_per_million_usd_micros: 300_000}],
    [/claude-haiku/i, {input_per_million_usd_micros: 800_000, output_per_million_usd_micros: 4_000_000, cache_read_per_million_usd_micros: 80_000}],
    [/gpt-5/i, {input_per_million_usd_micros: 2_500_000, output_per_million_usd_micros: 10_000_000, cache_read_per_million_usd_micros: 250_000}],
    [/gpt-4o-mini/i, {input_per_million_usd_micros: 150_000, output_per_million_usd_micros: 600_000, cache_read_per_million_usd_micros: 75_000}],
    [/gpt-4o/i, {input_per_million_usd_micros: 2_500_000, output_per_million_usd_micros: 10_000_000, cache_read_per_million_usd_micros: 1_250_000}],
    [/gemini-2\.5-pro/i, {input_per_million_usd_micros: 1_250_000, output_per_million_usd_micros: 10_000_000, cache_read_per_million_usd_micros: 312_500}],
    [/gemini-2\.5-flash/i, {input_per_million_usd_micros: 150_000, output_per_million_usd_micros: 600_000, cache_read_per_million_usd_micros: 37_500}]
  ].freeze

  def self.cost_usd_micros(model_id:, input_tokens:, output_tokens:, cache_read_tokens: 0, settings: nil)
    in_tok = [input_tokens.to_i, 0].max
    out_tok = [output_tokens.to_i, 0].max
    cache_tok = [cache_read_tokens.to_i, 0].max
    return 0 if in_tok.zero? && out_tok.zero? && cache_tok.zero?

    rates = rates_for(model_id: model_id, settings: settings)
    total_micros = (
      BigDecimal(in_tok) * BigDecimal(rates.fetch(:input_per_million_usd_micros)) +
      BigDecimal(out_tok) * BigDecimal(rates.fetch(:output_per_million_usd_micros)) +
      BigDecimal(cache_tok) * BigDecimal(rates.fetch(:cache_read_per_million_usd_micros))
    ) / BigDecimal(1_000_000)

    return 0 if total_micros <= 0

    total_micros.ceil.to_i
  end

  def self.rates_for(model_id:, settings: nil)
    if settings&.model_pricing.is_a?(Hash)
      override = settings.model_pricing[model_id] || settings.model_pricing["default"]
      return normalize_rates(override) if override
    end

    if settings&.catalog
      entry = settings.catalog.models.find { |m| m["id"] == model_id }
      if entry && entry["pricing"].is_a?(Hash)
        return normalize_rates(entry["pricing"])
      end
    end

    matched = DEFAULT_PATTERNS.find { |pattern, _| model_id.to_s.match?(pattern) }
    matched ? matched.last : DEFAULT_FALLBACK
  end

  def self.normalize_rates(raw)
    input = extract_micros_rate(raw, "input_per_million_usd_micros", "input_per_1m_usd") ||
      DEFAULT_FALLBACK[:input_per_million_usd_micros]
    output = extract_micros_rate(raw, "output_per_million_usd_micros", "output_per_1m_usd") ||
      DEFAULT_FALLBACK[:output_per_million_usd_micros]
    cache_read = extract_micros_rate(raw, "cache_read_per_million_usd_micros", "cache_read_per_1m_usd") ||
      (input / 10)

    {
      input_per_million_usd_micros: input,
      output_per_million_usd_micros: output,
      cache_read_per_million_usd_micros: cache_read
    }
  end

  def self.extract_micros_rate(raw, micros_key, usd_key)
    if raw.key?(micros_key) || raw.key?(micros_key.to_sym)
      val = raw.key?(micros_key) ? raw[micros_key] : raw[micros_key.to_sym]
      return Integer(val, 10) if val.is_a?(Integer) && val >= 0
    end
    if raw.key?(usd_key) || raw.key?(usd_key.to_sym)
      val = raw.key?(usd_key) ? raw[usd_key] : raw[usd_key.to_sym]
      if val.is_a?(Numeric) || (val.is_a?(String) && /\A\d+(?:\.\d+)?\z/.match?(val.strip))
        return (BigDecimal(val.to_s) * 1_000_000).round.to_i
      end
    end
    nil
  end
  private_class_method :extract_micros_rate
end
