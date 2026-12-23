# frozen_string_literal: true

module SandboxGrant
  CPU_RANGE = 1..64
  MEMORY_RANGE = 256..131_072
  LEGACY_CPUS = 1..4
  LEGACY_MEMORY = 256..4096
  DEFAULT_CONCURRENCY = 4
  WORKSPACE_PERMISSIONS = %w[workspace:read workspace:write exec].freeze
  UNITS = {
    "b" => 1, "kib" => 1024, "mib" => 1024**2, "gib" => 1024**3, "tib" => 1024**4,
    "kb" => 1000, "mb" => 1000**2, "gb" => 1000**3, "tb" => 1000**4,
    "m" => 1024**2, "g" => 1024**3
  }.freeze

  def self.bytes(value)
    return value * 1024**2 if value.is_a?(Integer) && value >= 0
    return unless value.is_a?(String)

    match = /\A(\d+(?:\.\d+)?)\s*([a-z]+)\z/i.match(value.strip)
    unit = match && UNITS[match[2].downcase]
    (match[1].to_r * unit).to_i if unit
  end

  def self.memory_mib(value)
    bytes(value)&.div(1024**2)
  end

  def self.permissions(grants)
    granted = grants.dig("sandbox", "granted")
    explicit = granted.is_a?(Hash) ? granted["permissions"] : granted
    return WORKSPACE_PERMISSIONS if explicit.nil?

    Array(explicit).select { |item| item.is_a?(String) }.uniq
  end

  def self.limits(settings, *sources)
    sources = sources.select { |grant| grant.is_a?(Hash) }
    cpus = [settings.max_cpus]
    memory = [settings.max_memory_mib]
    concurrency = []
    features = []
    sources.each do |grant|
      %w[cpu cpus max_cpus].each { |key| cpus << limit(grant[key]) if grant.key?(key) }
      %w[memory memory_mib max_memory_mib].each do |key|
        memory << (memory_mib(grant[key]) || 0) if grant.key?(key)
      end
      concurrency << limit(grant["max_concurrent"]) if grant.key?("max_concurrent")
      %w[features allowed_features].each do |key|
        features << Array(grant[key]).grep(String).uniq if grant.key?(key)
      end
    end
    {
      "max_cpus" => cpus.min,
      "max_memory_mib" => memory.min,
      "max_concurrent" => concurrency.min || DEFAULT_CONCURRENCY,
      "allowed_features" => features.reduce(:&) || []
    }
  end

  def self.limit(value)
    return value if value.is_a?(Integer)
    return value.to_i if value.is_a?(String) && /\A\d+\z/.match?(value)
    0
  end
  private_class_method :limit
end
