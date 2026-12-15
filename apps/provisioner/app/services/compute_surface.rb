# frozen_string_literal: true

class ComputeSurface
  KINDS = %w[local nomad kubernetes elastic].freeze
  TIERS = %w[owned elastic].freeze
  WORKLOADS = %w[sandbox harness].freeze
  ID_FORMAT = /\A[a-z0-9][a-z0-9._-]{0,63}\z/

  attr_reader :id, :kind, :runtimes, :os, :arch, :features, :tier, :workloads,
    :max_cpus, :max_memory_mib, :metadata,
    :disk_high_water_percent, :sandbox_idle_suspend_seconds, :harness_idle_suspend_seconds, :archive_after_seconds

  def initialize(
    id:,
    kind:,
    runtimes: [],
    os: default_host_os,
    arch: default_host_arch,
    features: [],
    tier: nil,
    workloads: WORKLOADS,
    max_cpus: nil,
    max_memory_mib: nil,
    available: true,
    metadata: {},
    disk_high_water_percent: nil,
    sandbox_idle_suspend_seconds: nil,
    harness_idle_suspend_seconds: nil,
    archive_after_seconds: nil
  )
    @id = id.to_s.strip
    raise ArgumentError, "Invalid compute surface id: #{@id.inspect}" unless ID_FORMAT.match?(@id)

    normalized_kind = kind.to_s.strip.downcase
    normalized_kind = "local" if normalized_kind == "smolvm"
    raise ArgumentError, "Invalid compute surface kind: #{kind.inspect}" unless KINDS.include?(normalized_kind)

    @kind = normalized_kind.freeze
    @runtimes = Array(runtimes).map { |r| r.to_s.strip.downcase }.reject(&:empty?).uniq.freeze
    @os = os.to_s.strip.downcase.freeze
    @arch = arch.to_s.strip.downcase.freeze
    @features = Array(features).map { |f| f.to_s.strip.downcase }.reject(&:empty?).uniq.freeze

    resolved_tier = (tier || (@kind == "elastic" ? "elastic" : "owned")).to_s.strip.downcase
    raise ArgumentError, "Invalid compute surface tier: #{resolved_tier.inspect}" unless TIERS.include?(resolved_tier)

    @tier = resolved_tier.freeze
    @workloads = Array(workloads).map { |w| w.to_s.strip.downcase }.uniq.freeze
    raise ArgumentError, "Invalid compute surface workloads: #{@workloads.inspect}" if @workloads.empty? || (@workloads - WORKLOADS).any?

    @max_cpus = max_cpus.nil? ? nil : max_cpus.to_f
    @max_memory_mib = max_memory_mib.nil? ? nil : max_memory_mib.to_i
    @available = !!available
    @metadata = (metadata.is_a?(Hash) ? metadata.dup : {}).freeze
    @disk_high_water_percent = parse_optional_percent(disk_high_water_percent, "disk_high_water_percent")
    @sandbox_idle_suspend_seconds = parse_optional_positive_int(sandbox_idle_suspend_seconds, "sandbox_idle_suspend_seconds")
    @harness_idle_suspend_seconds = parse_optional_positive_int(harness_idle_suspend_seconds, "harness_idle_suspend_seconds")
    @archive_after_seconds = parse_optional_positive_int(archive_after_seconds, "archive_after_seconds")
    freeze
  end

  def self.from_h(hash)
    h = hash.transform_keys(&:to_s)
    lifecycle = h["lifecycle"].is_a?(Hash) ? h["lifecycle"].transform_keys(&:to_s) : {}
    new(
      id: h.fetch("id"),
      kind: h.fetch("kind"),
      runtimes: h.fetch("runtimes", []),
      os: h["os"] || host_os,
      arch: h["arch"] || host_arch,
      features: h.fetch("features", []),
      tier: h["tier"],
      workloads: h.fetch("workloads", WORKLOADS),
      max_cpus: h["max_cpus"],
      max_memory_mib: h["max_memory_mib"],
      available: h.key?("available") ? h["available"] : true,
      metadata: h.fetch("metadata", {}),
      disk_high_water_percent: h["disk_high_water_percent"] || lifecycle["disk_high_water_percent"],
      sandbox_idle_suspend_seconds: h["sandbox_idle_suspend_seconds"] || lifecycle["sandbox_idle_suspend_seconds"],
      harness_idle_suspend_seconds: h["harness_idle_suspend_seconds"] || lifecycle["harness_idle_suspend_seconds"],
      archive_after_seconds: h["archive_after_seconds"] || lifecycle["archive_after_seconds"]
    )
  end

  def self.host_os
    case RbConfig::CONFIG["host_os"]
    when /darwin/i then "darwin"
    when /linux/i then "linux"
    else RbConfig::CONFIG["host_os"].to_s.downcase
    end
  end

  def self.host_arch
    case RbConfig::CONFIG["host_cpu"]
    when /arm64|aarch64/i then "arm64"
    when /x86_64|amd64/i then "amd64"
    else RbConfig::CONFIG["host_cpu"].to_s.downcase
    end
  end

  def available?
    @available
  end

  def supports_workload?(workload)
    @workloads.include?(workload.to_s.strip.downcase)
  end

  def supports_runtime?(runtime)
    return true if runtime.nil? || runtime.to_s.strip.empty?

    @runtimes.include?(runtime.to_s.strip.downcase)
  end

  def supports_features?(required_features)
    needed = Array(required_features).map { |f| f.to_s.strip.downcase }.reject(&:empty?)
    (needed - @features).empty?
  end

  def supports_resources?(cpus: nil, memory_mib: nil)
    return false if cpus && @max_cpus && cpus.to_f > @max_cpus
    return false if memory_mib && @max_memory_mib && memory_mib.to_i > @max_memory_mib

    true
  end

  def supports_platform?(os: nil, arch: nil)
    return false if os && !os.to_s.strip.empty? && @os != os.to_s.strip.downcase
    return false if arch && !arch.to_s.strip.empty? && @arch != arch.to_s.strip.downcase

    true
  end

  def matches?(workload:, runtime: nil, resources: {}, features: [], os: nil, arch: nil, required_surfaces: [])
    req_surfaces = Array(required_surfaces).map { |s| s.to_s.strip }.reject(&:empty?)
    return false if req_surfaces.any? && !req_surfaces.include?(@id)
    return false unless supports_workload?(workload)

    if workload.to_s.strip.downcase == "sandbox"
      return false if @runtimes.empty?
      return false unless supports_runtime?(runtime)
    end

    res = resources.is_a?(Hash) ? resources.transform_keys(&:to_s) : {}
    return false unless supports_resources?(cpus: res["cpus"] || res["cpu"], memory_mib: res["memory_mib"])
    return false unless supports_features?(features)
    return false unless supports_platform?(os: os, arch: arch)

    true
  end

  def to_h
    result = {
      "id" => @id,
      "kind" => @kind,
      "runtimes" => @runtimes,
      "os" => @os,
      "arch" => @arch,
      "features" => @features,
      "tier" => @tier,
      "workloads" => @workloads,
      "max_cpus" => @max_cpus,
      "max_memory_mib" => @max_memory_mib,
      "available" => @available,
      "metadata" => @metadata
    }
    result["disk_high_water_percent"] = @disk_high_water_percent unless @disk_high_water_percent.nil?
    result["sandbox_idle_suspend_seconds"] = @sandbox_idle_suspend_seconds unless @sandbox_idle_suspend_seconds.nil?
    result["harness_idle_suspend_seconds"] = @harness_idle_suspend_seconds unless @harness_idle_suspend_seconds.nil?
    result["archive_after_seconds"] = @archive_after_seconds unless @archive_after_seconds.nil?
    result
  end

  private

  def parse_optional_positive_int(value, field)
    return nil if value.nil?

    parsed = Integer(value.to_s, 10)
    raise ArgumentError, "Invalid #{field}: must be a positive integer" unless parsed > 0

    parsed
  rescue ArgumentError, TypeError
    raise ArgumentError, "Invalid #{field}: must be a positive integer"
  end

  def parse_optional_percent(value, field)
    return nil if value.nil?

    parsed = Integer(value.to_s, 10)
    raise ArgumentError, "Invalid #{field}: must be between 1 and 100" unless parsed >= 1 && parsed <= 100

    parsed
  rescue ArgumentError, TypeError
    raise ArgumentError, "Invalid #{field}: must be between 1 and 100"
  end

  def default_host_os
    self.class.host_os
  end

  def default_host_arch
    self.class.host_arch
  end
end
