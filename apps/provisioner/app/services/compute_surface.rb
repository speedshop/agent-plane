# frozen_string_literal: true

require "uri"

class ComputeSurface
  KINDS = %w[local nomad kubernetes elastic plugin].freeze
  TIERS = %w[owned elastic].freeze
  WORKLOADS = %w[sandbox harness].freeze
  ID_FORMAT = /\A[a-z0-9][a-z0-9._-]{0,63}\z/
  SHA256_FORMAT = /\A[0-9a-f]{64}\z/i

  DEFAULT_OPTIONAL_OPERATIONS = {
    "local" => %w[prepare_image suspend wake snapshot place_harness egress_policy preview_tunnel].freeze,
    "nomad" => %w[prepare_image suspend wake snapshot place_harness egress_policy preview_tunnel].freeze,
    "kubernetes" => %w[prepare_image snapshot place_harness egress_policy preview_tunnel].freeze,
    "elastic" => [].freeze,
    "plugin" => [].freeze
  }.freeze

  attr_reader :id, :kind, :runtimes, :os, :arch, :features, :tier, :workloads,
    :max_cpus, :max_memory_mib, :metadata, :optional_operations, :supported_operations, :plugin,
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
    operations: nil,
    optional_operations: nil,
    plugin: nil,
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
    raise ArgumentError, "Compute surface metadata must not contain raw credentials" if ComputeSurfaceContract.contains_forbidden_secret_keys?(@metadata)

    if operations.is_a?(Array)
      @supported_operations = ComputeSurfaceContract.normalize_operations(operations).freeze
      @optional_operations = (@supported_operations & ComputeSurfaceContract::OPTIONAL_OPERATIONS).freeze
    else
      default_ops = DEFAULT_OPTIONAL_OPERATIONS.fetch(@kind, []).dup
      if optional_operations.nil? && @workloads.include?("harness") && !default_ops.include?("place_harness") && @kind == "elastic" && plugin.nil?
        default_ops << "place_harness"
      end
      @optional_operations = ComputeSurfaceContract.normalize_optional_operations(
        optional_operations.nil? ? default_ops : optional_operations
      ).freeze
      @supported_operations = (ComputeSurfaceContract::MANDATORY_OPERATIONS + @optional_operations).uniq.freeze
    end
    @plugin = normalize_plugin(plugin)
    @disk_high_water_percent = parse_optional_percent(disk_high_water_percent, "disk_high_water_percent")
    @sandbox_idle_suspend_seconds = parse_optional_positive_int(sandbox_idle_suspend_seconds, "sandbox_idle_suspend_seconds")
    @harness_idle_suspend_seconds = parse_optional_positive_int(harness_idle_suspend_seconds, "harness_idle_suspend_seconds")
    @archive_after_seconds = parse_optional_positive_int(archive_after_seconds, "archive_after_seconds")
    freeze
  end

  def self.from_h(hash)
    h = hash.transform_keys(&:to_s)
    lifecycle = h["lifecycle"].is_a?(Hash) ? h["lifecycle"].transform_keys(&:to_s) : {}
    ops = h["optional_operations"]
    explicit_ops = nil
    if h["operations"].is_a?(Array)
      explicit_ops = h["operations"]
    elsif h["operations"].is_a?(Hash)
      ops = h["operations"]["optional"] || h["operations"][:optional] if ops.nil?
      if h["operations"]["all"].is_a?(Array)
        explicit_ops = h["operations"]["all"]
      end
    end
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
      operations: explicit_ops,
      optional_operations: ops,
      plugin: h["plugin"],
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
    w = workload.to_s.strip.downcase
    return false unless @workloads.include?(w)

    case w
    when "harness" then supports_operation?("place_harness")
    when "sandbox" then ComputeSurfaceContract::SANDBOX_CORE_OPERATIONS.all? { |op| supports_operation?(op) }
    else false
    end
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

  def plugin?
    !@plugin.nil? || @kind == "plugin"
  end

  def mandatory_operations
    @supported_operations & ComputeSurfaceContract::MANDATORY_OPERATIONS
  end

  def supports_operation?(operation)
    op = operation.to_s.strip.downcase
    @supported_operations.include?(op)
  end

  def supports_operations?(required_operations)
    needed = Array(required_operations).map { |op| op.to_s.strip.downcase }.reject(&:empty?)
    needed.all? { |op| supports_operation?(op) }
  end

  def matches?(workload: "sandbox", runtime: nil, resources: {}, features: [], os: nil, arch: nil, required_surfaces: [], required_operations: [], required_tier: nil)
    req_surfaces = Array(required_surfaces).map { |s| s.to_s.strip }.reject(&:empty?)
    return false if req_surfaces.any? && !req_surfaces.include?(@id)
    if required_tier && !required_tier.to_s.strip.empty?
      return false unless @tier == required_tier.to_s.strip.downcase
    end

    normalized_workload = workload.to_s.strip.downcase
    unless normalized_workload.empty?
      return false unless supports_workload?(normalized_workload)
    end

    if normalized_workload == "sandbox"
      return false if @runtimes.empty?
      return false unless supports_runtime?(runtime)
    end

    effective_ops = Array(required_operations).map { |op| op.to_s.strip.downcase }.reject(&:empty?)
    effective_ops << "place_harness" if normalized_workload == "harness" && !effective_ops.include?("place_harness")
    return false unless supports_operations?(effective_ops)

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
      "metadata" => @metadata,
      "operations" => {
        "all" => @supported_operations,
        "mandatory" => mandatory_operations,
        "optional" => @optional_operations
      }
    }
    result["plugin"] = @plugin unless @plugin.nil?
    result["disk_high_water_percent"] = @disk_high_water_percent unless @disk_high_water_percent.nil?
    result["sandbox_idle_suspend_seconds"] = @sandbox_idle_suspend_seconds unless @sandbox_idle_suspend_seconds.nil?
    result["harness_idle_suspend_seconds"] = @harness_idle_suspend_seconds unless @harness_idle_suspend_seconds.nil?
    result["archive_after_seconds"] = @archive_after_seconds unless @archive_after_seconds.nil?
    result
  end

  private

  def normalize_plugin(plugin)
    return nil if plugin.nil?

    raise ArgumentError, "plugin must be a JSON object" unless plugin.is_a?(Hash)
    raise ArgumentError, "plugin config must not contain raw credentials" if ComputeSurfaceContract.contains_forbidden_secret_keys?(plugin)

    h = plugin.transform_keys(&:to_s)
    socket = h["socket"]&.to_s&.strip
    url = h["url"]&.to_s&.strip
    command = if h["command"].is_a?(Array)
      h["command"].map(&:to_s).reject(&:empty?)
    elsif h["path"].is_a?(String) && !h["path"].strip.empty?
      [h["path"].strip]
    else
      []
    end

    transport = h["transport"]&.to_s&.strip&.downcase
    if socket && !socket.empty?
      raise ArgumentError, "plugin socket must be an absolute path" unless socket.start_with?("/")

      return {
        "protocol" => (h["protocol"] || "jsonrpc-2.0").to_s,
        "transport" => "unix",
        "socket" => socket
      }.freeze
    end

    if url && !url.empty?
      uri = URI.parse(url)
      unless %w[http https].include?(uri.scheme) && uri.host.present?
        raise ArgumentError, "plugin url must be a valid http or https URL"
      end

      return {
        "protocol" => (h["protocol"] || "jsonrpc-2.0").to_s,
        "transport" => "http",
        "url" => url
      }.freeze
    end

    raise ArgumentError, "plugin must specify a socket, url, or non-empty command" if command.empty?

    sha256 = h["sha256"]&.to_s&.strip
    if sha256 && !sha256.empty? && !SHA256_FORMAT.match?(sha256)
      raise ArgumentError, "plugin sha256 must be a 64-character hex digest"
    end

    normalized = {
      "protocol" => (h["protocol"] || "jsonrpc-2.0").to_s,
      "transport" => transport.presence || "stdio",
      "command" => command.freeze
    }
    normalized["sha256"] = sha256.downcase if sha256 && !sha256.empty?
    normalized.freeze
  rescue URI::InvalidURIError
    raise ArgumentError, "plugin url must be a valid http or https URL"
  end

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
