# frozen_string_literal: true

class SurfacePlacementService
  class PlacementError < StandardError; end
  class NoQualifyingSurfaceError < PlacementError; end

  class SurfaceCapacityError < PlacementError
    attr_reader :surface_id

    def initialize(surface_id, message = nil)
      @surface_id = surface_id.to_s
      super(message || "Compute surface #{@surface_id} has no capacity for this request")
    end
  end

  def initialize(registry: ComputeSurfaceRegistry.default)
    @registry = registry
  end

  def candidates(
    workload: "sandbox",
    runtime: nil,
    resources: {},
    features: [],
    os: nil,
    arch: nil,
    required_surfaces: [],
    preferred_surfaces: [],
    required_operations: [],
    required_tier: nil
  )
    matching = @registry.all.select do |surface|
      surface.matches?(
        workload: workload,
        runtime: runtime,
        resources: resources,
        features: features,
        os: os,
        arch: arch,
        required_surfaces: required_surfaces,
        required_operations: required_operations,
        required_tier: required_tier
      )
    end

    prefs = Array(preferred_surfaces).map { |s| s.to_s.strip }.reject(&:empty?)
    indexed = matching.each_with_index.to_a

    indexed.sort_by do |surface, original_index|
      pref_rank = prefs.index(surface.id) || prefs.length
      tier_rank = surface.tier == "owned" ? 0 : 1
      [pref_rank, tier_rank, original_index]
    end.map(&:first)
  end

  def place!(
    workload: "sandbox",
    runtime: nil,
    resources: {},
    features: [],
    os: nil,
    arch: nil,
    required_surfaces: [],
    preferred_surfaces: [],
    required_operations: [],
    required_tier: nil,
    &placer
  )
    ordered = candidates(
      workload: workload,
      runtime: runtime,
      resources: resources,
      features: features,
      os: os,
      arch: arch,
      required_surfaces: required_surfaces,
      preferred_surfaces: preferred_surfaces,
      required_operations: required_operations,
      required_tier: required_tier
    )

    if ordered.empty?
      raise NoQualifyingSurfaceError,
        "No compute surface satisfies requirements for #{workload} (runtime=#{runtime.inspect}, features=#{Array(features).inspect}, required_surfaces=#{Array(required_surfaces).inspect}, required_operations=#{Array(required_operations).inspect})"
    end

    tried = []
    ordered.each do |surface|
      tried << surface.id
      if block_given?
        begin
          outcome = yield surface
          return {surface: surface, tried: tried, result: outcome}
        rescue SurfaceCapacityError
          next
        end
      elsif surface.available?
        return {surface: surface, tried: tried, result: nil}
      end
    end

    raise NoQualifyingSurfaceError,
      "All qualifying compute surfaces lacked capacity for #{workload}: #{tried.join(", ")}"
  end
end
