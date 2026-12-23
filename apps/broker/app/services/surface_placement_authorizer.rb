# frozen_string_literal: true

class SurfacePlacementAuthorizer
  class NoMatch < StandardError; end

  def self.authorize(settings:, compartment:, project: nil, repository: nil, template: nil, workload: "sandbox", cpus: nil, memory_mib: nil, features: [], network: nil)
    new(settings).authorize(
      compartment: compartment,
      project: project,
      repository: repository,
      template: template,
      workload: workload,
      cpus: cpus,
      memory_mib: memory_mib,
      features: features,
      network: network
    )
  end

  def self.validate_catalog!(settings, catalog)
    return unless catalog

    enrolled = EnrolledSurface.active.order(:id).group_by(&:compartment)
    authorizer = new(settings, catalog: catalog, enrolled: enrolled)
    catalog.projects.each_value do |project|
      template = catalog.templates.fetch(project.default_template)
      %w[harness sandbox].each do |workload|
        authorizer.authorize(
          compartment: project.compartment, project: project.name,
          repository: project.repositories.first, template: template, workload: workload
        )
      rescue NoMatch
        raise TemplateCatalog::InvalidCatalog, "No qualifying #{workload} surface for #{project.name} (#{template.name})"
      end
    end
  end

  def initialize(settings, catalog: settings.catalog, enrolled: nil)
    @enrolled = enrolled
    @settings = settings
    @catalog = catalog
  end

  def authorize(compartment:, project: nil, repository: nil, template: nil, workload: "sandbox", cpus: nil, memory_mib: nil, features: [], network: nil)
    sandbox_grants = template&.grants&.dig("sandbox", "granted")
    allowed_surfaces = Array(sandbox_grants&.[]("surfaces") || sandbox_grants&.[]("surface")).map(&:to_s).reject(&:empty?)
    required_tier = sandbox_grants&.[]("tier")&.to_s&.strip&.downcase
    required_tier = nil if required_tier.nil? || required_tier.empty?

    candidates = available_surfaces(compartment)
    if workload.to_s == "harness"
      candidates = candidates.select do |s|
        Array(s["optional_operations"]).include?("place_harness") || Array(s["workloads"]).include?("harness")
      end
    end
    candidates = candidates.select { |s| allowed_surfaces.include?(s["id"]) } if allowed_surfaces.any?
    candidates = candidates.select { |s| s["tier"] == required_tier } if required_tier

    req_features = Array(features).map { |f| f.to_s.strip.downcase }.reject(&:empty?)
    if req_features.any?
      candidates = candidates.select { |s| (req_features - Array(s["features"])).empty? }
    end

    ordered = rank_candidates(
      candidates: candidates,
      request: {
        "workload" => workload.to_s,
        "compartment" => compartment.to_s,
        "project" => project.to_s,
        "repository" => repository.to_s,
        "template" => template&.name.to_s,
        "cpus" => cpus,
        "memory_mib" => memory_mib,
        "features" => req_features,
        "tier" => required_tier,
        "network" => network.is_a?(Hash) ? network["mode"] : network.to_s
      }
    )

    ids = ordered.map { |s| s["id"] }.uniq
    if ids.empty? && (allowed_surfaces.any? || required_tier || req_features.any?)
      raise NoMatch, "No available surface satisfies the requested placement"
    end
    primary = ids.first || @settings.runtime_id
    include_in_lease = allowed_surfaces.any? || !required_tier.nil? || ids.any? { |id| id != @settings.runtime_id }
    {
      surfaces: ids,
      tier: required_tier,
      runtime_id: primary,
      include_in_lease: include_in_lease
    }
  end

  private

  def available_surfaces(compartment)
    list = []
    if ActiveRecord::Base.connection.data_source_exists?("enrolled_surfaces")
      surfaces = @enrolled ? @enrolled.fetch(compartment, []) : EnrolledSurface.active.for_compartment(compartment).order(:id)
      surfaces.each do |surface|
        list << {
          "id" => surface.name,
          "kind" => surface.kind,
          "tier" => surface.tier,
          "os" => surface.os,
          "arch" => surface.arch,
          "runtimes" => surface.runtimes,
          "features" => surface.features,
          "workloads" => surface.workloads,
          "optional_operations" => surface.optional_operations
        }
      end
    end

    unless list.any? { |s| s["id"] == @settings.runtime_id }
      list.unshift(DefaultComputeSurface.description(nomad: !!@settings.nomad_dispatch).merge("id" => @settings.runtime_id))
    end
    list
  end

  def rank_candidates(candidates:, request:)
    default_ordered = candidates.sort_by.with_index do |surface, idx|
      [surface["tier"] == "owned" ? 0 : 1, idx]
    end

    rules = catalog_rules
    return default_ordered if rules.empty? || default_ordered.empty?

    res = StarlarkPolicyEvaluator.rank_surfaces(
      rules: rules,
      request: request,
      surfaces: default_ordered
    )
    return default_ordered unless res.is_a?(Hash) && res["ok"] && res["surfaces"].is_a?(Array)

    by_id = default_ordered.index_by { |s| s["id"] }
    ranked = res["surfaces"].filter_map do |entry|
      id = entry.is_a?(Hash) ? entry["id"].to_s : entry.to_s
      by_id[id]
    end
    ranked.uniq { |s| s["id"] }
  end

  def catalog_rules
    catalog = @catalog
    return [] unless catalog&.respond_to?(:rules) && catalog.rules.is_a?(Array)

    catalog.rules.filter_map do |rule|
      if rule.is_a?(Hash)
        {"name" => rule["name"].to_s, "source" => rule["source"].to_s}
      elsif rule.respond_to?(:name) && rule.respond_to?(:source)
        {"name" => rule.name.to_s, "source" => rule.source.to_s}
      end
    end
  end
end
