class HarnessModelSelection
  MAX_PROFILE_BYTES = 32 * 1024

  def self.resolve(settings, catalog, resolved, claims, inputs)
    selected = claims.fetch("model_id")
    if catalog.models.empty? && !inputs.key?(:discovered_models)
      live = ModelDiscovery.new(settings).discover(compartment: resolved.compartment)
      inputs = {active_routes: live["routes"], discovered_models: live["models"]} if live["models"].any?
    end
    options = inputs.merge(resolved:, harness: claims.fetch("harness"), models_dev: ModelsDevCatalog.default)
    validation = if catalog.models.empty? && Array(inputs[:discovered_models]).none? { |m| m["id"] == selected }
      options.except(:discovered_models)
    else
      options
    end
    selection = catalog.validate_model_selection(
      **validation, model_id: selected, thinking_level: claims["thinking_level"]
    )
    result = selection.slice("thinking_level")
    return result unless claims["harness"] == "pi"

    models = catalog.discover_models(**options).fetch("models")
    route = selection["route"]
    primary = models.find { |m| m["id"] == selected && m["route"] == route } ||
      {"id" => selected, "route" => route}
    entries = (Array(inputs[:discovered_models]) + catalog.models).index_by { |m| m.values_at("id", "route") }
    profiles = {}
    remaining = MAX_PROFILE_BYTES
    [primary, *models].each do |model|
      id = model["id"]
      next unless id.is_a?(String) && HarnessLaunch::MODEL_ID.match?(id) && !profiles.key?(id)

      entry = entries.fetch([id, model["route"]], {})
      profile = describe(settings, catalog, inputs, model, entry)
      remaining -= JSON.generate(id => profile).bytesize
      break if remaining.negative?

      profiles[id] = profile
    end
    result.merge("profiles" => profiles)
  end

  def self.describe(settings, catalog, inputs, model, entry)
    route_name = model["route"]
    active = inputs[:active_routes]
    route = active.is_a?(Hash) ? active[route_name] : Array(active).find { |r| r["name"] == route_name }
    route ||= catalog.routes[route_name] || {}
    provider = model["provider"] || route["provider"] || route["inference_provider"]
    data = (ModelsDevCatalog.default.lookup(provider:, model_id: model["id"]) || {}).merge(model).merge(entry)
    profile = {}
    if provider.present?
      profile["api"] = ModelRouteResolver::ANTHROPIC_API_KEY_PROVIDERS.include?(provider) ? "anthropic" : "openai"
    end
    profile["reasoning"] = data["reasoning"] if [true, false].include?(data["reasoning"])
    if data["modalities"].is_a?(Hash) && data["modalities"]["input"].is_a?(Array)
      profile["input"] = %w[text image] & data["modalities"]["input"]
    end
    if data["limit"].is_a?(Hash)
      profile.merge!(data["limit"].slice("context", "output").select { |_, n| n.is_a?(Integer) && n.positive? })
    end
    cost = data["cost"].is_a?(Hash) ? data["cost"].slice("input", "output", "cache_read", "cache_write") : {}
    pricing = ModelPricing.new(model_id: model["id"], settings:, route_pricing: entry["pricing"].is_a?(Hash) ? entry["pricing"] : nil)
    profile["cost"] = cost.select { |_, n| n.is_a?(Numeric) && n.finite? && n >= 0 }.merge(pricing.configured_cost)
    profile
  end
end
