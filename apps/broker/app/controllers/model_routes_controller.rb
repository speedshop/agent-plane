class ModelRoutesController < ApplicationController
  MAX_BODY_BYTES = 32_768
  CREATE_KEYS = %w[name compartment provider billing priority inference_policies allowed_harnesses secret].freeze

  before_action :authenticate_dispatcher

  def index
    if request.query_string.present?
      params_hash = Rack::Utils.parse_nested_query(request.query_string)
      return refuse("invalid_request", 400) unless (params_hash.keys - ["compartment"]).empty?
      if params_hash.key?("compartment")
        compartment = params_hash["compartment"]
        return refuse("invalid_request", 400) unless compartment.is_a?(String)
        return refuse("compartment_not_authorized", 403) unless compartment == @settings.compartment
      end
    end

    routes = ModelDiscovery.new(@settings).list_active_routes(compartment: @settings.compartment)
    render json: {routes: routes}
  end

  def create
    payload = read_json
    return unless payload

    return refuse("invalid_request", 400) unless (payload.keys - CREATE_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless compartment == @settings.compartment

    %w[name provider billing].each do |field|
      return refuse("invalid_request", 400) if payload.key?(field) && !payload[field].is_a?(String)
    end

    if payload.key?("priority") && !payload["priority"].is_a?(Integer)
      return refuse("invalid_request", 400)
    end

    route = ModelRoute.new(
      name: payload["name"],
      compartment: compartment,
      provider: payload["provider"],
      billing: payload["billing"],
      priority: payload.key?("priority") ? payload["priority"] : 100
    )
    route.inference_policies = payload["inference_policies"] if payload.key?("inference_policies")
    route.allowed_harnesses = payload["allowed_harnesses"] if payload.key?("allowed_harnesses")
    route.secret = payload["secret"] if payload.key?("secret")

    if route.save
      @settings.model_discovery_cache.clear!
      Rails.logger.info("model route created name=#{route.name} compartment=#{route.compartment} provider=#{route.provider} billing=#{route.billing} priority=#{route.priority}")
      render json: route.to_api_hash, status: :created
    elsif route.errors.of_kind?(:name, :taken)
      refuse("route_exists", 409)
    else
      refuse("invalid_route", 422)
    end
  rescue ActiveRecord::RecordNotUnique
    refuse("route_exists", 409)
  end

  def revoke
    return refuse("invalid_request", 400) unless request.query_string.empty?

    name = request.path_parameters.fetch(:name)
    route = ModelRoute.for_compartment(@settings.compartment).find_by(name: name)
    return refuse("unknown_route", 404) unless route

    route.revoke!
    @settings.model_discovery_cache.clear!
    Rails.logger.info("model route revoked name=#{route.name} compartment=#{route.compartment}")
    render json: route.to_api_hash
  end
end
