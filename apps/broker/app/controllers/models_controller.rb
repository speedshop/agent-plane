class ModelsController < ActionController::API
  before_action :authenticate_dispatcher

  def discover
    compartment = nil
    if request.query_string.present?
      params_hash = Rack::Utils.parse_nested_query(request.query_string)
      return refuse("invalid_request", 400) unless params_hash.is_a?(Hash) && (params_hash.keys - ["compartment"]).empty?

      if params_hash.key?("compartment")
        compartment = params_hash["compartment"]
        return refuse("invalid_request", 400) unless compartment.is_a?(String) && !compartment.strip.empty?
        return refuse("compartment_not_authorized", 403) unless @settings.authorized_compartment?(compartment)
      end
    end

    render json: ModelDiscovery.new(@settings).discover(compartment: compartment)
  end

  private

  def authenticate_dispatcher
    response.headers["Cache-Control"] = "no-store"
    @settings = BrokerSettings.current
    candidate = /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
    return if candidate && ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def refuse(error, status)
    Rails.logger.info("model discovery request refused error=#{error}")
    render json: {error: error}, status: status
  end
end
