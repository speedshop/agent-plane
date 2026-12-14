class ConnectionsController < ActionController::API
  MAX_BODY_BYTES = 32_768
  CREATE_KEYS = %w[name compartment kind service metadata secret].freeze
  OAUTH_START_KEYS = %w[compartment redirect_uri scope].freeze
  OAUTH_CALLBACK_KEYS = %w[compartment code state redirect_uri].freeze

  before_action :authenticate_dispatcher

  def index
    compartment = @settings.compartment
    if request.query_string.present?
      params_hash = Rack::Utils.parse_nested_query(request.query_string)
      return refuse("invalid_request", 400) unless (params_hash.keys - ["compartment"]).empty?
      if params_hash.key?("compartment")
        compartment = params_hash["compartment"]
        return refuse("invalid_request", 400) unless compartment.is_a?(String)
        return refuse("compartment_not_authorized", 403) unless @settings.authorized_compartment?(compartment)
      end
    end

    connections = Connection.for_compartment(compartment).order(:name)
    render json: {connections: connections.map(&:to_api_hash)}
  end

  def create
    payload = read_json
    return unless payload

    return refuse("invalid_request", 400) unless (payload.keys - CREATE_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless @settings.authorized_compartment?(compartment)

    %w[name kind service].each do |field|
      return refuse("invalid_request", 400) if payload.key?(field) && !payload[field].is_a?(String)
    end

    connection = Connection.new(
      name: payload["name"],
      compartment: compartment,
      kind: payload["kind"],
      service: payload["service"]
    )
    connection.metadata = payload["metadata"] if payload.key?("metadata")
    connection.secret = payload["secret"] if payload.key?("secret")

    if connection.save
      Rails.logger.info("connection created name=#{connection.name} compartment=#{connection.compartment} kind=#{connection.kind} service=#{connection.service}")
      render json: connection.to_api_hash, status: :created
    elsif connection.errors.of_kind?(:name, :taken)
      refuse("connection_exists", 409)
    else
      refuse("invalid_connection", 422)
    end
  rescue ActiveRecord::RecordNotUnique
    refuse("connection_exists", 409)
  end

  def revoke
    compartment = @settings.compartment
    if request.query_string.present?
      params_hash = Rack::Utils.parse_nested_query(request.query_string)
      return refuse("invalid_request", 400) unless (params_hash.keys - ["compartment"]).empty?
      compartment = params_hash["compartment"]
      return refuse("invalid_request", 400) unless compartment.is_a?(String)
      return refuse("compartment_not_authorized", 403) unless @settings.authorized_compartment?(compartment)
    end

    name = request.path_parameters.fetch(:name)
    connection = Connection.for_compartment(compartment).find_by(name: name)
    return refuse("unknown_connection", 404) unless connection

    connection.revoke!
    Rails.logger.info("connection revoked name=#{connection.name} compartment=#{connection.compartment}")
    render json: connection.to_api_hash
  end

  def oauth_start
    payload = read_json(allow_empty: true)
    return unless payload

    return refuse("invalid_request", 400) unless (payload.keys - OAUTH_START_KEYS).empty?
    if payload.key?("redirect_uri") && !payload["redirect_uri"].nil? && !payload["redirect_uri"].is_a?(String)
      return refuse("invalid_request", 400)
    end
    if payload.key?("scope") && !payload["scope"].nil? && !payload["scope"].is_a?(String) && !payload["scope"].is_a?(Array)
      return refuse("invalid_request", 400)
    end

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless @settings.authorized_compartment?(compartment)

    name = request.path_parameters.fetch(:name)
    connection = Connection.resolve!(name: name, compartment: compartment)
    result = OauthConnectionManager.start!(
      connection,
      redirect_uri: payload["redirect_uri"],
      scope: payload["scope"]
    )
    Rails.logger.info("connection oauth started name=#{connection.name} compartment=#{connection.compartment}")
    render json: {
      authorization_url: result.fetch(:authorization_url),
      state: result.fetch(:state)
    }
  rescue Connection::NotFound
    refuse("unknown_connection", 404)
  rescue OauthConnectionManager::ConfigurationError
    refuse("invalid_oauth_configuration", 422)
  rescue Connection::DecryptionError
    refuse("secret_decryption_failed", 500)
  end

  def oauth_callback
    payload = read_json
    return unless payload

    return refuse("invalid_request", 400) unless (payload.keys - OAUTH_CALLBACK_KEYS).empty?
    %w[code state].each do |field|
      return refuse("invalid_request", 400) unless payload[field].is_a?(String) && !payload[field].strip.empty?
    end
    if payload.key?("redirect_uri") && !payload["redirect_uri"].nil? && !payload["redirect_uri"].is_a?(String)
      return refuse("invalid_request", 400)
    end

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless @settings.authorized_compartment?(compartment)

    name = request.path_parameters.fetch(:name)
    connection = Connection.resolve!(name: name, compartment: compartment)
    result = OauthConnectionManager.callback!(
      connection,
      code: payload["code"],
      state: payload["state"],
      redirect_uri: payload["redirect_uri"]
    )
    Rails.logger.info("connection oauth connected name=#{connection.name} compartment=#{connection.compartment}")
    render json: connection.to_api_hash.merge(
      "oauth_status" => result.fetch(:status),
      "expires_at" => result[:expires_at]
    )
  rescue Connection::NotFound
    refuse("unknown_connection", 404)
  rescue OauthConnectionManager::InvalidState
    refuse("invalid_oauth_state", 400)
  rescue OauthConnectionManager::ConfigurationError
    refuse("invalid_oauth_configuration", 422)
  rescue OauthConnectionManager::OauthError
    refuse("oauth_exchange_failed", 502)
  rescue Connection::DecryptionError
    refuse("secret_decryption_failed", 500)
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

  def read_json(allow_empty: false)
    unless request.query_string.empty?
      refuse("invalid_request", 400)
      return nil
    end

    body = request.body.read(MAX_BODY_BYTES + 1)
    if allow_empty && (body.nil? || body.empty?)
      return {}
    end

    unless request.media_type == "application/json"
      refuse("invalid_request", 400)
      return nil
    end

    if body.nil? || body.bytesize > MAX_BODY_BYTES
      refuse("invalid_request", 400)
      return nil
    end

    data = JSON.parse(body, allow_duplicate_key: false, max_nesting: 16)
    unless data.is_a?(Hash)
      refuse("invalid_request", 400)
      return nil
    end
    data
  rescue JSON::ParserError
    refuse("invalid_request", 400)
    nil
  end

  def refuse(error, status)
    Rails.logger.info("connection request refused error=#{error}")
    render json: {error: error}, status: status
  end
end
