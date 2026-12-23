class ConnectionsController < ApplicationController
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

    existing = Connection.for_compartment(compartment).find_by(name: payload["name"])
    if existing&.revoked?
      connection = existing
      connection.assign_attributes(
        kind: payload["kind"],
        service: payload["service"],
        revoked_at: nil
      )
      connection.metadata = payload.key?("metadata") ? payload["metadata"] : nil
      connection.secret = payload.key?("secret") ? payload["secret"] : nil
    else
      connection = Connection.new(
        name: payload["name"],
        compartment: compartment,
        kind: payload["kind"],
        service: payload["service"]
      )
      connection.metadata = payload["metadata"] if payload.key?("metadata")
      connection.secret = payload["secret"] if payload.key?("secret")
    end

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
end
