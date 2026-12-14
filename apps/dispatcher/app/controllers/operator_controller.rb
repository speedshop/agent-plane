class OperatorController < ActionController::API
  MAX_BODY_BYTES = OperatorJws::MAX_TOKEN_BYTES + 128

  before_action :authenticate_operator

  rescue_from OperatorJws::Invalid do
    render_error("launch_not_authorized", 403)
  end

  rescue_from BrokerClient::RequestRejected do |error|
    render_error(error.message, error.status)
  end

  private

  def load_launch_token
    return render_error("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?

    bytes = request.body.read(MAX_BODY_BYTES + 1)
    return render_error("invalid_request", 400) if !bytes || bytes.bytesize > MAX_BODY_BYTES

    body = JSON.parse(bytes, allow_comments: action_name != "cancel", allow_duplicate_key: false, max_nesting: 4)
    unless body.is_a?(Hash) && body.keys == ["launch"] && body["launch"].is_a?(String)
      return render_error("invalid_request", 400)
    end

    @launch_token = body.fetch("launch")
  rescue JSON::ParserError
    render_error("invalid_request", 400)
  end

  def authenticate_operator
    response.headers["Cache-Control"] = "no-store"
    @owner = configuration.authenticate(request.authorization)
    return if @owner

    response.headers["WWW-Authenticate"] = "Bearer"
    render_error("unauthorized", 401)
  end

  def configuration
    Rails.application.config.x.dispatcher
  end

  def broker
    BrokerClient.new(configuration)
  end

  def confirmed_placements
    if configuration.catalog
      HostedPlacement.confirmed.where(
        broker_id: configuration.broker_id,
        owner: @owner,
        policy_revision: configuration.catalog.accepted_revisions
      )
    else
      HostedPlacement.confirmed.where(
        configuration.launch_bindings.except("aud").merge("broker_id" => configuration.broker_id, "owner" => @owner)
      )
    end
  end

  def render_error(error, status)
    render json: {error: error}, status: status
  end
end
