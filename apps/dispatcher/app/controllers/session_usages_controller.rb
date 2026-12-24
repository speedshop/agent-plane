require "json"

class SessionUsagesController < SessionResourcesController
  MAX_BODY_BYTES = 4 * 1024

  skip_before_action :authenticate_operator, only: :create
  before_action :authenticate_operator_or_broker, only: :create

  def create
    owner = resolve_session_owner
    return render_error("unknown_session", 404) unless owner
    return render_error("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?

    deltas = parse_body
    return render_error("invalid_request", 400) unless deltas

    record = SessionUsage.record_delta!(
      owner: owner,
      broker_id: configuration.broker_id,
      session_id: session_id,
      deltas: deltas
    )
    render json: record.as_api_json
  end

  def show
    return render_error("invalid_request", 400) unless request.query_string.empty?

    record = SessionUsage.find_by(owner: @owner, broker_id: configuration.broker_id, session_id: session_id)
    return render_error("unknown_session", 404) unless session_readable?(session_id, has_records: !record.nil?)

    render json: record ? record.as_api_json : SessionUsage.empty_json(session_id)
  end

  def calls
    query_keys = request.query_parameters.keys
    return render_error("invalid_request", 400) unless (query_keys - ["after_number"]).empty?

    after_number = 0
    if request.query_parameters.key?("after_number")
      raw_after = request.query_parameters["after_number"].to_s
      return render_error("invalid_request", 400) unless /\A\d{1,9}\z/.match?(raw_after)
      after_number = raw_after.to_i
    end

    record = SessionUsage.find_by(owner: @owner, broker_id: configuration.broker_id, session_id: session_id)
    return render_error("unknown_session", 404) unless session_readable?(session_id, has_records: !record.nil?)

    result = broker.session_inference_calls(session_id: session_id, after_number: after_number)
    render json: result || {"session_id" => session_id, "calls" => []}
  rescue BrokerClient::Unconfirmed
    render_error("broker_unavailable", 502)
  end

  private

  def authenticate_operator_or_broker
    response.headers["Cache-Control"] = "no-store"
    @owner = configuration.authenticate(request.authorization)
    return if @owner

    if configuration.authenticate_broker(request.authorization)
      @broker_authenticated = true
      return
    end

    response.headers["WWW-Authenticate"] = "Bearer"
    render_error("unauthorized", 401)
  end

  def resolve_session_owner
    if @owner
      return @owner if session_exists?
      return nil
    end

    if @broker_authenticated
      placement = HostedPlacement.confirmed.where(broker_id: configuration.broker_id, session_id: session_id).order(:id).last
      return placement&.owner
    end

    nil
  end

  def parse_body
    bytes = request.body.read(MAX_BODY_BYTES + 1)
    return nil if bytes.nil? || bytes.bytesize > MAX_BODY_BYTES

    parsed = JSON.parse(bytes, allow_comments: false, allow_duplicate_key: false, max_nesting: 4)
    return nil unless parsed.is_a?(Hash) && !parsed.empty?
    return nil unless (parsed.keys - SessionUsage::COUNTERS).empty?
    return nil unless parsed.values.all? { |value| value.is_a?(Integer) && value >= 0 }

    parsed
  rescue JSON::ParserError
    nil
  end
end
