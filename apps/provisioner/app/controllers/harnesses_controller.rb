require "base64"

class HarnessesController < PlacementController
  PANE_LIMIT = 64 * 1024
  PANE_MAX_OFFSET = 2**64 - 1
  PANE_AUTHORIZATION = /\ABearer [A-Za-z0-9_-]{86}\z/
  PANE_KEYS = %w[eof input offset].freeze

  skip_before_action :authenticate_broker, only: %i[pane guest_ready guest_exchange guest_exit]
  skip_before_action :load_lease, only: %i[pane guest_ready guest_exchange guest_exit]
  before_action :load_harness, except: %i[create pane guest_ready guest_exchange guest_exit]

  def create
    create_placement(HarnessLease, HarnessOperation, :harness_id) do |harness_id, claims, operation|
      dispatcher = SurfaceHarnessDispatcher.new(
        configuration: configuration,
        control_base_url: request.base_url
      )
      result = dispatcher.create(
        @compact,
        claims: claims,
        harness_id: harness_id,
        sealed_operation_credential: @sealed_operation_credential
      )
      if dispatcher.selected_surface_id
        operation.update_columns(
          surface_id: dispatcher.selected_surface_id,
          expires_at: claims["exp"] ? Time.at(claims["exp"]) : nil
        )
      end
      result
    end
  end

  def show
    forward_result(SurfaceHarnessDispatcher.new(configuration: configuration).show(@placement_operation))
  end

  def suspend
    HarnessLease.verify_suspend(@compact, configuration, @placement_id)
    forward_result(
      SurfaceHarnessDispatcher.new(configuration: configuration).suspend(
        @compact,
        operation: @placement_operation,
        sealed_operation_credential: @sealed_operation_credential
      )
    )
  end

  def pane
    response.headers["Cache-Control"] = "no-store"
    authorization = request.authorization.to_s
    unless PANE_AUTHORIZATION.match?(authorization)
      response.headers["WWW-Authenticate"] = "Bearer"
      return render_error(:unauthorized, 401)
    end
    return render_error(:unsupported_media_type, 415) unless request.media_type == "application/json"

    raw = request.body.read(PANE_LIMIT + 1)
    return render_error(:invalid_request, 400) unless raw && raw.bytesize <= PANE_LIMIT
    return render_error(:invalid_request, 400) unless valid_pane_body?(raw)

    harness_id = request.path_parameters.fetch(:id)
    if (session = RemoteHarnessSession.find_by(harness_id: harness_id))
      parsed = JSON.parse(raw)
      result = session.pane_exchange!(
        offset: parsed["offset"],
        input_b64: parsed["input"],
        eof: parsed["eof"] == true
      )
      return render json: result, status: 200
    end

    forward_result(runtime.pane(harness_id, authorization: authorization, body: raw))
  end

  def guest_ready
    session = authenticate_remote_guest!
    return unless session

    session.update!(status: "running") if session.status == "starting"
    render json: {"harness_id" => session.harness_id, "status" => session.status}, status: 200
  end

  def guest_exchange
    session = authenticate_remote_guest!
    return unless session
    return render_error(:unsupported_media_type, 415) unless request.media_type == "application/json"

    raw = request.body.read(PANE_LIMIT + 1)
    return render_error(:invalid_request, 400) unless raw && raw.bytesize <= PANE_LIMIT

    body = JSON.parse(raw, allow_comments: false, allow_duplicate_key: false, max_nesting: 2)
    return render_error(:invalid_request, 400) unless body.is_a?(Hash)

    result = session.guest_exchange!(
      output_b64: body["output"].to_s,
      eof: body["eof"] == true
    )
    render json: result, status: 200
  rescue JSON::ParserError
    render_error(:invalid_request, 400)
  end

  def guest_exit
    session = authenticate_remote_guest!
    return unless session

    raw = request.body.read(4096)
    body = raw.present? ? JSON.parse(raw) : {}
    exit_code = body.is_a?(Hash) ? body["exit_code"]&.to_i : nil
    session.update!(status: "exited", outbound_eof: true, exit_code: exit_code)
    render json: {"harness_id" => session.harness_id, "status" => "exited"}, status: 200
  rescue JSON::ParserError
    render_error(:invalid_request, 400)
  end

  private

  def authenticate_remote_guest!
    response.headers["Cache-Control"] = "no-store"
    harness_id = request.path_parameters.fetch(:id)
    session = RemoteHarnessSession.find_by(harness_id: harness_id)
    unless session&.authenticate_guest?(request.authorization)
      response.headers["WWW-Authenticate"] = "Bearer"
      render_error(:unauthorized, 401)
      return nil
    end
    session
  end

  def load_harness
    load_placement(HarnessOperation, :harness_id, :unknown_harness)
  end

  def valid_pane_body?(raw)
    body = JSON.parse(raw, allow_comments: false, allow_duplicate_key: false, max_nesting: 2)
    return false unless body.is_a?(Hash) && (body.keys - PANE_KEYS).empty? && body.key?("input") && body.key?("eof")

    offset = body["offset"]
    input = body["input"]
    eof = body["eof"]
    return false unless offset.nil? || (offset.is_a?(Integer) && offset.between?(0, PANE_MAX_OFFSET))
    return false unless [true, false].include?(eof)
    return false unless input.is_a?(String) && /\A[A-Za-z0-9_-]*\z/.match?(input)

    Base64.urlsafe_encode64(Base64.urlsafe_decode64(input), padding: false) == input
  rescue JSON::ParserError, ArgumentError
    false
  end
end
