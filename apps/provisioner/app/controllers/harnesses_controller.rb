require "base64"

class HarnessesController < PlacementController
  PANE_LIMIT = 64 * 1024
  PANE_MAX_OFFSET = 2**64 - 1
  PANE_AUTHORIZATION = /\ABearer [A-Za-z0-9_-]{86}\z/
  PANE_KEYS = %w[eof input offset].freeze

  skip_before_action :authenticate_broker, only: :pane
  skip_before_action :load_lease, only: :pane
  before_action :load_harness, except: %i[create pane]

  def create
    create_placement(HarnessLease, HarnessOperation, :harness_id) do |harness_id|
      runtime.create_harness(@compact, harness_id: harness_id)
    end
  end

  def show
    forward_result(runtime.show_harness(@placement_id))
  end

  def suspend
    HarnessLease.verify_suspend(@compact, configuration, @placement_id)
    forward_result(runtime.suspend_harness(@compact, harness_id: @placement_id))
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
    forward_result(runtime.pane(harness_id, authorization: authorization, body: raw))
  end

  private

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
