# frozen_string_literal: true

require "json"

class SessionStateHooksController < ActionController::API
  MAX_BODY_BYTES = 16 * 1024
  MAX_INVOCATION_ID_BYTES = 128
  MAX_REASON_BYTES = 2048
  MAX_SUMMARY_BYTES = 4096
  ALLOWED_KEYS = %w[invocation_id state reason harness summary].freeze

  before_action :authenticate_hook_or_operator

  def create
    return render_error("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?

    placement = find_placement
    return render_error("unknown_session", 404) unless placement

    body = parse_body
    return render_error("invalid_request", 400) unless body

    state = body["state"]
    return render_error("invalid_state", 422) unless SessionState::ALLOWED_STATES.include?(state)

    result = StateHookService.ingest!(
      placement: placement,
      state: state,
      invocation_id: body["invocation_id"],
      reason: body["reason"],
      harness: body["harness"],
      summary: body["summary"]
    )

    render json: {
      "session_id" => placement.session_id,
      "state" => result.fetch("state").as_api_json,
      "event" => result.fetch("event").as_api_json,
      "notification" => result.fetch("notification")
    }, status: :created
  end

  private

  def authenticate_hook_or_operator
    response.headers["Cache-Control"] = "no-store"
    auth = request.authorization.to_s

    @owner = configuration.authenticate(auth)
    return if @owner

    hook_token = ENV["DISPATCHER_STATE_HOOK_TOKEN"].to_s.strip
    if !hook_token.empty? && auth.start_with?("Bearer ")
      presented = auth.delete_prefix("Bearer ")
      if presented.bytesize == hook_token.bytesize && ActiveSupport::SecurityUtils.secure_compare(presented, hook_token)
        @owner = DispatcherConfiguration::OPERATOR_OWNER
        return
      end
    end

    response.headers["WWW-Authenticate"] = "Bearer"
    render_error("unauthorized", 401)
  end

  def find_placement
    HostedPlacement.confirmed.where(
      broker_id: configuration.broker_id,
      owner: @owner,
      session_id: request.path_parameters.fetch(:id)
    ).order(:id).last
  end

  def configuration
    Rails.application.config.x.dispatcher
  end

  def parse_body
    bytes = request.body.read(MAX_BODY_BYTES + 1)
    return nil if bytes.nil? || bytes.bytesize > MAX_BODY_BYTES

    parsed = JSON.parse(bytes, allow_comments: false, allow_duplicate_key: false, max_nesting: 4)
    return nil unless parsed.is_a?(Hash) && (parsed.keys - ALLOWED_KEYS).empty?
    return nil unless parsed["state"].is_a?(String)

    invocation_id = parsed["invocation_id"]
    if !invocation_id.nil? && !(invocation_id.is_a?(String) && !invocation_id.empty? && invocation_id.bytesize <= MAX_INVOCATION_ID_BYTES)
      return nil
    end

    reason = parsed["reason"]
    if !reason.nil? && !(reason.is_a?(String) && reason.bytesize <= MAX_REASON_BYTES)
      return nil
    end

    harness = parsed["harness"]
    if !harness.nil? && !(harness.is_a?(String) && !harness.strip.empty? && harness.bytesize <= 64)
      return nil
    end

    summary = parsed["summary"]
    if !summary.nil? && !(summary.is_a?(String) && summary.bytesize <= MAX_SUMMARY_BYTES)
      return nil
    end

    parsed
  rescue JSON::ParserError
    nil
  end

  def render_error(error, status)
    render json: {error: error}, status: status
  end
end
