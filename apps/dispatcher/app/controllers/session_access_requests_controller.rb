# frozen_string_literal: true

require "json"
require "time"

class SessionAccessRequestsController < ActionController::API
  MAX_BODY_BYTES = 16_384
  ALLOWED_KEYS = %w[
    request_id invocation_id status approval_url capability tool_name
    expires_at decided_at reason
  ].freeze
  DECISION_ATTEMPT_KEYS = %w[decision approve assertion hardware_proof].freeze

  before_action :authenticate_broker_or_operator

  def index
    placement = find_placement
    return render_error("unknown_session", 404) unless placement

    requests = SessionAccessRequest.where(
      owner: @owner,
      broker_id: configuration.broker_id,
      session_id: placement.session_id
    ).order(:id).to_a

    render json: {
      session_id: placement.session_id,
      access_requests: requests.map(&:as_api_json)
    }
  end

  def create
    return render_error("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?

    placement = find_placement
    return render_error("unknown_session", 404) unless placement

    body = parse_body
    return if performed?
    return render_error("invalid_request", 400) unless body

    status = body["status"]
    return render_error("invalid_status", 422) unless SessionAccessRequest::STATUSES.include?(status)

    invocation_id = body["invocation_id"].presence || active_invocation_id(placement)
    record = SessionAccessRequest.find_or_initialize_by(
      broker_id: configuration.broker_id,
      request_id: body["request_id"]
    )
    record.owner = @owner
    record.session_id = placement.session_id
    record.invocation_id = invocation_id if invocation_id.present?
    record.status = status
    record.approval_url = body["approval_url"] if body.key?("approval_url")
    record.capability = body["capability"] if body.key?("capability")
    record.tool_name = body["tool_name"] if body.key?("tool_name")
    record.expires_at = parse_time(body["expires_at"]) if body.key?("expires_at")
    record.decided_at = parse_time(body["decided_at"]) || (status == "pending" ? nil : Time.current)
    record.save!

    next_state, reason = transition_for(status, body["reason"])
    extra_payload = {
      "request_id" => record.request_id,
      "access_request_status" => record.status,
      "approval_url" => record.approval_url,
      "capability" => record.capability,
      "tool_name" => record.tool_name
    }.compact

    hook_result = StateHookService.ingest!(
      placement: placement,
      state: next_state,
      invocation_id: record.invocation_id,
      reason: reason,
      extra_payload: extra_payload
    )

    render json: {
      "session_id" => placement.session_id,
      "access_request" => record.as_api_json,
      "state" => hook_result.fetch("state").as_api_json,
      "event" => hook_result.fetch("event").as_api_json
    }, status: :created
  end

  private

  def authenticate_broker_or_operator
    response.headers["Cache-Control"] = "no-store"
    auth = request.authorization.to_s

    @owner = configuration.authenticate(auth)
    return if @owner

    %w[DISPATCHER_STATE_HOOK_TOKEN DISPATCHER_BROKER_TOKEN].each do |env_key|
      secret = ENV[env_key].to_s.strip
      next if secret.empty? || !auth.start_with?("Bearer ")

      presented = auth.delete_prefix("Bearer ")
      if presented.bytesize == secret.bytesize && ActiveSupport::SecurityUtils.secure_compare(presented, secret)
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
      session_id: request.path_parameters.fetch(:session_id)
    ).order(:id).last
  end

  def active_invocation_id(placement)
    SessionInvocation.where(
      owner: @owner,
      broker_id: configuration.broker_id,
      session_id: placement.session_id,
      status: SessionInvocation::ACTIVE_STATUSES
    ).order(:id).last&.invocation_id
  end

  def transition_for(status, explicit_reason)
    case status
    when "pending"
      ["needs_approval", explicit_reason.presence || "awaiting_access_request_approval"]
    when "approved", "consumed"
      ["running", explicit_reason.presence || "access_request_approved"]
    when "denied"
      ["failed", explicit_reason.presence || "access_request_denied"]
    when "expired"
      ["failed", explicit_reason.presence || "access_request_expired"]
    end
  end

  def parse_body
    bytes = request.body.read(MAX_BODY_BYTES + 1)
    return nil if bytes.nil? || bytes.bytesize > MAX_BODY_BYTES

    parsed = JSON.parse(bytes, allow_comments: false, allow_duplicate_key: false, max_nesting: 4)
    return nil unless parsed.is_a?(Hash)

    if (parsed.keys & DECISION_ATTEMPT_KEYS).any?
      render json: {
        error: "dispatcher_cannot_decide_approvals",
        detail: "Access requests are decided only in the access broker's configured approval provider, never in the dispatcher or client UI"
      }, status: :forbidden
      return nil
    end

    return nil unless (parsed.keys - ALLOWED_KEYS).empty?
    return nil unless parsed["request_id"].is_a?(String) && !parsed["request_id"].strip.empty?
    return nil unless parsed["status"].is_a?(String)

    parsed
  rescue JSON::ParserError
    nil
  end

  def parse_time(value)
    return nil if value.nil?
    Time.iso8601(value.to_s)
  rescue ArgumentError
    nil
  end

  def configuration
    Rails.application.config.x.dispatcher
  end

  def render_error(error, status)
    render json: {error: error}, status: status
  end
end
