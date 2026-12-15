# frozen_string_literal: true

require "json"

class SessionSandboxesController < OperatorController
  MAX_BODY_BYTES = 64 * 1024
  CREATE_KEYS = %w[grants launch reason].freeze
  CONTROL_KEYS = %w[reason confirm_broker_closure].freeze

  before_action :load_placement
  before_action :load_sandbox_operation, only: %i[suspend end_sandbox wake]

  rescue_from BrokerClient::Unconfirmed do
    Rails.logger.warn("Broker did not confirm session sandbox identity operation")
    render_error("broker_unconfirmed", 502)
  end

  rescue_from HostedPlacement::Conflict do
    render_error("operation_conflict", 409)
  end

  rescue_from SessionLifecycleService::GrantEscalationError do |error|
    render json: {error: "grant_escalation_forbidden", reason: error.message}, status: :forbidden
  end

  def index
    ops = session_sandboxes.confirmed.order(:id)
    render json: {
      session_id: @placement.session_id,
      sandboxes: ops.map(&:identity_metadata)
    }
  end

  def create
    return render_error("invalid_request", 400) unless request.query_string.empty?

    body = parse_body(CREATE_KEYS, allow_empty: true)
    return render_error("invalid_request", 400) unless body

    if body.key?("grants") && !body["grants"].nil?
      unless body["grants"].is_a?(Array) && body["grants"].all? { |g| g.is_a?(String) && !g.strip.empty? }
        return render_error("invalid_request", 400)
      end
    end

    operation = SessionLifecycleService.open_additional_sandbox!(
      placement: @placement,
      broker: broker,
      configuration: configuration,
      requested_grants: body["grants"],
      launch_token: body["launch"],
      reason: body["reason"]
    )

    render json: operation.identity_metadata, status: :created
  end

  def suspend
    return render_error("invalid_request", 400) unless request.query_string.empty?

    body = parse_body(CONTROL_KEYS, allow_empty: true)
    return render_error("invalid_request", 400) unless body

    require_confirmation = body.key?("confirm_broker_closure") ? (body["confirm_broker_closure"] == true) : true
    operation = SessionLifecycleService.close_additional_sandbox!(
      placement: @placement,
      sandbox_operation: @sandbox_operation,
      broker: broker,
      action: "suspend",
      reason: body["reason"],
      require_broker_confirmation: require_confirmation
    )

    render json: operation.identity_metadata
  end

  def end_sandbox
    return render_error("invalid_request", 400) unless request.query_string.empty?

    body = parse_body(CONTROL_KEYS, allow_empty: true)
    return render_error("invalid_request", 400) unless body

    require_confirmation = body.key?("confirm_broker_closure") ? (body["confirm_broker_closure"] == true) : true
    operation = SessionLifecycleService.close_additional_sandbox!(
      placement: @placement,
      sandbox_operation: @sandbox_operation,
      broker: broker,
      action: "end",
      reason: body["reason"],
      require_broker_confirmation: require_confirmation
    )

    render json: operation.identity_metadata
  end

  def wake
    return render_error("invalid_request", 400) unless request.query_string.empty?

    body = parse_body(CONTROL_KEYS, allow_empty: true)
    return render_error("invalid_request", 400) unless body

    require_confirmation = body.key?("confirm_broker_closure") ? (body["confirm_broker_closure"] == true) : false
    replacement = SessionLifecycleService.wake_additional_sandbox!(
      placement: @placement,
      sandbox_operation: @sandbox_operation,
      broker: broker,
      reason: body["reason"].presence || "wake",
      require_broker_confirmation: require_confirmation
    )

    render json: replacement.identity_metadata, status: :created
  end

  private

  def load_placement
    @placement = confirmed_placements.where(session_id: request.path_parameters.fetch(:session_id)).order(:id).last
    render_error("unknown_session", 404) unless @placement
  end

  def load_sandbox_operation
    @sandbox_operation = session_sandboxes.confirmed.find_by(sandbox_id: request.path_parameters.fetch(:sandbox_id))
    render_error("unknown_sandbox", 404) unless @sandbox_operation
  end

  def session_sandboxes
    SandboxOperation.where(
      owner: @owner,
      broker_id: configuration.broker_id,
      session_id: @placement.session_id
    )
  end

  def parse_body(allowed_keys, allow_empty: false)
    bytes = request.body.read(MAX_BODY_BYTES + 1)
    if bytes.nil? || bytes.empty?
      return allow_empty ? {} : nil
    end
    return nil if bytes.bytesize > MAX_BODY_BYTES
    return nil unless request.media_type == "application/json"

    parsed = JSON.parse(bytes, allow_comments: false, allow_duplicate_key: false, max_nesting: 4)
    return nil unless parsed.is_a?(Hash) && (parsed.keys - allowed_keys).empty?

    parsed
  rescue JSON::ParserError
    nil
  end
end
