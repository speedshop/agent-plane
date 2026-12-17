class InferenceController < ActionController::API
  RESOLVE_KEYS = %w[harness model_id inference_policy compartment exclude_routes harness_id session_id template allowed_routes].freeze

  before_action :authenticate_gateway, except: :resolve
  before_action :authenticate_gateway_or_dispatcher, only: :resolve

  rescue_from InferenceCall::Forbidden do
    lease = @harness ? HarnessLease.find_by(harness_id: @harness) : nil
    Rails.logger.warn(
      "inference refused harness_id=#{@harness || "unknown"} requested_model=#{@requested_model || "unknown"} " \
      "lease_model=#{lease&.model_id || "none"} lease_status=#{lease&.status || "none"} error=inference_not_authorized"
    )
    refuse("inference_not_authorized", 403)
  end

  rescue_from InferenceCall::Exhausted do |error|
    Rails.logger.warn("inference refused harness_id=#{@harness || "unknown"} error=session_budget_exhausted reason=#{error.reason}")
    AuditLog.record!(
      event_type: "refusal",
      session_id: resolved_audit_session_id,
      actor: "gateway",
      capability: "inference",
      action: action_name,
      outcome: "refused",
      details: {error: "session_budget_exhausted", reason: error.reason, harness_id: @harness}
    )
    payload = {error: "session_budget_exhausted", reason: error.reason}
    payload[:usage] = error.usage if error.usage
    payload[:limits] = error.limits if error.limits
    render json: payload, status: 429
  end

  rescue_from ModelRouteResolver::InvalidRequest do
    refuse("invalid_request", 400)
  end

  rescue_from ModelRouteResolver::RouteNotAllowed do
    refuse("route_not_allowed", 403)
  end

  rescue_from ModelRouteResolver::RoutesExhausted do
    refuse("routes_exhausted", 429)
  end

  rescue_from JSON::ParserError do
    refuse("invalid_request", 400)
  end

  def exchange
    data = read_json(4096)
    @harness = data["harness_id"] if data["harness_id"].is_a?(String) && LaunchAuthorization::OPERATION_ID.match?(data["harness_id"])
    @requested_model = data["model"] if data["model"].is_a?(String)
    result = InferenceCall.exchange!(@settings, data)
    AuditLog.record!(
      event_type: "request",
      session_id: resolved_audit_session_id,
      actor: "gateway",
      capability: "inference",
      action: "exchange",
      outcome: "allowed",
      details: {harness_id: @harness}
    )
    render json: result
  end

  def resolve
    data = read_json(16_384)
    return refuse("invalid_request", 400) unless (data.keys - RESOLVE_KEYS).empty?

    @harness = data["harness_id"] if data["harness_id"].is_a?(String) && LaunchAuthorization::OPERATION_ID.match?(data["harness_id"])
    @audit_session_id = data["session_id"] if data["session_id"].is_a?(String)
    resolved = ModelRouteResolver.new(@settings).resolve!(
      harness: data["harness"],
      model_id: data["model_id"],
      inference_policy: data["inference_policy"],
      compartment: data["compartment"],
      exclude_routes: data["exclude_routes"],
      harness_id: data["harness_id"],
      session_id: data["session_id"],
      template: data["template"],
      allowed_routes: data["allowed_routes"]
    )
    AuditLog.record!(
      event_type: "decision",
      session_id: resolved_audit_session_id,
      actor: "gateway",
      capability: "inference",
      action: "resolve",
      outcome: "allowed",
      details: {
        harness: data["harness"],
        model_id: data["model_id"],
        route: resolved["route_name"],
        compartment: data["compartment"]
      }
    )
    render json: resolved
  end

  def chat
    forward("chat/completions")
  end

  def messages
    forward("messages")
  end

  def responses
    forward("responses")
  end

  private

  def authenticate_gateway
    response.headers["Cache-Control"] = "no-store"
    @settings = BrokerSettings.current
    candidate = /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
    return if candidate && @settings.gateway_token && ActiveSupport::SecurityUtils.secure_compare(candidate, @settings.gateway_token)

    refuse("unauthorized", 401)
  end

  def authenticate_gateway_or_dispatcher
    response.headers["Cache-Control"] = "no-store"
    @settings = BrokerSettings.current
    candidate = /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
    if candidate
      return if @settings.gateway_token && ActiveSupport::SecurityUtils.secure_compare(candidate, @settings.gateway_token)
      return if @settings.dispatcher_token && ActiveSupport::SecurityUtils.secure_compare(candidate, @settings.dispatcher_token)
    end

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def read_json(limit)
    raise JSON::ParserError unless request.media_type == "application/json" && request.query_string.empty?
    bytes = request.body.read(limit + 1)
    raise JSON::ParserError if !bytes || bytes.bytesize > limit
    data = JSON.parse(bytes, allow_duplicate_key: false, max_nesting: 64)
    raise JSON::ParserError unless data.is_a?(Hash)
    data
  end

  def forward(route)
    data = read_json(8 * 1024 * 1024)
    valid_body = if route == "responses"
      (data["input"].is_a?(Array) || data["input"].is_a?(String)) && data["input"].present?
    else
      data["messages"].is_a?(Array)
    end
    raise JSON::ParserError unless data["model"].is_a?(String) && data["stream"] == true && valid_body
    normalize_thinking!(route, data)
    upstream = InferenceStream.reserve(@settings, route, request.headers["X-Agent-Plane-Ticket"], data.fetch("model"))
    return refuse("inference_busy", 503) unless upstream
    @harness = upstream.harness_id
    unless upstream.open(data)
      if upstream.rate_limited?
        response.headers["Retry-After"] = upstream.retry_after.to_s if upstream.retry_after.present?
        return refuse("upstream_rate_limited", 429)
      end
      return refuse("inference_unavailable", 502)
    end

    response.headers["Content-Type"] = "text/event-stream"
    response.headers["Last-Modified"] = Time.now.httpdate
    self.response_body = upstream
    handed_off = true
  ensure
    upstream&.close unless handed_off
  end

  def normalize_thinking!(route, data)
    case route
    when "messages"
      thinking = data["thinking"]
      if thinking.is_a?(Hash) && %w[adaptive enabled].include?(thinking["type"]) &&
          (thinking["display"].to_s.strip.empty? || thinking["display"] == "omitted")
        thinking["display"] = "summarized"
      end
    when "responses"
      reasoning = data["reasoning"]
      if reasoning.is_a?(Hash) &&
          (reasoning["summary"].to_s.strip.empty? || reasoning["summary"] == "auto")
        reasoning["summary"] = "detailed"
      end
    end
  end

  def refuse(error, status)
    Rails.logger.warn("inference refused harness_id=#{@harness || "unknown"} error=#{error}")
    AuditLog.record!(
      event_type: "refusal",
      session_id: resolved_audit_session_id,
      actor: "gateway",
      capability: "inference",
      action: action_name,
      outcome: "refused",
      details: {error: error, harness_id: @harness, status: status}
    )
    render json: {error: error}, status: status
  end

  def resolved_audit_session_id
    return @audit_session_id if @audit_session_id.present?
    return nil unless @harness.present? && ActiveRecord::Base.connection.data_source_exists?("harness_leases")

    @audit_session_id = HarnessLease.where(harness_id: @harness).pick(:session_id)
  end
end
