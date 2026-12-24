require "net/http"
require "uri"

class InferenceController < ApplicationController
  RESOLVE_KEYS = %w[harness model_id inference_policy compartment exclude_routes harness_id session_id template allowed_routes].freeze
  MAX_EGRESS_RESPONSE_BYTES = 16 * 1024 * 1024
  ROUTE_AUTH_EXPIRED_MESSAGE = "Model route authentication expired or was rejected by upstream provider. Rotate the route credential in Broker (run 'ap doctor' for details).".freeze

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

  def egress
    data = read_json(8 * 1024 * 1024)
    route_path = request.headers["X-Agent-Plane-Route-Path"].to_s.strip
    harness = request.headers["X-Agent-Plane-Harness"].to_s.strip.presence
    model_id = request.headers["X-Agent-Plane-Model"].to_s.strip.presence || (data["model"].is_a?(String) ? data["model"] : nil)
    inference_policy = request.headers["X-Agent-Plane-Inference-Policy"].to_s.strip.presence
    compartment = request.headers["X-Agent-Plane-Compartment"].to_s.strip.presence
    harness_id = request.headers["X-Agent-Plane-Harness-Id"].to_s.strip.presence
    session_id = request.headers["X-Agent-Plane-Session-Id"].to_s.strip.presence

    lease_session_id = session_id
    if @exchanged_token
      if session_id.present? && session_id != @exchanged_token.session_id
        return refuse("session_mismatch", 403)
      end
      session_id = @exchanged_token.session_id
      compartment = @exchanged_token.compartment
      lease_session_id = if LaunchAuthorization::OPERATION_ID.match?(session_id) &&
          ActiveRecord::Base.connection.data_source_exists?("harness_leases") &&
          HarnessLease.where(session_id: session_id).exists?
        session_id
      end
    end

    @harness = harness_id if harness_id.is_a?(String) && LaunchAuthorization::OPERATION_ID.match?(harness_id)
    @audit_session_id = session_id if session_id.is_a?(String)

    resolved = ModelRouteResolver.new(@settings).resolve_internal!(
      harness: harness,
      model_id: model_id,
      inference_policy: inference_policy,
      compartment: compartment,
      harness_id: harness_id,
      session_id: lease_session_id
    )

    if resolved["auth_mode"] == "host_auth" || resolved["upstream_url"].to_s.strip.empty?
      return refuse("route_not_allowed", 403)
    end

    kind = case route_path
    when "messages" then "messages"
    when "responses" then "responses"
    else
      url = resolved["upstream_url"].to_s
      if url.end_with?("/messages")
        "messages"
      elsif url.end_with?("/responses")
        "responses"
      else
        ""
      end
    end
    normalize_thinking!(kind, data) unless kind.empty?

    target_route = route_path.presence || (kind.empty? ? "chat/completions" : kind)
    normalized_url = begin
      InferenceRoute::Dynamic.normalize_url(
        resolved["upstream_url"].to_s.strip,
        target_route,
        resolved["provider"],
        resolved["route_name"],
        codex_responses_upstream: ModelRouteResolver.codex_responses_route?(
          route_name: resolved["route_name"],
          provider: resolved["provider"],
          auth_mode: resolved["auth_mode"]
        )
      )
    rescue ArgumentError
      return refuse("invalid_upstream_url", 502)
    end
    uri = URI.parse(normalized_url)
    unless (uri.is_a?(URI::HTTP) || uri.is_a?(URI::HTTPS)) && uri.hostname.present? && !uri.userinfo
      return refuse("invalid_upstream_url", 502)
    end

    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = uri.scheme == "https"
    http.open_timeout = 10
    http.read_timeout = 245

    upstream_req = Net::HTTP::Post.new(uri.request_uri)
    upstream_req["Content-Type"] = "application/json"
    %w[Accept Anthropic-Version Anthropic-Beta].each do |header|
      val = request.headers[header]
      upstream_req[header] = val if val.present?
    end
    if ModelRouteResolver::ANTHROPIC_API_KEY_PROVIDERS.include?(resolved["provider"]) && upstream_req["Anthropic-Version"].blank?
      upstream_req["Anthropic-Version"] = "2023-06-01"
    end

    raw_secret_for_redaction = nil
    sealed_auth = resolved["sealed_auth_header"]
    if sealed_auth.is_a?(SealedSecret)
      sealed_auth.expose do |raw_header|
        name, value = raw_header.split(":", 2)
        if name.present? && value.present?
          upstream_req[name.strip] = value.strip
          token_part = value.strip.delete_prefix("Bearer ").strip
          raw_secret_for_redaction = token_part if token_part.bytesize >= 8
        end
      end
    end

    upstream_req.body = JSON.generate(data)

    upstream_resp = http.request(upstream_req)
    resp_body = upstream_resp.body.to_s
    if raw_secret_for_redaction.present? && resp_body.include?(raw_secret_for_redaction)
      resp_body = resp_body.gsub(raw_secret_for_redaction, "[REDACTED]")
    end

    AuditLog.record!(
      event_type: "request",
      session_id: resolved_audit_session_id,
      actor: @exchanged_token&.act_as_gateway || "gateway",
      capability: "inference",
      action: "egress",
      outcome: "allowed",
      details: {
        harness: harness,
        model_id: model_id,
        route: resolved["route_name"],
        status: upstream_resp.code.to_i,
        dual_principal: @exchanged_token.present?
      }.compact
    )

    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Agent-Plane-Route"] = resolved["route_name"]
    response.headers["Retry-After"] = upstream_resp["retry-after"] if upstream_resp["retry-after"].present?
    content_type = upstream_resp["content-type"].presence || "application/json"
    render body: resp_body, status: upstream_resp.code.to_i, content_type: content_type
  rescue URI::InvalidURIError, SocketError, SystemCallError, IOError, Timeout::Error, OpenSSL::SSL::SSLError => e
    Rails.logger.warn("inference egress upstream error: #{e.class}")
    refuse("upstream_unavailable", 502)
  end

  private

  def authenticate_gateway
    response.headers["Cache-Control"] = "no-store"
    @settings = BrokerSettings.current
    candidate = /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
    if candidate&.start_with?(IdentityToken::TOKEN_PREFIX)
      begin
        token = IdentityTokenService.verify!(candidate, expected_audience: "broker")
        @audit_session_id = token.session_id
        return refuse("gateway_exchange_required", 403) unless token.dual_principal?
        @exchanged_token = token
        return
      rescue IdentityTokenService::Error => e
        response.headers["WWW-Authenticate"] = "Bearer" if e.http_status == 401
        return refuse(e.code, e.http_status)
      end
    elsif candidate&.start_with?(ServiceIdentity::TOKEN_PREFIX)
      return refuse("gateway_exchange_required", 403)
    end
    return if candidate && @settings.gateway_token && ActiveSupport::SecurityUtils.secure_compare(candidate, @settings.gateway_token)

    refuse("unauthorized", 401)
  end

  def authenticate_gateway_or_dispatcher
    response.headers["Cache-Control"] = "no-store"
    @settings = BrokerSettings.current
    candidate = /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
    if candidate&.start_with?(IdentityToken::TOKEN_PREFIX)
      begin
        token = IdentityTokenService.verify!(candidate, expected_audience: "broker")
        @audit_session_id = token.session_id
        return refuse("gateway_exchange_required", 403) unless token.dual_principal?
        @exchanged_token = token
        return
      rescue IdentityTokenService::Error => e
        response.headers["WWW-Authenticate"] = "Bearer" if e.http_status == 401
        return refuse(e.code, e.http_status)
      end
    elsif candidate&.start_with?(ServiceIdentity::TOKEN_PREFIX)
      return refuse("gateway_exchange_required", 403)
    end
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
        details = upstream.rate_limit_details || {}
        return refuse(
          "upstream_rate_limited",
          429,
          message: details[:message],
          extra: details.slice(:reason, :route, :retry_after_seconds, :resets_at).compact
        )
      end
      if upstream.auth_rejected?
        return refuse("route_auth_expired", 401, message: ROUTE_AUTH_EXPIRED_MESSAGE)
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
          thinking["display"].to_s.strip != "summarized"
        thinking["display"] = "summarized"
      end
    when "responses"
      reasoning = data["reasoning"]
      if reasoning.is_a?(Hash) && reasoning["summary"].to_s.strip != "detailed"
        reasoning["summary"] = "detailed"
      end
    end
  end

  def refuse(error, status, message: nil, extra: nil)
    Rails.logger.warn("inference refused harness_id=#{@harness || "unknown"} error=#{error}")
    audit_details = {error: error, harness_id: @harness, status: status}
    audit_details.merge!(extra) if extra.is_a?(Hash) && !extra.empty?
    AuditLog.record!(
      event_type: "refusal",
      session_id: resolved_audit_session_id,
      actor: "gateway",
      capability: "inference",
      action: action_name,
      outcome: "refused",
      details: audit_details
    )
    payload = {error: error}
    payload[:message] = message if message.present?
    payload.merge!(extra) if extra.is_a?(Hash) && !extra.empty?
    render json: payload, status: status
  end

  def resolved_audit_session_id
    return @audit_session_id if @audit_session_id.present?
    return nil unless @harness.present? && ActiveRecord::Base.connection.data_source_exists?("harness_leases")

    @audit_session_id = HarnessLease.where(harness_id: @harness).pick(:session_id)
  end
end
