# frozen_string_literal: true

require "json"

class ApplicationController < ActionController::API
  private

  def set_no_store
    response.headers["Cache-Control"] = "no-store"
    @settings = BrokerSettings.current
  end

  def bearer_token
    /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
  end

  def secure_token_match?(expected, candidate)
    candidate.present? && expected.present? && ActiveSupport::SecurityUtils.secure_compare(expected, candidate)
  end

  def valid_operator_token?(candidate)
    secure_token_match?(@settings.operator_token, candidate)
  end

  def authenticate_dispatcher
    set_no_store
    return if secure_token_match?(@settings.dispatcher_token, bearer_token)

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def authenticate_dispatcher_or_service
    set_no_store
    candidate = bearer_token
    return if secure_token_match?(@settings.dispatcher_token, candidate)

    if candidate&.start_with?(ServiceIdentity::TOKEN_PREFIX)
      svc = ServiceIdentity.authenticate(candidate)
      return if svc&.active?
    end

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def authenticate_operator_or_dispatcher
    set_no_store
    candidate = bearer_token
    return if valid_operator_token?(candidate)
    return if secure_token_match?(@settings.dispatcher_token, candidate)

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def read_json(limit = self.class::MAX_BODY_BYTES, allow_empty: false, max_nesting: 16, allow_comments: false, check_query_string: true, unsupported_media_status: 400, unsupported_media_error: "invalid_request")
    if check_query_string && !request.query_string.empty?
      refuse("invalid_request", 400)
      return nil
    end

    body = request.body.read(limit + 1)
    if allow_empty && (body.nil? || body.strip.empty?)
      return {}
    end

    unless request.media_type == "application/json"
      refuse(unsupported_media_error, unsupported_media_status)
      return nil
    end

    if body.nil? || body.bytesize > limit || body.strip.empty?
      refuse("invalid_request", 400)
      return nil
    end

    data = JSON.parse(body, allow_comments: allow_comments, allow_duplicate_key: false, max_nesting: max_nesting)
    unless data.is_a?(Hash)
      refuse("invalid_request", 400)
      return nil
    end
    data
  rescue JSON::ParserError
    refuse("invalid_request", 400)
    nil
  end

  def read_required_json(limit = self.class::MAX_BODY_BYTES)
    read_json(limit) || {}
  end

  def read_optional_json(limit = self.class::MAX_BODY_BYTES)
    read_json(limit, allow_empty: true) || {}
  end

  def refuse(error, status, detail: nil, extra: {})
    body = {error: error}.merge(extra)
    body[:detail] = detail if detail.present?
    render json: body, status: status
  end
end
