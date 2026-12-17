class PreviewPulsesController < ApplicationController
  def pulse
    response.headers["Cache-Control"] = "no-store"
    settings = BrokerSettings.current
    candidate = /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
    unless candidate && settings.preview_token && ActiveSupport::SecurityUtils.secure_compare(candidate, settings.preview_token)
      return refuse("unauthorized", 401)
    end

    return refuse("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?
    body = request.body.read(8321)
    return refuse("invalid_request", 400) unless body && body.bytesize <= 8320
    payload = CompactJws.parse_json(body)
    unless payload.is_a?(Hash) && payload.keys == ["lease"] && payload["lease"].is_a?(String) && payload["lease"].bytesize <= 8192
      return refuse("invalid_request", 400)
    end
    render json: {pulse: PreviewGrant.pulse!(settings, payload["lease"])}
  rescue JSON::ParserError
    refuse("invalid_request", 400)
  rescue LaunchAuthorization::Invalid, SandboxLaunch::OperationConflict
    refuse("preview_not_authorized", 403)
  end

  private

  def refuse(error, status)
    Rails.logger.warn("preview pulse refused error=#{error}")
    render json: {error: error}, status: status
  end
end
