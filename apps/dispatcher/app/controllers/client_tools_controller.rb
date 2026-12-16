# frozen_string_literal: true

require "json"

class ClientToolsController < OperatorController
  MAX_BODY_BYTES = 262_144

  def create
    return render_error("invalid_request", 400) unless request.media_type == "application/json"

    placement = HostedPlacement.where(
      owner: @owner,
      broker_id: configuration.broker_id,
      session_id: params[:id]
    ).order(id: :desc).first
    return render_error("unknown_session", 404) unless placement

    raw = request.body.read(MAX_BODY_BYTES + 1)
    return render_error("invalid_request", 400) if raw.nil? || raw.bytesize > MAX_BODY_BYTES

    body = raw.empty? ? {} : JSON.parse(raw)
    return render_error("invalid_request", 400) unless body.is_a?(Hash)

    completed = ClientToolBroker.complete(
      session_id: placement.session_id,
      call_id: params[:call_id],
      result: body["result"],
      error: body["error"]
    )
    render json: {ok: true, completed: completed}
  rescue JSON::ParserError
    render_error("invalid_request", 400)
  end
end
