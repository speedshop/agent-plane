# frozen_string_literal: true

require "json"

class HostUpgradesController < ActionController::API
  MAX_BODY_BYTES = 32 * 1024

  before_action :authenticate_broker

  def show
    service = HostUpgradeService.new
    render json: {
      "current_release" => service.current_release,
      "running_sandboxes" => service.running_sandboxes
    }, status: 200
  end

  def create
    return render_error(:unsupported_media_type, 415) unless request.media_type == "application/json"

    raw = request.body.read(MAX_BODY_BYTES + 1)
    return render_error(:invalid_request, 400) unless raw && raw.bytesize <= MAX_BODY_BYTES

    body = JSON.parse(raw, allow_comments: false, allow_duplicate_key: false)
    return render_error(:invalid_request, 400) unless body.is_a?(Hash)

    result = HostUpgradeService.new.upgrade!(
      version: body["version"],
      runtime_sha256: body["runtime_sha256"],
      sandbox_image_sha256: body["sandbox_image_sha256"],
      harness_images: body["harness_images"]
    )
    render json: result, status: 200
  rescue JSON::ParserError
    render_error(:invalid_request, 400)
  rescue HostUpgradeService::ValidationError => e
    render json: {error: "invalid_release", reason: e.message}, status: 422
  rescue HostUpgradeService::UpgradeError => e
    render json: {error: "upgrade_failed", reason: e.message}, status: 409
  end

  def gc
    result = HostUpgradeService.new.gc_unreferenced_releases!
    render json: result, status: 200
  end

  private

  def authenticate_broker
    response.headers["Cache-Control"] = "no-store"
    config = Rails.application.config.x.provisioner
    return if ActiveSupport::SecurityUtils.secure_compare(request.authorization.to_s, config.broker_authorization)

    response.headers["WWW-Authenticate"] = "Bearer"
    render_error(:unauthorized, 401)
  end

  def render_error(error, status)
    render json: {error: error}, status: status
  end
end
