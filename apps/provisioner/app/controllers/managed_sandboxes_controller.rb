class ManagedSandboxesController < ActionController::API
  before_action :authenticate_provisioner

  def suspend
    sandbox = find_sandbox!
    return unless sandbox

    SandboxLifecycleService.suspend!(sandbox)
    render json: sandbox.to_api_hash, status: :ok
  rescue SandboxLifecycleService::InvalidState => e
    render json: {error: "invalid_state", message: e.message}, status: :conflict
  end

  def wake
    sandbox = find_sandbox!
    return unless sandbox

    SandboxLifecycleService.wake!(sandbox)
    render json: sandbox.to_api_hash, status: :ok
  rescue SandboxLifecycleService::InvalidState => e
    render json: {error: "invalid_state", message: e.message}, status: :conflict
  rescue SandboxLifecycleService::WorkspaceMissing => e
    render json: {error: "workspace_missing", message: e.message}, status: :gone
  end

  def archive
    sandbox = find_sandbox!
    return unless sandbox

    body = parse_json_body
    reason = body["reason"].presence || "explicit"
    SandboxLifecycleService.archive!(sandbox, reason: reason)
    render json: sandbox.to_api_hash, status: :ok
  end

  def reap_idle
    threshold = parse_optional_int("idle_threshold_seconds")
    suspended_ids = SandboxLifecycleService.reap_idle!(idle_threshold_seconds: threshold)
    render json: {
      suspended_sandboxes: suspended_ids,
      count: suspended_ids.length
    }, status: :ok
  end

  def reap_archive
    threshold = parse_optional_int("archive_threshold_seconds")
    archived_ids = SandboxLifecycleService.reap_archive!(archive_threshold_seconds: threshold)
    render json: {
      archived_sandboxes: archived_ids,
      count: archived_ids.length
    }, status: :ok
  end

  def evict_disk_pressure
    body = parse_json_body
    surface_id = body["surface_id"].presence || params[:surface_id].presence
    raw_usage = body.key?("disk_usage_percent") ? body["disk_usage_percent"] : params[:disk_usage_percent]

    if surface_id.blank? || raw_usage.nil? || raw_usage.to_s.strip.empty?
      return render json: {error: "invalid_request", message: "surface_id and disk_usage_percent are required"}, status: :bad_request
    end

    result = SandboxLifecycleService.evict_for_disk_pressure!(
      surface_id: surface_id,
      disk_usage_percent: Float(raw_usage),
      target_percent: body["target_percent"].present? ? Float(body["target_percent"]) : nil,
      reclaimed_percent_per_sandbox: body["reclaimed_percent_per_sandbox"].present? ? Float(body["reclaimed_percent_per_sandbox"]) : nil
    )
    render json: result, status: :ok
  rescue ArgumentError, TypeError => e
    render json: {error: "invalid_request", message: e.message}, status: :bad_request
  end

  private

  def find_sandbox!
    sandbox_id = request.path_parameters.fetch(:sandbox_id)
    sandbox = ManagedSandbox.find_by(sandbox_id: sandbox_id)
    unless sandbox
      render json: {error: "not_found", message: "Sandbox not found: #{sandbox_id}"}, status: :not_found
      return nil
    end
    sandbox
  end

  def parse_json_body
    raw_body = request.raw_post.to_s
    return {} if raw_body.blank?

    parsed = JSON.parse(raw_body)
    parsed.is_a?(Hash) ? parsed : {}
  rescue JSON::ParserError
    {}
  end

  def parse_optional_int(key)
    body = parse_json_body
    return body[key].to_i if body[key].present?
    return params[key].to_i if params[key].present?

    nil
  end

  def authenticate_provisioner
    response.headers["Cache-Control"] = "no-store"
    provided = request.authorization.to_s

    authorized = expected_authorizations.any? do |expected|
      ActiveSupport::SecurityUtils.secure_compare(provided, expected)
    end
    return if authorized

    response.headers["WWW-Authenticate"] = "Bearer"
    render json: {error: "unauthorized"}, status: :unauthorized
  end

  def expected_authorizations
    tokens = []
    if ENV["PROVISIONER_TOKEN"].present?
      tokens << "Bearer #{ENV["PROVISIONER_TOKEN"]}"
    end
    if ENV["PROVISIONER_BROKER_TOKEN"].present?
      tokens << "Bearer #{ENV["PROVISIONER_BROKER_TOKEN"]}"
    end
    config = Rails.application.config.x.provisioner
    if config.respond_to?(:broker_authorization) && config.broker_authorization.present?
      tokens << config.broker_authorization
    end
    tokens.uniq
  end
end
