require "digest"

class PlacementController < ActionController::API
  before_action :authenticate_broker
  before_action :load_lease, except: :show

  rescue_from SignedLease::Invalid do
    render_error(:invalid_lease, 403)
  end

  def renew
    grant = SignedLease.verify_renewal(@compact, configuration, @placement_operation, @placement_id)
    forward_result(runtime.renew(@compact, @placement_id, harness: @placement_operation.is_a?(HarnessOperation), expires_at: grant["exp"]))
  end

  private

  def create_placement(verifier, operations, placement_key)
    claims = verifier.verify(@compact, configuration)
    nomad_route = request.path_parameters[:surface] == "nomad"
    plugin_target = ComputeSurfaceRegistry.default.find(claims["aud"])&.plugin?
    return render_error(:unsupported_surface, 404) unless plugin_target || nomad_route == configuration.nomad?

    operation_id, placement_id, runtime_id = claims.values_at("jti", "sub", "aud")
    digest = Digest::SHA256.hexdigest(@compact)
    operation = reserve(operations, {operation_id: operation_id, placement_key => placement_id, runtime_id: runtime_id}, digest)
    return render_error(:operation_conflict, 409) unless operation&.lease_digest == digest
    if operation.response_status
      report_surface(operation)
      if configuration.nomad?
        return forward_result(runtime.replay_nomad_create(operation.response_status, operation.response_body, placement_id, id_key: placement_key))
      end
      return render_error(:operation_conflict, 409) if operation.response_status == 202

      return forward(operation.response_status, operation.response_body, operation.response_content_type)
    end
    return render_error(:operation_pending, 503) unless operation.claim_dispatch

    begin
      verifier.check_window!(claims)
    rescue SignedLease::Invalid
      operation.finish_dispatch
      raise
    end

    result = yield placement_id, claims, operation
    operation.finish_dispatch(result)
    report_surface(operation)
    forward_result(result)
  end

  def load_placement(operations, placement_key, unknown_error)
    @placement_id = request.path_parameters.fetch(:id)
    operation = operations.find_by(placement_key => @placement_id)
    return render_error(unknown_error, 404) unless operation
    unless operation.runtime_id == configuration.runtime_id || operation.surface_id.present?
      return render_error(:runtime_not_configured, 503)
    end

    report_surface(operation)
    @placement_operation = operation
  end

  def report_surface(operation)
    registry = ComputeSurfaceRegistry.default
    surface = if operation.surface_id.present?
      registry.find(operation.surface_id)
    else
      registry.find(operation.runtime_id) || registry.all.find { |entry| entry.kind == (configuration.nomad? ? "nomad" : "local") }
    end
    return unless surface

    lifecycle = PlacementMetadata::LIFECYCLE_KEYS.to_h { |key| [key, surface.public_send(key)] }.compact
    runtime = surface.runtimes.first if surface.plugin? || surface.runtimes.one?
    response.headers[PlacementMetadata::HEADER] = JSON.generate({
      compute_surface: surface.id, sandbox_runtime: runtime, surface_lifecycle: lifecycle.presence
    }.compact)
  end

  def load_lease
    return render_error(:unsupported_media_type, 415) unless request.media_type == "application/json"

    raw = request.body.read(524_289)
    return render_error(:invalid_request, 400) unless raw && raw.bytesize <= 524_288

    body = JSON.parse(raw, allow_comments: action_name != "cancel", allow_duplicate_key: false)
    unless body.is_a?(Hash) && body.key?("lease") && (body.keys - %w[lease sealed_operation_credential]).empty?
      return render_error(:invalid_request, 400)
    end
    if body.key?("sealed_operation_credential") && !body["sealed_operation_credential"].is_a?(Hash)
      return render_error(:invalid_request, 400)
    end

    @compact = body.fetch("lease")
    @sealed_operation_credential = body["sealed_operation_credential"]
    @lease_body = raw
  rescue JSON::ParserError
    render_error(:invalid_request, 400)
  end

  def authenticate_broker
    response.headers["Cache-Control"] = "no-store"
    return if ActiveSupport::SecurityUtils.secure_compare(request.authorization.to_s, configuration.broker_authorization)

    response.headers["WWW-Authenticate"] = "Bearer"
    render_error(:unauthorized, 401)
  end

  def configuration
    Rails.application.config.x.provisioner
  end

  def runtime
    RuntimeClient.new(configuration)
  end

  def reserve(operations, scope, digest)
    operations.create!(**scope, lease_digest: digest)
  rescue ActiveRecord::RecordNotUnique
    operations.find_by(scope)
  end

  def forward_result(result)
    forward(result.status, result.body, result.content_type)
  end

  def forward(status, body, content_type)
    self.status = status
    self.content_type = content_type
    self.response_body = body
  end

  def render_error(error, status)
    render json: {error: error}, status: status
  end
end
