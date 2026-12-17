# frozen_string_literal: true

class SurfacesController < ActionController::API
  MAX_BODY_BYTES = 32_768
  CREATE_KEYS = %w[
    name compartment kind provider tier os arch
    runtimes features workloads optional_operations plugin credential
  ].freeze
  SEAL_KEYS = %w[compartment operation operation_id sandbox_id ttl_seconds].freeze

  before_action :authenticate_dispatcher

  def index
    compartment = resolve_compartment_param
    return unless compartment

    surfaces = EnrolledSurface.for_compartment(compartment).order(:name)
    render json: {surfaces: surfaces.map(&:to_api_hash)}
  end

  def create
    payload = read_json
    return unless payload
    return refuse("invalid_request", 400) unless (payload.keys - CREATE_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless @settings.authorized_compartment?(compartment)

    surface = EnrolledSurface.new(
      name: payload["name"],
      compartment: compartment,
      kind: payload["kind"],
      provider: payload["provider"] || payload["kind"],
      tier: payload["tier"] || (payload["kind"].to_s == "elastic" ? "elastic" : "owned"),
      os: payload["os"] || "linux",
      arch: payload["arch"] || "amd64"
    )
    surface.runtimes = payload["runtimes"] if payload.key?("runtimes")
    surface.features = payload["features"] if payload.key?("features")
    surface.workloads = payload["workloads"] if payload.key?("workloads")
    surface.optional_operations = payload["optional_operations"] if payload.key?("optional_operations")
    surface.plugin = payload["plugin"] if payload.key?("plugin")
    surface.credential = payload["credential"] if payload.key?("credential")

    if surface.save
      AuditLog.record!(
        event_type: "request",
        actor: "operator",
        capability: "compute_surface",
        action: "surface_enroll",
        outcome: "recorded",
        details: {
          "compartment" => surface.compartment,
          "surface" => surface.name,
          "kind" => surface.kind,
          "provider" => surface.provider,
          "tier" => surface.tier,
          "credential_configured" => surface.credential_digest.present?
        }
      ) if defined?(AuditLog)
      render json: surface.to_api_hash, status: :created
    elsif surface.errors.of_kind?(:name, :taken)
      refuse("surface_exists", 409)
    else
      refuse("invalid_surface", 422)
    end
  rescue ActiveRecord::RecordNotUnique
    refuse("surface_exists", 409)
  end

  def revoke
    compartment = resolve_compartment_param
    return unless compartment

    surface = EnrolledSurface.for_compartment(compartment).find_by(name: request.path_parameters.fetch(:name))
    return refuse("unknown_surface", 404) unless surface

    surface.revoke!
    render json: surface.to_api_hash
  end

  def seal_operation
    payload = read_json
    return unless payload
    return refuse("invalid_request", 400) unless (payload.keys - SEAL_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless @settings.authorized_compartment?(compartment)

    surface = EnrolledSurface.resolve!(name: request.path_parameters.fetch(:name), compartment: compartment)
    envelope = SurfaceOperationCredentialService.seal!(
      surface: surface,
      operation: payload["operation"],
      operation_id: payload["operation_id"],
      sandbox_id: payload["sandbox_id"],
      ttl_seconds: payload.fetch("ttl_seconds", SurfaceOperationCredentialService::DEFAULT_TTL_SECONDS)
    )

    AuditLog.record!(
      event_type: "request",
      actor: "provisioner",
      capability: "compute_surface",
      action: "seal_operation:#{envelope["operation"]}",
      outcome: "allowed",
      details: {
        "compartment" => surface.compartment,
        "surface" => surface.name,
        "operation" => envelope["operation"],
        "operation_id" => envelope["operation_id"],
        "sandbox_id" => envelope["sandbox_id"],
        "jti" => envelope["jti"]
      }
    ) if defined?(AuditLog)

    render json: {"sealed_operation_credential" => envelope}, status: 200
  rescue EnrolledSurface::NotFound
    refuse("unknown_surface", 404)
  rescue SurfaceOperationCredentialService::SealingError
    refuse("invalid_operation_seal_request", 422)
  end

  private

  def resolve_compartment_param
    compartment = @settings.compartment
    if request.query_string.present?
      params_hash = Rack::Utils.parse_nested_query(request.query_string)
      unless (params_hash.keys - ["compartment"]).empty?
        refuse("invalid_request", 400)
        return nil
      end
      if params_hash.key?("compartment")
        compartment = params_hash["compartment"]
        unless compartment.is_a?(String)
          refuse("invalid_request", 400)
          return nil
        end
        unless @settings.authorized_compartment?(compartment)
          refuse("compartment_not_authorized", 403)
          return nil
        end
      end
    end
    compartment
  end

  def authenticate_dispatcher
    response.headers["Cache-Control"] = "no-store"
    @settings = BrokerSettings.current
    candidate = /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
    return if candidate && ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def read_json
    unless request.media_type == "application/json"
      refuse("unsupported_media_type", 415)
      return nil
    end

    raw = request.body.read(MAX_BODY_BYTES + 1)
    unless raw && raw.bytesize <= MAX_BODY_BYTES
      refuse("invalid_request", 400)
      return nil
    end

    parsed = JSON.parse(raw, allow_comments: false, allow_duplicate_key: false)
    unless parsed.is_a?(Hash)
      refuse("invalid_request", 400)
      return nil
    end
    parsed
  rescue JSON::ParserError
    refuse("invalid_request", 400)
    nil
  end

  def refuse(error, status)
    render json: {error: error}, status: status
  end
end
