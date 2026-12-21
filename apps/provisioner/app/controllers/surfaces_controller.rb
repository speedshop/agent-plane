# frozen_string_literal: true

require "json"

class SurfacesController < ActionController::API
  MAX_BODY_BYTES = 32 * 1024

  before_action :authenticate_broker

  def index
    surfaces = ComputeSurfaceRegistry.default.all.map(&:to_h)
    render json: {"surfaces" => surfaces}
  end

  def create
    body = parse_json_body
    return unless body

    if ComputeSurfaceContract.contains_forbidden_secret_keys?(body)
      return render json: {
        error: ComputeSurfaceContract::StructuredError.new(
          reason_code: "credentials_forbidden_in_provisioner",
          message: "Provisioner surface enrollment must not contain raw credentials or secrets.",
          corrective_action: "Store host or provider credentials strictly in the access broker and register only non-secret capabilities in the provisioner."
        ).to_h
      }, status: 422
    end

    surface = ComputeSurface.from_h(body)
    ComputeSurfaceRegistry.default.upsert(surface)
    render json: {"surface" => surface.to_h}, status: :created
  rescue ArgumentError, KeyError => e
    render json: {
      error: ComputeSurfaceContract::StructuredError.new(
        reason_code: "invalid_surface",
        message: e.message,
        corrective_action: "Provide a valid compute surface descriptor (id, kind, runtimes, optional_operations)."
      ).to_h
    }, status: 422
  end

  def operate
    body = parse_json_body
    return unless body

    surface_id = request.path_parameters.fetch(:surface_id)
    operation = request.path_parameters.fetch(:operation)
    surface = ComputeSurfaceRegistry.default.find(surface_id)
    unless surface
      err = ComputeSurfaceContract::StructuredError.new(
        reason_code: "surface_not_found",
        message: "Unknown compute surface '#{surface_id}'.",
        corrective_action: "Enroll the compute surface via `ap surface add` before invoking operations."
      )
      return render json: {"error" => err.to_h}, status: err.http_status
    end

    sealed_cred = body["sealed_operation_credential"]
    op_params = body["params"].is_a?(Hash) ? body["params"] : body.except("sealed_operation_credential")
    adapter = ComputeSurfaceAdapter.new(surface)
    result = adapter.invoke!(
      operation: operation,
      params: op_params,
      sealed_operation_credential: sealed_cred
    )
    render json: {"surface_id" => surface.id, "operation" => operation, "result" => result}, status: 200
  rescue ComputeSurfaceContract::StructuredError => e
    render json: {"error" => e.to_h}, status: e.http_status
  end

  def place
    body = parse_json_body
    return unless body

    workload = body["workload"].to_s.strip.downcase
    case workload
    when "harness"
      result = HostedHarnessPlacementService.new.place!(
        harness: body["harness"],
        interface: body["interface"],
        session_id: body["session_id"],
        model_id: body["model_id"],
        model_url: body["model_url"],
        harness_id: body["harness_id"],
        mcp_url: body["mcp_url"],
        mcp_servers: body["mcp_servers"],
        sandbox_id: body["sandbox_id"],
        sandbox_endpoint: body["sandbox_endpoint"],
        required_surfaces: body["required_surfaces"] || body["compute_surfaces"],
        preferred_surfaces: body["preferred_surfaces"],
        features: body["features"],
        resources: body["resources"] || {},
        os: body["os"],
        arch: body["arch"]
      )
      render json: result, status: 200
    when "sandbox"
      placement = SurfacePlacementService.new.place!(
        workload: "sandbox",
        runtime: body["runtime"],
        resources: body["resources"] || {},
        features: body["features"] || [],
        os: body["os"],
        arch: body["arch"],
        required_surfaces: body["required_surfaces"] || body["compute_surfaces"] || [],
        preferred_surfaces: body["preferred_surfaces"] || [],
        required_operations: body["required_operations"] || []
      )
      surface = placement[:surface]
      render json: {
        "workload" => "sandbox",
        "compute_surface" => surface.id,
        "surface_kind" => surface.kind,
        "surface_tier" => surface.tier,
        "runtimes" => surface.runtimes,
        "operations" => surface.to_h["operations"],
        "tried_surfaces" => placement[:tried]
      }, status: 200
    else
      render_error(:invalid_workload, 422)
    end
  rescue HostedHarnessPlacementService::UnsupportedHarnessError => e
    render json: {error: "unsupported_harness", reason: e.message}, status: 422
  rescue HostedHarnessPlacementService::PlacementError => e
    render json: {error: "invalid_placement", reason: e.message}, status: 422
  rescue SurfacePlacementService::NoQualifyingSurfaceError => e
    render json: {error: "no_qualifying_surface", reason: e.message}, status: 503
  end

  def reconcile
    report = SurfaceReconcilerService.new.reconcile!
    render json: report, status: 200
  end

  private

  def parse_json_body
    unless request.media_type == "application/json"
      render_error(:unsupported_media_type, 415)
      return nil
    end

    raw = request.body.read(MAX_BODY_BYTES + 1)
    unless raw && raw.bytesize <= MAX_BODY_BYTES
      render_error(:invalid_request, 400)
      return nil
    end

    body = JSON.parse(raw, allow_comments: false, allow_duplicate_key: false)
    unless body.is_a?(Hash)
      render_error(:invalid_request, 400)
      return nil
    end
    body
  rescue JSON::ParserError
    render_error(:invalid_request, 400)
    nil
  end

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
