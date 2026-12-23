# frozen_string_literal: true

require "json"

class SurfaceSandboxDispatcher
  RETRYABLE_REASONS = %w[capacity_exhausted surface_unreachable plugin_transport_error].freeze

  def initialize(configuration:, registry: ComputeSurfaceRegistry.default)
    @configuration = configuration
    @registry = registry
    @runtime = RuntimeClient.new(configuration)
  end

  def create(compact_lease, claims:, sandbox_id:, sealed_operation_credential: nil)
    plugin_surface = resolve_plugin_surface_for_create(claims)
    return @runtime.create(compact_lease, sandbox_id: sandbox_id) unless plugin_surface

    create_on_plugin_surfaces(
      claims,
      sandbox_id: sandbox_id,
      candidates: plugin_surface,
      sealed_operation_credential: sealed_operation_credential
    )
  end

  def show(operation)
    surface = plugin_surface_for(operation)
    return @runtime.show(operation.sandbox_id) unless surface

    adapter = ComputeSurfaceAdapter.new(surface)
    result = adapter.invoke!(operation: "state", params: {"sandbox_id" => operation.sandbox_id})
    status = map_surface_state(result["state"])
    RuntimeClient::Response.new(200, JSON.generate("sandbox_id" => operation.sandbox_id, "status" => status), "application/json")
  rescue ComputeSurfaceContract::StructuredError => e
    RuntimeClient::Response.new(e.http_status, JSON.generate("error" => e.reason_code, "detail" => e.to_h), "application/json")
  end

  def lifecycle(action, compact_lease, operation:, sealed_operation_credential: nil)
    surface = plugin_surface_for(operation)
    return @runtime.lifecycle(action, compact_lease, sandbox_id: operation.sandbox_id) unless surface

    adapter = ComputeSurfaceAdapter.new(surface)
    op = (action == "archive") ? "terminate" : action
    adapter.invoke!(
      operation: op,
      params: {"sandbox_id" => operation.sandbox_id},
      sealed_operation_credential: sealed_operation_credential
    )
    mapped_status = (action == "suspend") ? "suspended" : "archived"
    RuntimeClient::Response.new(200, JSON.generate("sandbox_id" => operation.sandbox_id, "status" => mapped_status), "application/json")
  rescue ComputeSurfaceContract::StructuredError => e
    RuntimeClient::Response.new(e.http_status, JSON.generate("error" => e.reason_code, "detail" => e.to_h), "application/json")
  end

  def cancel(compact_lease, operation:, sealed_operation_credential: nil)
    surface = plugin_surface_for(operation)
    return @runtime.cancel(compact_lease, sandbox_id: operation.sandbox_id) unless surface

    adapter = ComputeSurfaceAdapter.new(surface)
    adapter.invoke!(
      operation: "terminate",
      params: {"sandbox_id" => operation.sandbox_id},
      sealed_operation_credential: sealed_operation_credential
    )
    RuntimeClient::Response.new(200, JSON.generate("sandbox_id" => operation.sandbox_id, "status" => "exited"), "application/json")
  rescue ComputeSurfaceContract::StructuredError => e
    RuntimeClient::Response.new(e.http_status, JSON.generate("error" => e.reason_code, "detail" => e.to_h), "application/json")
  end

  def selected_surface_id
    @selected_surface_id
  end

  private

  def plugin_surface_for(operation)
    return nil unless operation&.surface_id.present?

    surface = @registry.find(operation.surface_id)
    surface&.plugin? ? surface : nil
  end

  def resolve_plugin_surface_for_create(claims)
    aud = claims["aud"].to_s
    direct = @registry.find(aud)
    return [direct] if direct&.plugin?

    required_surfaces = Array(claims["surfaces"]).map(&:to_s).reject(&:empty?)
    return nil if required_surfaces.empty?

    req_ops = ComputeSurfaceContract.required_operations_for(
      workload: "sandbox",
      mode: claims.key?("workspace") ? "interactive" : "oneshot",
      network: claims["network"],
      snapshot: claims.key?("snapshot")
    )
    candidates = SurfacePlacementService.new(registry: @registry).candidates(
      workload: "sandbox",
      resources: {"cpus" => claims["cpus"], "memory_mib" => claims["memory_mib"]},
      required_surfaces: required_surfaces,
      preferred_surfaces: required_surfaces,
      required_operations: req_ops,
      required_tier: claims["tier"]
    )
    if candidates.empty?
      return nil if required_surfaces.include?(@configuration.runtime_id) && aud == @configuration.runtime_id &&
        (claims["tier"].blank? || claims["tier"] == "owned")
      raise SignedLease::Invalid
    end
    return nil unless candidates.first.plugin?

    candidates.select(&:plugin?)
  end

  def create_on_plugin_surfaces(claims, sandbox_id:, candidates:, sealed_operation_credential: nil)
    last_error = nil
    candidates.each do |surface|
      adapter = ComputeSurfaceAdapter.new(surface)
      runtime = surface.runtimes.first
      snapshot_info = claims["snapshot"]
      current_snap = if snapshot_info.is_a?(Hash) && surface.supports_operation?("snapshot")
        SurfaceSnapshotService.current_for(
          surface_id: surface.id,
          project: snapshot_info["project"],
          compartment: snapshot_info["compartment"],
          runtime: runtime
        )
      end

      create_params = {
        "sandbox_id" => sandbox_id,
        "identity" => sandbox_id,
        "runtime" => runtime,
        "resources" => {"cpus" => claims["cpus"], "memory_mib" => claims["memory_mib"]},
        "expires_at" => claims["exp"],
        "repository" => claims["repository"],
        "snapshot_id" => current_snap&.snapshot_id
      }.compact
      if snapshot_info.is_a?(Hash) && surface.supports_operation?("snapshot")
        create_params.merge!(snapshot_info.slice("project", "compartment"))
      end

      create_params["operation_id"] = claims.fetch("jti") if sealed_operation_credential
      adapter.invoke!(
        operation: "create",
        params: create_params,
        sealed_operation_credential: sealed_operation_credential
      )
      @selected_surface_id = surface.id

      if claims["network"].is_a?(Hash) && claims["network"]["mode"] != "none" && surface.supports_operation?("egress_policy")
        adapter.invoke!(
          operation: "egress_policy",
          params: {"sandbox_id" => sandbox_id, "network" => claims["network"]}
        )
      end

      run_optional_script!(adapter, sandbox_id, claims["setup_script"], claims["exp"]) unless claims["skip_setup"] == true

      if snapshot_info.is_a?(Hash) && snapshot_info["build"] == true
        snap = SurfaceSnapshotService.new.seal_and_publish!(
          surface: surface,
          project: snapshot_info["project"],
          compartment: snapshot_info["compartment"],
          runtime: runtime,
          build_sandbox_id: sandbox_id
        )
        begin
          adapter.invoke!(
            operation: "terminate",
            params: {"sandbox_id" => sandbox_id}
          )
        rescue ComputeSurfaceContract::StructuredError
          nil
        end
        body = JSON.generate(
          "sandbox_id" => sandbox_id,
          "status" => "exited",
          "surface_id" => surface.id,
          "snapshot_id" => snap.snapshot_id
        )
        return RuntimeClient::Response.new(200, body, "application/json")
      end

      run_optional_script!(adapter, sandbox_id, claims["resume_script"], claims["exp"])

      if claims["command"].present?
        exec_result = adapter.invoke!(
          operation: "exec_bounded",
          params: {
            "sandbox_id" => sandbox_id,
            "command" => SandboxIsolationRunner.shell_command_argv(claims["command"]),
            "timeout_ms" => remaining_ms(claims["exp"]),
            "max_output_bytes" => 256 * 1024,
            "expires_at" => claims["exp"]
          }
        )
        begin
          adapter.invoke!(
            operation: "terminate",
            params: {"sandbox_id" => sandbox_id}
          )
        rescue ComputeSurfaceContract::StructuredError
          nil
        end
        body = JSON.generate(
          "sandbox_id" => sandbox_id,
          "status" => "exited",
          "surface_id" => surface.id,
          "exit_code" => exec_result["exit_code"].to_i,
          "stdout" => exec_result["stdout"].to_s,
          "stderr" => exec_result["stderr"].to_s
        )
        return RuntimeClient::Response.new(200, body, "application/json")
      end

      body = JSON.generate("sandbox_id" => sandbox_id, "status" => "running", "surface_id" => surface.id)
      return RuntimeClient::Response.new(200, body, "application/json")
    rescue ComputeSurfaceContract::StructuredError => e
      last_error = e
      next if RETRYABLE_REASONS.include?(e.reason_code)

      return RuntimeClient::Response.new(e.http_status, JSON.generate("error" => e.reason_code, "detail" => e.to_h), "application/json")
    end

    status = last_error ? last_error.http_status : 503
    body = last_error ? JSON.generate("error" => last_error.reason_code, "detail" => last_error.to_h) : JSON.generate("error" => "no_qualifying_surface")
    RuntimeClient::Response.new(status, body, "application/json")
  end

  def run_optional_script!(adapter, sandbox_id, script, expires_at)
    return if script.nil? || script.empty?

    res = adapter.invoke!(
      operation: "exec_bounded",
      params: {
        "sandbox_id" => sandbox_id,
        "command" => ["/bin/sh", "-c", script],
        "timeout_ms" => remaining_ms(expires_at),
        "max_output_bytes" => 256 * 1024,
        "expires_at" => expires_at
      }
    )
    return if res["exit_code"].to_i == 0

    raise ComputeSurfaceContract::StructuredError.new(
      reason_code: "workspace_script_failed",
      message: "Workspace script exited with status #{res["exit_code"]}.",
      corrective_action: "Inspect setup or resume script output and retry.",
      http_status: 500
    )
  end

  def remaining_ms(expires_at)
    remaining = expires_at ? (expires_at.to_i - Time.now.to_i) : 300
    [[remaining, 1].max, 600].min * 1000
  end

  def map_surface_state(state)
    case state.to_s
    when "running" then "running"
    when "stopped" then "suspended"
    when "missing" then "exited"
    else "exited"
    end
  end
end
