# frozen_string_literal: true

class SurfaceReconcilerService
  def initialize(registry: ComputeSurfaceRegistry.default)
    @registry = registry
  end

  def reconcile!(now: Time.current)
    report = {"terminated" => [], "marked_missing" => [], "retry_later" => []}

    reconcile_managed_sandboxes!(now, report)
    reconcile_sandbox_operations!(now, report)
    report
  end

  private

  def reconcile_managed_sandboxes!(now, report)
    ManagedSandbox
      .where(status: ManagedSandbox::ACTIVE_STATUSES + [ManagedSandbox::SUSPENDED])
      .where("expires_at IS NOT NULL AND expires_at <= ?", now)
      .find_each do |sandbox|
        surface = @registry.find(sandbox.compute_surface)
        next unless surface&.plugin?

        reconcile_one!(surface: surface, sandbox_id: sandbox.sandbox_id, report: report) do |outcome|
          if outcome == :missing
            sandbox.update!(status: "failed", finished_at: now, endpoint_url: nil)
          elsif outcome == :terminated
            sandbox.update!(status: "cancelled", finished_at: now, endpoint_url: nil)
          end
        end
      end
  end

  def reconcile_sandbox_operations!(now, report)
    SandboxOperation
      .where.not(surface_id: nil)
      .where("expires_at IS NOT NULL AND expires_at <= ?", now)
      .where(response_status: [nil, 200, 202])
      .find_each do |op|
        surface = @registry.find(op.surface_id)
        next unless surface&.plugin?

        reconcile_one!(surface: surface, sandbox_id: op.sandbox_id, report: report) do |outcome|
          if outcome == :missing || outcome == :terminated
            op.update!(
              response_status: 200,
              response_body: JSON.generate("sandbox_id" => op.sandbox_id, "status" => "exited", "reconciled" => outcome.to_s),
              response_content_type: "application/json",
              dispatch_deadline: nil,
              expires_at: nil
            )
          end
        end
      end
  end

  def reconcile_one!(surface:, sandbox_id:, report:)
    adapter = ComputeSurfaceAdapter.new(surface)
    state_result = adapter.invoke!(operation: "state", params: {"sandbox_id" => sandbox_id})
    case state_result["state"]
    when "missing"
      yield :missing
      report["marked_missing"] << sandbox_id
    when "running", "stopped"
      adapter.invoke!(operation: "terminate", params: {"sandbox_id" => sandbox_id})
      yield :terminated
      report["terminated"] << sandbox_id
    end
  rescue ComputeSurfaceContract::StructuredError => e
    Rails.logger.warn("Surface reconciliation deferred for #{sandbox_id} on #{surface.id}: #{e.reason_code}")
    report["retry_later"] << {"sandbox_id" => sandbox_id, "surface_id" => surface.id, "reason_code" => e.reason_code}
  end
end
