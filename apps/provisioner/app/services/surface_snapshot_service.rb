# frozen_string_literal: true

class SurfaceSnapshotService
  def self.current_for(surface_id:, project:, compartment:, runtime:)
    SurfaceSnapshot.find_by(
      surface_id: surface_id.to_s,
      project: project.to_s,
      compartment: compartment.to_s,
      runtime: runtime.to_s,
      status: "current"
    )
  end

  def seal_and_publish!(surface:, project:, compartment:, runtime:, build_sandbox_id:)
    adapter = ComputeSurfaceAdapter.new(surface)
    res = adapter.invoke!(
      operation: "snapshot",
      params: {
        "sandbox_id" => build_sandbox_id,
        "project" => project.to_s,
        "compartment" => compartment.to_s,
        "runtime" => runtime.to_s
      }
    )
    snapshot_id = res["snapshot_id"].presence || build_sandbox_id
    now = Time.current

    SurfaceSnapshot.transaction do
      SurfaceSnapshot.where(
        surface_id: surface.id,
        project: project.to_s,
        compartment: compartment.to_s,
        runtime: runtime.to_s,
        status: "current"
      ).update_all(status: "superseded", updated_at: now)

      SurfaceSnapshot.create!(
        snapshot_id: snapshot_id,
        surface_id: surface.id,
        project: project.to_s,
        compartment: compartment.to_s,
        runtime: runtime.to_s,
        status: "current",
        published_at: now
      )
    end
  end

  def gc!(surface:)
    retired = []
    adapter = ComputeSurfaceAdapter.new(surface)

    SurfaceSnapshot.where(surface_id: surface.id, status: "superseded").find_each do |snap|
      in_use = ManagedSandbox.where(
        pinned_snapshot_id: snap.snapshot_id,
        status: ManagedSandbox::ACTIVE_STATUSES + [ManagedSandbox::SUSPENDED]
      ).exists?
      next if in_use

      adapter.invoke!(operation: "terminate", params: {"sandbox_id" => snap.snapshot_id, "snapshot_id" => snap.snapshot_id})
      snap.update!(status: "retired", retired_at: Time.current)
      retired << snap.snapshot_id
    rescue ComputeSurfaceContract::StructuredError => e
      Rails.logger.warn("Snapshot GC deferred for #{snap.snapshot_id} on #{surface.id}: #{e.reason_code}")
    end

    retired
  end
end
