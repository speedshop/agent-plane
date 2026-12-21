require "fileutils"
require "json"
require "open3"
require "securerandom"

class SandboxLifecycleService
  class Error < StandardError; end
  class InvalidState < Error; end
  class WorkspaceMissing < Error; end

  DEFAULT_IDLE_THRESHOLD_SECONDS = LifecycleThresholds::DEFAULT_SANDBOX_IDLE_SUSPEND_SECONDS
  DEFAULT_RECLAIMED_PERCENT_PER_SANDBOX = 10.0
  RESUME_HOOK_TIMEOUT_SECONDS = 30
  LIVE_IDENTITY_FILES = %w[.agent-plane-identity .sandbox-token].freeze
  HARNESS_TRANSCRIPT_CANDIDATES = %w[transcript.jsonl transcript.json].freeze

  def self.suspend!(sandbox)
    if sandbox.terminal?
      raise InvalidState, "Cannot suspend sandbox #{sandbox.sandbox_id} in terminal state #{sandbox.status}"
    end
    return sandbox if sandbox.suspended?

    SandboxMcpService.cancel_process(sandbox.sandbox_id)
    SandboxServiceManager.stop_services!(sandbox.sandbox_id)
    if (plugin_surface = plugin_surface_for(sandbox))
      ComputeSurfaceAdapter.new(plugin_surface).invoke!(operation: "suspend", params: {"sandbox_id" => sandbox.sandbox_id})
    else
      clear_live_identity_files!(sandbox.workspace_dir)
    end

    sandbox.update!(
      status: ManagedSandbox::SUSPENDED,
      suspended_at: Time.current,
      endpoint_url: nil
    )
    sandbox
  end

  def self.wake!(sandbox)
    unless sandbox.suspended?
      raise InvalidState, "Cannot wake sandbox #{sandbox.sandbox_id} (status: #{sandbox.status})"
    end
    plugin_surface = plugin_surface_for(sandbox)
    if plugin_surface
      ComputeSurfaceAdapter.new(plugin_surface).invoke!(
        operation: "wake",
        params: {"sandbox_id" => sandbox.sandbox_id, "identity" => SecureRandom.hex(16)}
      )
    elsif !sandbox.workspace_dir.present? || !Dir.exist?(sandbox.workspace_dir)
      raise WorkspaceMissing, "Workspace directory is unavailable for sandbox #{sandbox.sandbox_id}"
    end

    now = Time.current
    fresh_endpoint = "sandbox://#{sandbox.sandbox_id}?instance=#{SecureRandom.hex(8)}"
    sandbox.update!(
      status: "running",
      last_activity_at: now,
      suspended_at: nil,
      endpoint_url: fresh_endpoint
    )

    unless plugin_surface
      SandboxServiceManager.start_services!(
        sandbox_id: sandbox.sandbox_id,
        workspace_dir: sandbox.workspace_dir,
        declared_services: sandbox.services
      )
      run_resume_hook_if_present(sandbox.workspace_dir)
    end
    sandbox
  end

  def self.archive!(sandbox, reason: "explicit", transcript_callback: nil)
    SandboxMcpService.cancel_process(sandbox.sandbox_id)
    SandboxServiceManager.stop_services!(sandbox.sandbox_id)
    if (plugin_surface = plugin_surface_for(sandbox))
      ComputeSurfaceAdapter.new(plugin_surface).invoke!(operation: "terminate", params: {"sandbox_id" => sandbox.sandbox_id})
    end

    now = Time.current
    transcript_preserved_at = preserve_hosted_transcript!(
      sandbox,
      reason: reason,
      now: now,
      transcript_callback: transcript_callback
    )

    if sandbox.workspace_dir.present? && Dir.exist?(sandbox.workspace_dir)
      FileUtils.rm_rf(sandbox.workspace_dir)
    end

    if sandbox.harness_state_dir.present? && Dir.exist?(sandbox.harness_state_dir)
      FileUtils.rm_rf(sandbox.harness_state_dir)
    end

    sandbox.update!(
      status: ManagedSandbox::ARCHIVED,
      archived_at: now,
      archive_reason: reason.to_s,
      finished_at: sandbox.finished_at || now,
      endpoint_url: nil,
      pinned_snapshot_id: nil,
      transcript_preserved_at: transcript_preserved_at || sandbox.transcript_preserved_at
    )
    sandbox
  end

  def self.plugin_surface_for(sandbox)
    return nil unless sandbox&.compute_surface.present?

    surface = ComputeSurfaceRegistry.default.find(sandbox.compute_surface)
    surface&.plugin? ? surface : nil
  end

  def self.reap_idle!(idle_threshold_seconds: nil, now: Time.current)
    explicit_threshold = idle_threshold_seconds.nil? ? nil : idle_threshold_seconds.to_i
    suspended_ids = []

    ManagedSandbox.where(mode: "interactive", status: "running").find_each do |sandbox|
      threshold = if sandbox.idle_timeout_seconds && sandbox.idle_timeout_seconds > 0
        sandbox.idle_timeout_seconds
      elsif explicit_threshold && explicit_threshold > 0
        explicit_threshold
      else
        LifecycleThresholds.resolve(surface: sandbox.compute_surface)[:sandbox_idle_suspend_seconds]
      end
      last_seen = sandbox.last_activity_at || sandbox.started_at || sandbox.created_at
      next unless last_seen

      if last_seen <= now - threshold.seconds
        suspend!(sandbox)
        suspended_ids << sandbox.sandbox_id
      end
    end

    suspended_ids
  end

  def self.reap_archive!(archive_threshold_seconds: nil, now: Time.current, transcript_callback: nil)
    explicit_threshold = archive_threshold_seconds.nil? ? nil : archive_threshold_seconds.to_i
    archived_ids = []

    ManagedSandbox.where(status: ManagedSandbox::SUSPENDED).find_each do |sandbox|
      threshold = if sandbox.archive_timeout_seconds && sandbox.archive_timeout_seconds > 0
        sandbox.archive_timeout_seconds
      elsif explicit_threshold && explicit_threshold > 0
        explicit_threshold
      else
        LifecycleThresholds.resolve(surface: sandbox.compute_surface)[:archive_after_seconds]
      end

      suspended_since = sandbox.suspended_at || sandbox.updated_at || sandbox.created_at
      next unless suspended_since

      if suspended_since <= now - threshold.seconds
        archive!(sandbox, reason: "archive_threshold_exceeded", transcript_callback: transcript_callback)
        archived_ids << sandbox.sandbox_id
      end
    end

    archived_ids
  end

  def self.evict_for_disk_pressure!(
    surface_id:,
    disk_usage_percent:,
    target_percent: nil,
    reclaimed_percent_per_sandbox: nil,
    now: Time.current,
    transcript_callback: nil
  )
    surface = ComputeSurfaceRegistry.default.find(surface_id)
    high_water = LifecycleThresholds.resolve(surface: surface)[:disk_high_water_percent]
    current_usage = disk_usage_percent.to_f
    stop_below = target_percent ? target_percent.to_f : high_water.to_f

    evicted_ids = []
    if current_usage >= high_water.to_f
      candidates = ManagedSandbox
        .where(compute_surface: surface_id, status: ManagedSandbox::SUSPENDED)
        .order(Arel.sql("COALESCE(last_activity_at, suspended_at, created_at) ASC, COALESCE(suspended_at, created_at) ASC, id ASC"))

      candidates.each do |sandbox|
        break if current_usage < stop_below

        archive!(sandbox, reason: "disk_pressure_lru", transcript_callback: transcript_callback)
        evicted_ids << sandbox.sandbox_id

        reclaimed = compute_reclaimed_percent(
          sandbox: sandbox,
          surface: surface,
          override: reclaimed_percent_per_sandbox
        )
        current_usage = [0.0, current_usage - reclaimed].max
      end
    end

    {
      "surface_id" => surface_id,
      "high_water_percent" => high_water,
      "initial_usage_percent" => disk_usage_percent.to_f,
      "remaining_usage_percent" => current_usage.round(2),
      "evicted_sandboxes" => evicted_ids,
      "count" => evicted_ids.length
    }
  end

  def self.durable_transcripts_dir
    base = ENV.fetch("PROVISIONER_DATA_DIR", File.join(Dir.tmpdir, "agent-plane-provisioner"))
    File.join(base, "durable_transcripts")
  end

  def self.durable_transcript_path(sandbox)
    File.join(durable_transcripts_dir, "#{sandbox.session_id}-#{sandbox.sandbox_id}.json")
  end

  def self.preserve_hosted_transcript_for_session!(sandbox, reason: "session_ended", now: Time.current, transcript_callback: nil)
    preserve_hosted_transcript!(sandbox, reason: reason, now: now, transcript_callback: transcript_callback)
  end

  def self.preserve_hosted_transcript!(sandbox, reason:, now:, transcript_callback:)
    source_path = resolve_transcript_source_path(sandbox)
    raw_content = (source_path && File.file?(source_path)) ? File.read(source_path) : nil

    return nil if raw_content.nil? && transcript_callback.nil?

    payload = {
      "sandbox_id" => sandbox.sandbox_id,
      "session_id" => sandbox.session_id,
      "project" => sandbox.project,
      "compartment" => sandbox.compartment,
      "archive_reason" => reason.to_s,
      "preserved_at" => now.utc.iso8601(6),
      "source_path" => source_path,
      "content" => raw_content
    }

    if raw_content
      dest = durable_transcript_path(sandbox)
      FileUtils.mkdir_p(File.dirname(dest))
      File.write(dest, TranscriptCipher.encrypt(JSON.generate(payload)))
    end

    transcript_callback&.call(sandbox, payload)
    now
  end
  private_class_method :preserve_hosted_transcript!

  def self.resolve_transcript_source_path(sandbox)
    return sandbox.transcript_source_path if sandbox.transcript_source_path.present? && File.file?(sandbox.transcript_source_path)

    if sandbox.harness_state_dir.present? && Dir.exist?(sandbox.harness_state_dir)
      HARNESS_TRANSCRIPT_CANDIDATES.each do |filename|
        candidate = File.join(sandbox.harness_state_dir, filename)
        return candidate if File.file?(candidate)
      end
    end

    nil
  end
  private_class_method :resolve_transcript_source_path

  def self.compute_reclaimed_percent(sandbox:, surface:, override:)
    return override.to_f if override && override.to_f > 0

    capacity_mb = surface&.metadata&.dig("disk_capacity_mb")
    if sandbox.disk_usage_mb && sandbox.disk_usage_mb > 0 && capacity_mb && capacity_mb.to_f > 0
      return (sandbox.disk_usage_mb.to_f / capacity_mb.to_f) * 100.0
    end

    DEFAULT_RECLAIMED_PERCENT_PER_SANDBOX
  end
  private_class_method :compute_reclaimed_percent

  def self.clear_live_identity_files!(workspace_dir)
    return unless workspace_dir.present? && Dir.exist?(workspace_dir)

    LIVE_IDENTITY_FILES.each do |filename|
      path = File.join(workspace_dir, filename)
      FileUtils.rm_f(path) if File.exist?(path) || File.symlink?(path)
    end
  end
  private_class_method :clear_live_identity_files!

  def self.run_resume_hook_if_present(workspace_dir)
    resume_path = File.join(workspace_dir, ".agents", "resume")
    return unless File.file?(resume_path)

    SandboxIsolationRunner.run_script(
      workspace_dir: workspace_dir,
      relative_script_path: File.join(".agents", "resume"),
      timeout: RESUME_HOOK_TIMEOUT_SECONDS
    )
  rescue SandboxIsolationRunner::Error, SystemCallError
    nil
  end
  private_class_method :run_resume_hook_if_present
end
