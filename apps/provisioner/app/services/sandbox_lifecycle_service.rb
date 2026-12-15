require "fileutils"
require "open3"
require "securerandom"

class SandboxLifecycleService
  class Error < StandardError; end
  class InvalidState < Error; end
  class WorkspaceMissing < Error; end

  DEFAULT_IDLE_THRESHOLD_SECONDS = 900
  RESUME_HOOK_TIMEOUT_SECONDS = 30
  LIVE_IDENTITY_FILES = %w[.agent-plane-identity .sandbox-token].freeze

  def self.suspend!(sandbox)
    if sandbox.terminal?
      raise InvalidState, "Cannot suspend sandbox #{sandbox.sandbox_id} in terminal state #{sandbox.status}"
    end
    return sandbox if sandbox.suspended?

    SandboxMcpService.cancel_process(sandbox.sandbox_id)
    clear_live_identity_files!(sandbox.workspace_dir)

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
    unless sandbox.workspace_dir.present? && Dir.exist?(sandbox.workspace_dir)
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

    run_resume_hook_if_present(sandbox.workspace_dir)
    sandbox
  end

  def self.archive!(sandbox)
    SandboxMcpService.cancel_process(sandbox.sandbox_id)

    if sandbox.workspace_dir.present? && Dir.exist?(sandbox.workspace_dir)
      FileUtils.rm_rf(sandbox.workspace_dir)
    end

    now = Time.current
    sandbox.update!(
      status: ManagedSandbox::ARCHIVED,
      archived_at: now,
      finished_at: sandbox.finished_at || now,
      endpoint_url: nil
    )
    sandbox
  end

  def self.reap_idle!(idle_threshold_seconds: DEFAULT_IDLE_THRESHOLD_SECONDS, now: Time.current)
    default_threshold = idle_threshold_seconds.to_i
    suspended_ids = []

    ManagedSandbox.where(mode: "interactive", status: "running").find_each do |sandbox|
      threshold = if sandbox.idle_timeout_seconds && sandbox.idle_timeout_seconds > 0
        sandbox.idle_timeout_seconds
      else
        default_threshold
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

    Open3.popen2e("/bin/sh", resume_path, chdir: workspace_dir, pgroup: true) do |stdin, output_io, wait_thread|
      stdin.close
      reader = Thread.new { output_io.read }
      unless wait_thread.join(RESUME_HOOK_TIMEOUT_SECONDS)
        SandboxMcpService.kill_process_group(wait_thread.pid)
        wait_thread.join(1)
      end
      reader.join(0.5)
    end
  rescue SystemCallError
    nil
  end
  private_class_method :run_resume_hook_if_present
end
