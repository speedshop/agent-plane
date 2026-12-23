require "fileutils"
require "json"
require "open3"
require "securerandom"

class SandboxMcpService
  class ToolError < StandardError
    attr_reader :code

    def initialize(code, message)
      super(message)
      @code = code.to_s
    end
  end

  REGISTRY_MUTEX = Mutex.new
  LIVE_PROCESSES = {}

  DEFAULT_EXEC_TIMEOUT = 30
  DEFAULT_WAIT_TIMEOUT = 30
  MAX_TIMEOUT_SECONDS = 300
  POLL_INTERVAL = 0.05

  def self.tool_definitions
    [
      {
        "name" => "create_sandbox",
        "description" => "Start an interactive or one-shot sandbox. If supersede_key is set, cancels any older active sandbox in the same session with that key.",
        "inputSchema" => {
          "type" => "object",
          "properties" => {
            "command" => {"type" => "string", "description" => "Command to run for a one-shot sandbox. Omit for an interactive sandbox."},
            "ref" => {"type" => "string", "description" => "Git ref or scratch snapshot ref to check out."},
            "name" => {"type" => "string", "description" => "Optional human-readable name."},
            "mode" => {"type" => "string", "enum" => %w[interactive oneshot], "description" => "Sandbox mode."},
            "features" => {"type" => "array", "items" => {"type" => "string"}, "description" => "Requested compute features."},
            "resources" => {
              "type" => "object",
              "properties" => {
                "cpus" => {"type" => "number"},
                "memory_mib" => {"type" => "integer"}
              }
            },
            "priority" => {"type" => "string", "description" => "Optional scheduling priority."},
            "runtime" => {"type" => "string", "description" => "Optional sandbox runtime requirement (e.g. smolvm, docker, firecracker)."},
            "skip_setup" => {"type" => "boolean", "description" => "If true, launch the sandbox without running .agents/setup or the project's catalog setup script (useful to diagnose or work around a broken setup script)."},
            "services" => {
              "type" => "array",
              "description" => "Optional declared background services ({name, command, ready_cmd, until}).",
              "items" => {
                "type" => "object",
                "required" => %w[name command],
                "properties" => {
                  "name" => {"type" => "string"},
                  "command" => {"type" => "string"},
                  "ready_cmd" => {"type" => "string"},
                  "until" => {"type" => "string"}
                }
              }
            },
            "snapshot_commit" => {"type" => "string", "description" => "Recorded snapshot commit SHA; setup reruns if target commit differs."},
            "target_commit" => {"type" => "string", "description" => "Target commit SHA to compare against snapshot_commit."},
            "artifacts" => {"type" => "array", "items" => {"type" => "string"}, "description" => "Relative file globs to capture before teardown."},
            "supersede_key" => {"type" => "string", "description" => "Cancel older active sandboxes in this session with the same key."},
            "wait_seconds" => {"type" => "number", "description" => "Wait up to this many seconds for completion before returning."}
          }
        }
      },
      {
        "name" => "list_sandboxes",
        "description" => "List active and recent sandboxes belonging to the calling session.",
        "inputSchema" => {
          "type" => "object",
          "properties" => {
            "state" => {"type" => "string", "description" => "Optional state filter (queued, starting, running, finished, failed, cancelled, active, terminal)."}
          }
        }
      },
      {
        "name" => "cancel_sandbox",
        "description" => "Cancel or destroy a queued or running sandbox.",
        "inputSchema" => {
          "type" => "object",
          "required" => ["sandbox_id"],
          "properties" => {
            "sandbox_id" => {"type" => "string"}
          }
        }
      },
      {
        "name" => "exec",
        "description" => "Run a command inside a running interactive sandbox.",
        "inputSchema" => {
          "type" => "object",
          "required" => ["command"],
          "properties" => {
            "command" => {"type" => "string"},
            "sandbox_id" => {"type" => "string", "description" => "Defaults to the session's default interactive sandbox."},
            "timeout_seconds" => {"type" => "number"}
          }
        }
      },
      {
        "name" => "read_file",
        "description" => "Read a file from a running interactive sandbox workspace.",
        "inputSchema" => {
          "type" => "object",
          "required" => ["path"],
          "properties" => {
            "path" => {"type" => "string"},
            "sandbox_id" => {"type" => "string"},
            "offset" => {"type" => "integer"},
            "limit" => {"type" => "integer"}
          }
        }
      },
      {
        "name" => "write_file",
        "description" => "Write or edit a file in a running interactive sandbox workspace.",
        "inputSchema" => {
          "type" => "object",
          "required" => ["path"],
          "properties" => {
            "path" => {"type" => "string"},
            "content" => {"type" => "string"},
            "sandbox_id" => {"type" => "string"},
            "old_text" => {"type" => "string"},
            "new_text" => {"type" => "string"}
          }
        }
      },
      {
        "name" => "wait_sandbox",
        "description" => "Block until one or more sandboxes reach a terminal state (finished, failed, cancelled).",
        "inputSchema" => {
          "type" => "object",
          "required" => ["sandbox_ids"],
          "properties" => {
            "sandbox_ids" => {"type" => "array", "items" => {"type" => "string"}},
            "timeout_seconds" => {"type" => "number"}
          }
        }
      },
      {
        "name" => "sandbox_logs",
        "description" => "Read live or completed output from a sandbox, with optional tail/offset and until pattern matching.",
        "inputSchema" => {
          "type" => "object",
          "required" => ["sandbox_id"],
          "properties" => {
            "sandbox_id" => {"type" => "string"},
            "tail" => {"type" => "integer"},
            "offset" => {"type" => "integer"},
            "until" => {"type" => "string"},
            "timeout_seconds" => {"type" => "number"}
          }
        }
      },
      {
        "name" => "read_sandbox_artifact",
        "description" => "Read a file captured from a sandbox's declared artifacts before teardown.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[sandbox_id path],
          "properties" => {
            "sandbox_id" => {"type" => "string"},
            "path" => {"type" => "string"}
          }
        }
      }
    ]
  end

  def self.build_instructions(grant)
    lines = ["Sandbox environment contract:"]

    network_desc = format_network_policy(grant["network"])
    lines << "Network policy: #{network_desc}."

    granted_parts = []
    granted_parts << "cpu=#{grant["max_cpus"]}" unless grant["max_cpus"].nil?
    granted_parts << "memory_mib=#{grant["max_memory_mib"]}" unless grant["max_memory_mib"].nil?
    granted_parts << "max_concurrent=#{grant["max_concurrent"]}" unless grant["max_concurrent"].nil?
    features = Array(grant["allowed_features"]).map(&:to_s).reject(&:empty?)
    granted_parts << "allowed_features=#{features.empty? ? "none" : features.join(", ")}"
    lines << "Granted compute bounds: #{granted_parts.join(", ")}."

    requestable = grant["requestable"].is_a?(Hash) && !grant["requestable"].empty? ? grant["requestable"] : nil
    if requestable
      lines << "Requestable compute bounds: #{format_requestable_bounds(requestable)}."
    end

    snapshot_status = grant["snapshot_status"].is_a?(String) && !grant["snapshot_status"].strip.empty? ? grant["snapshot_status"] : "base"
    snapshot_desc = if snapshot_status == "warm"
      "warm (pre-built project snapshot)"
    else
      "#{snapshot_status} (bare base image)"
    end
    lines << "Snapshot status: #{snapshot_desc}."

    if requestable
      lines << "To request higher compute bounds, features, or network access within requestable limits, pass them to create_sandbox (e.g. resources, features)."
    end

    if grant["can_propose_catalog_change"] == true
      lines << "If you need capabilities or dependencies beyond the active grant, you can call propose_catalog_change to propose a catalog update."
    end

    lines << "If workspace startup fails due to a broken .agents/setup or project setup script, you can pass skip_setup: true to create_sandbox to launch a sandbox without running setup."

    lines.join("\n")
  end

  def self.format_network_policy(network)
    return "none" if network.nil?
    return network if network.is_a?(String) && !network.strip.empty?
    return "none" unless network.is_a?(Hash)

    mode = network["mode"].is_a?(String) && !network["mode"].strip.empty? ? network["mode"] : "none"
    details = []
    allow_hosts = Array(network["allow_hosts"]).map(&:to_s).reject(&:empty?)
    allow_patterns = Array(network["allow_patterns"]).map(&:to_s).reject(&:empty?)
    allow_private = Array(network["allow_private"]).map(&:to_s).reject(&:empty?)
    deny_cidrs = Array(network["deny_cidrs"]).map(&:to_s).reject(&:empty?)

    details << "allow_hosts=#{allow_hosts.join(", ")}" unless allow_hosts.empty?
    details << "allow_patterns=#{allow_patterns.join(", ")}" unless allow_patterns.empty?
    details << "allow_private=#{allow_private.join(", ")}" unless allow_private.empty?
    details << "deny_cidrs=#{deny_cidrs.join(", ")}" unless deny_cidrs.empty?

    details.empty? ? mode : "#{mode} (#{details.join("; ")})"
  end

  def self.format_requestable_bounds(requestable)
    parts = []
    cpu = requestable["cpu"] || requestable["cpus"] || requestable["max_cpus"]
    parts << "cpu=#{cpu}" unless cpu.nil?
    mem = requestable["memory_mib"] || requestable["max_memory_mib"]
    parts << "memory_mib=#{mem}" unless mem.nil?
    max_c = requestable["max_concurrent"]
    parts << "max_concurrent=#{max_c}" unless max_c.nil?
    if requestable.key?("network")
      parts << "network=#{format_network_policy(requestable["network"])}"
    end
    feats = requestable["features"] || requestable["allowed_features"]
    if feats.is_a?(Array) && !feats.empty?
      parts << "features=#{feats.map(&:to_s).join(", ")}"
    end
    parts.join(", ")
  end

  def self.workspaces_root
    data_dir = ENV["PROVISIONER_DATA_DIR"].presence || Rails.root.join("storage").to_s
    File.join(data_dir, "workspaces")
  end

  def self.register_process(sandbox_id, pid:, thread:)
    REGISTRY_MUTEX.synchronize do
      LIVE_PROCESSES[sandbox_id] = {pid: pid, thread: thread, cancelled: false}
    end
  end

  def self.cancel_process(sandbox_id)
    entry = REGISTRY_MUTEX.synchronize do
      e = LIVE_PROCESSES[sandbox_id]
      e[:cancelled] = true if e
      e
    end
    return unless entry && entry[:pid]

    kill_process_group(entry[:pid])
  end

  def self.process_cancelled?(sandbox_id)
    REGISTRY_MUTEX.synchronize { LIVE_PROCESSES.dig(sandbox_id, :cancelled) == true }
  end

  def self.unregister_process(sandbox_id)
    REGISTRY_MUTEX.synchronize { LIVE_PROCESSES.delete(sandbox_id) }
  end

  def self.kill_process_group(pid)
    Process.kill("TERM", -pid)
  rescue Errno::ESRCH, Errno::EPERM
    begin
      Process.kill("TERM", pid)
    rescue Errno::ESRCH, Errno::EPERM
      nil
    end
  end

  def self.revoke_session!(session_id)
    cancelled_ids = []
    ManagedSandbox.where(session_id: session_id, status: ManagedSandbox::ACTIVE_STATUSES + [ManagedSandbox::SUSPENDED]).find_each do |sandbox|
      cancel_sandbox_record!(sandbox)
      cancelled_ids << sandbox.sandbox_id
    end
    ScratchGitStore.cleanup_session!(session_id: session_id)
    cancelled_ids
  end

  def self.cancel_sandbox_record!(sandbox)
    cancel_process(sandbox.sandbox_id)
    SandboxServiceManager.stop_services!(sandbox.sandbox_id)
    terminate_plugin_sandbox(sandbox)
    now = Time.current
    preserved_at = SandboxLifecycleService.preserve_hosted_transcript_for_session!(sandbox, reason: "session_ended", now: now)
    if sandbox.active? || sandbox.suspended?
      sandbox.update!(
        status: "cancelled",
        finished_at: now,
        endpoint_url: nil,
        pinned_snapshot_id: nil,
        transcript_preserved_at: preserved_at || sandbox.transcript_preserved_at
      )
    end
    if sandbox.workspace_dir.present? && Dir.exist?(sandbox.workspace_dir)
      FileUtils.rm_rf(sandbox.workspace_dir)
    end
    if sandbox.harness_state_dir.present? && Dir.exist?(sandbox.harness_state_dir)
      FileUtils.rm_rf(sandbox.harness_state_dir)
    end
  end

  def self.terminate_plugin_sandbox(sandbox)
    return unless sandbox.compute_surface.present?

    surface = ComputeSurfaceRegistry.default.find(sandbox.compute_surface)
    return unless surface&.plugin?

    ComputeSurfaceAdapter.new(surface).invoke!(operation: "terminate", params: {"sandbox_id" => sandbox.sandbox_id})
  rescue ComputeSurfaceContract::StructuredError => e
    Rails.logger.warn("Plugin sandbox terminate failed for #{sandbox.sandbox_id} on #{surface.id}: #{e.reason_code}")
  end

  def initialize(grant)
    @grant = grant
    @session_id = grant.fetch("session_id")
  end

  def call_tool(name, arguments = {})
    args = arguments.is_a?(Hash) ? arguments : {}
    case name.to_s
    when "create_sandbox" then create_sandbox(args)
    when "list_sandboxes" then list_sandboxes(args)
    when "cancel_sandbox" then cancel_sandbox(args)
    when "exec" then exec_command(args)
    when "read_file" then read_file(args)
    when "write_file" then write_file(args)
    when "wait_sandbox" then wait_sandbox(args)
    when "sandbox_logs" then sandbox_logs(args)
    when "read_sandbox_artifact" then read_sandbox_artifact(args)
    else
      raise ToolError.new("unknown_tool", "Unknown tool: #{name}")
    end
  end

  private

  def create_sandbox(args)
    command = args["command"].is_a?(String) && !args["command"].empty? ? args["command"] : nil
    mode = if args["mode"].present?
      m = args["mode"].to_s
      raise ToolError.new("invalid_arguments", "Invalid mode: #{m}") unless ManagedSandbox::MODES.include?(m)
      m
    else
      command ? "oneshot" : "interactive"
    end

    if mode == "oneshot" && command.nil?
      raise ToolError.new("invalid_arguments", "command is required for oneshot sandboxes")
    end

    requested_features = Array(args["features"]).map(&:to_s).reject(&:empty?)
    enforce_features!(requested_features)

    requested_resources = args["resources"].is_a?(Hash) ? args["resources"] : {}
    enforce_resources!(requested_resources)

    placement = select_compute_surface!(
      runtime: args["runtime"].presence || @grant["runtime"].presence,
      resources: requested_resources,
      features: requested_features,
      mode: mode
    )
    selected_surface = placement[:surface]

    supersede_key = args["supersede_key"].presence&.to_s
    if supersede_key
      ManagedSandbox.where(
        session_id: @session_id,
        supersede_key: supersede_key,
        status: ManagedSandbox::ACTIVE_STATUSES
      ).find_each do |older|
        self.class.cancel_sandbox_record!(older)
      end
    end

    enforce_max_concurrent!

    has_active_default = ManagedSandbox.where(
      session_id: @session_id,
      is_default: true,
      status: ManagedSandbox::ACTIVE_STATUSES + [ManagedSandbox::SUSPENDED]
    ).exists?

    sandbox_id = if mode == "interactive" && !has_active_default &&
        @grant["default_sandbox_id"].present? &&
        ManagedSandbox.where(sandbox_id: @grant["default_sandbox_id"]).none?
      @grant["default_sandbox_id"].to_s
    else
      SecureRandom.hex(16)
    end

    if selected_surface.plugin?
      return create_plugin_sandbox!(
        sandbox_id: sandbox_id,
        selected_surface: selected_surface,
        mode: mode,
        command: command,
        args: args,
        requested_features: requested_features,
        requested_resources: requested_resources,
        supersede_key: supersede_key,
        has_active_default: has_active_default
      )
    end

    workspace_dir = File.join(self.class.workspaces_root, sandbox_id)
    FileUtils.mkdir_p(workspace_dir)

    git_ref = prepare_workspace!(workspace_dir, requested_ref: args["ref"], mode: mode)
    artifacts_globs = Array(args["artifacts"]).map(&:to_s).reject(&:empty?)
    declared_services = args["services"].is_a?(Array) ? args["services"] : @grant["services"]

    skip_setup = args["skip_setup"] == true
    setup_rerun = if skip_setup
      false
    else
      maybe_rerun_setup!(
        workspace_dir: workspace_dir,
        snapshot_commit: args["snapshot_commit"].presence || @grant["snapshot_commit"].presence,
        target_commit: args["target_commit"].presence || @grant["target_commit"].presence
      )
    end

    started_services = begin
      SandboxServiceManager.start_services!(
        sandbox_id: sandbox_id,
        workspace_dir: workspace_dir,
        declared_services: declared_services
      )
    rescue SandboxServiceManager::ServiceError => e
      FileUtils.rm_rf(workspace_dir)
      raise ToolError.new("service_startup_failed", e.message)
    end

    run_resume_script!(workspace_dir)

    if mode == "interactive"
      sandbox = ManagedSandbox.create!(
        sandbox_id: sandbox_id,
        session_id: @session_id,
        compartment: @grant["compartment"],
        project: @grant["project"],
        repository: @grant["repository"],
        name: args["name"].presence&.to_s,
        mode: "interactive",
        status: "running",
        command: command,
        git_ref: git_ref,
        supersede_key: supersede_key,
        features_json: JSON.generate(requested_features),
        resources_json: JSON.generate(requested_resources),
        priority: args["priority"].presence&.to_s,
        compute_surface: selected_surface.id,
        template_lifecycle_json: @grant["lifecycle"] && JSON.generate(@grant["lifecycle"]),
        services_json: JSON.generate(Array(declared_services)),
        artifacts_globs_json: JSON.generate(artifacts_globs),
        workspace_dir: workspace_dir,
        endpoint_url: "sandbox://#{sandbox_id}",
        is_default: !has_active_default,
        started_at: Time.current,
        last_activity_at: Time.current
      )
      return sandbox.to_api_hash.merge(
        "setup_rerun" => setup_rerun,
        "running_services" => started_services
      )
    end

    sandbox = ManagedSandbox.create!(
      sandbox_id: sandbox_id,
      session_id: @session_id,
      compartment: @grant["compartment"],
      project: @grant["project"],
      repository: @grant["repository"],
      name: args["name"].presence&.to_s,
      mode: "oneshot",
      status: "starting",
      command: command,
      git_ref: git_ref,
      supersede_key: supersede_key,
      features_json: JSON.generate(requested_features),
      resources_json: JSON.generate(requested_resources),
      priority: args["priority"].presence&.to_s,
      compute_surface: selected_surface.id,
      template_lifecycle_json: @grant["lifecycle"] && JSON.generate(@grant["lifecycle"]),
      services_json: JSON.generate(Array(declared_services)),
      artifacts_globs_json: JSON.generate(artifacts_globs),
      workspace_dir: workspace_dir,
      is_default: false,
      started_at: Time.current
    )

    launch_oneshot_thread(sandbox, command, workspace_dir, artifacts_globs)

    wait_seconds = args["wait_seconds"]&.to_f
    if wait_seconds && wait_seconds > 0
      deadline = monotonic_now + [wait_seconds, MAX_TIMEOUT_SECONDS].min
      poll_without_n_plus_one do
        loop do
          ManagedSandbox.uncached { sandbox.reload }
          break if sandbox.terminal?
          break if monotonic_now >= deadline
          sleep POLL_INTERVAL
        end
      end
    end

    ManagedSandbox.uncached { sandbox.reload }.to_api_hash.merge(
      "setup_rerun" => setup_rerun,
      "running_services" => started_services
    )
  end

  def list_sandboxes(args)
    scope = ManagedSandbox.where(session_id: @session_id)
    state = args["state"].presence&.to_s
    if state == "active"
      scope = scope.where(status: ManagedSandbox::ACTIVE_STATUSES)
    elsif state == "terminal"
      scope = scope.where(status: ManagedSandbox::TERMINAL_STATUSES)
    elsif state
      scope = scope.where(status: state)
    end

    records = scope.order(created_at: :desc, id: :desc).to_a
    {"sandboxes" => records.map(&:to_api_hash)}
  end

  def cancel_sandbox(args)
    sandbox_id = args["sandbox_id"].presence&.to_s
    raise ToolError.new("invalid_arguments", "sandbox_id is required") unless sandbox_id

    sandbox = find_session_sandbox!(sandbox_id)
    self.class.cancel_sandbox_record!(sandbox)
    sandbox.reload.to_api_hash
  end

  def exec_command(args)
    command = args["command"].presence&.to_s
    raise ToolError.new("invalid_arguments", "command is required") unless command

    timeout = clamp_timeout(args["timeout_seconds"], DEFAULT_EXEC_TIMEOUT)
    env = session_exec_env
    if (runtime_sandbox_id = resolve_runtime_sandbox_id(args["sandbox_id"]))
      bash_args = {"command" => command}
      bash_args["env"] = env unless env.empty?
      output = call_runtime_tool!(runtime_sandbox_id, {"tool" => "bash", "arguments" => bash_args}, timeout: timeout + 5)
      return {
        "sandbox_id" => runtime_sandbox_id,
        "exit_code" => output["exit_code"].to_i,
        "stdout" => output["stdout"].to_s,
        "stderr" => output["stderr"].to_s
      }
    end

    sandbox = resolve_interactive_sandbox!(args["sandbox_id"])

    if (plugin_surface = plugin_surface_for(sandbox))
      plugin_argv = SandboxIsolationRunner.shell_command_argv(command, env: env)
      result = invoke_plugin_surface!(
        plugin_surface,
        operation: "exec_bounded",
        params: {
          "sandbox_id" => sandbox.sandbox_id,
          "command" => plugin_argv,
          "timeout_ms" => timeout * 1000,
          "max_output_bytes" => 256 * 1024
        }
      )
      raise ToolError.new("timeout", "Command timed out after #{timeout}s") if result["timed_out"]

      return {
        "sandbox_id" => sandbox.sandbox_id,
        "exit_code" => result["exit_code"].to_i,
        "stdout" => result["stdout"].to_s,
        "stderr" => result["stderr"].to_s
      }
    end

    result = SandboxIsolationRunner.exec(
      workspace_dir: sandbox.workspace_dir,
      command: command,
      extra_env: env,
      timeout: timeout
    )

    {
      "sandbox_id" => sandbox.sandbox_id,
      "exit_code" => result[:exit_code],
      "stdout" => result[:stdout],
      "stderr" => result[:stderr]
    }
  rescue SandboxIsolationRunner::TimeoutError => e
    raise ToolError.new("timeout", e.message)
  rescue SandboxIsolationRunner::IsolationUnavailableError => e
    raise ToolError.new("isolation_unavailable", e.message)
  end

  def read_file(args)
    path = args["path"].presence&.to_s
    raise ToolError.new("invalid_arguments", "path is required") unless path

    if (runtime_sandbox_id = resolve_runtime_sandbox_id(args["sandbox_id"]))
      tool_args = {"path" => path}
      tool_args["offset"] = args["offset"].to_i if !args["offset"].nil? && args["offset"].to_i > 0
      tool_args["limit"] = args["limit"].to_i if !args["limit"].nil? && args["limit"].to_i > 0
      output = call_runtime_tool!(runtime_sandbox_id, {"tool" => "read", "arguments" => tool_args})
      if output["exit_code"].to_i != 0
        raise ToolError.new("read_failed", output["stderr"].presence || "Failed to read #{path}")
      end
      content = output["stdout"].to_s
      return {
        "sandbox_id" => runtime_sandbox_id,
        "path" => path,
        "content" => content,
        "size_bytes" => content.bytesize
      }
    end

    sandbox = resolve_interactive_sandbox!(args["sandbox_id"])
    if (plugin_surface = plugin_surface_for(sandbox))
      result = invoke_plugin_surface!(
        plugin_surface,
        operation: "read_file",
        params: {"sandbox_id" => sandbox.sandbox_id, "path" => path}
      )
      content = result["content"].to_s
      size_bytes = content.bytesize
      if !args["offset"].nil? || !args["limit"].nil?
        lines = content.lines
        start_idx = args["offset"] ? [args["offset"].to_i - 1, 0].max : 0
        slice = if args["limit"] && args["limit"].to_i > 0
          lines[start_idx, args["limit"].to_i] || []
        else
          lines[start_idx..] || []
        end
        content = slice.join
      end
      return {
        "sandbox_id" => sandbox.sandbox_id,
        "path" => path,
        "content" => content,
        "size_bytes" => size_bytes
      }
    end

    full_path = confine_path!(sandbox.workspace_dir, path, allow_missing: false)
    raise ToolError.new("not_found", "File not found: #{path}") unless File.file?(full_path)

    content = File.read(full_path)
    size_bytes = File.size(full_path)

    if !args["offset"].nil? || !args["limit"].nil?
      lines = content.lines
      start_idx = args["offset"] ? [args["offset"].to_i - 1, 0].max : 0
      slice = if args["limit"] && args["limit"].to_i > 0
        lines[start_idx, args["limit"].to_i] || []
      else
        lines[start_idx..] || []
      end
      content = slice.join
    end

    {
      "sandbox_id" => sandbox.sandbox_id,
      "path" => path,
      "content" => content,
      "size_bytes" => size_bytes
    }
  end

  def write_file(args)
    path = args["path"].presence&.to_s
    raise ToolError.new("invalid_arguments", "path is required") unless path

    if (runtime_sandbox_id = resolve_runtime_sandbox_id(args["sandbox_id"]))
      tool_payload = if !args["old_text"].nil? || !args["new_text"].nil?
        raise ToolError.new("invalid_arguments", "Both old_text and new_text are required for edit") if args["old_text"].nil? || args["new_text"].nil?
        {"tool" => "edit", "arguments" => {"path" => path, "oldText" => args["old_text"].to_s, "newText" => args["new_text"].to_s}}
      elsif !args["content"].nil?
        {"tool" => "write", "arguments" => {"path" => path, "content" => args["content"].to_s}}
      else
        raise ToolError.new("invalid_arguments", "Either content or old_text+new_text must be provided")
      end
      output = call_runtime_tool!(runtime_sandbox_id, tool_payload)
      if output["exit_code"].to_i != 0
        raise ToolError.new("write_failed", output["stderr"].presence || "Failed to write #{path}")
      end
      return {
        "sandbox_id" => runtime_sandbox_id,
        "path" => path,
        "status" => "written"
      }
    end

    sandbox = resolve_interactive_sandbox!(args["sandbox_id"])
    if (plugin_surface = plugin_surface_for(sandbox))
      new_content = if !args["old_text"].nil? || !args["new_text"].nil?
        raise ToolError.new("invalid_arguments", "Both old_text and new_text are required for edit") if args["old_text"].nil? || args["new_text"].nil?

        existing = invoke_plugin_surface!(
          plugin_surface,
          operation: "read_file",
          params: {"sandbox_id" => sandbox.sandbox_id, "path" => path}
        )["content"].to_s
        old_text = args["old_text"].to_s
        raise ToolError.new("edit_mismatch", "old_text not found in #{path}") unless existing.include?(old_text)

        existing.sub(old_text, args["new_text"].to_s)
      elsif !args["content"].nil?
        args["content"].to_s
      else
        raise ToolError.new("invalid_arguments", "Either content or old_text+new_text must be provided")
      end

      result = invoke_plugin_surface!(
        plugin_surface,
        operation: "write_file",
        params: {"sandbox_id" => sandbox.sandbox_id, "path" => path, "content" => new_content}
      )
      return {
        "sandbox_id" => sandbox.sandbox_id,
        "path" => path,
        "bytes_written" => result["bytes_written"] || new_content.bytesize
      }
    end

    full_path = confine_path!(sandbox.workspace_dir, path, allow_missing: true)

    if !args["old_text"].nil? || !args["new_text"].nil?
      raise ToolError.new("invalid_arguments", "Both old_text and new_text are required for edit") if args["old_text"].nil? || args["new_text"].nil?
      raise ToolError.new("not_found", "File not found: #{path}") unless File.file?(full_path)

      current = File.read(full_path)
      old_text = args["old_text"].to_s
      new_text = args["new_text"].to_s
      raise ToolError.new("edit_mismatch", "old_text not found in #{path}") unless current.include?(old_text)

      updated = current.sub(old_text, new_text)
      File.write(full_path, updated)
    elsif !args["content"].nil?
      FileUtils.mkdir_p(File.dirname(full_path))
      File.write(full_path, args["content"].to_s)
    else
      raise ToolError.new("invalid_arguments", "Either content or old_text+new_text must be provided")
    end

    {
      "sandbox_id" => sandbox.sandbox_id,
      "path" => path,
      "bytes_written" => File.size(full_path)
    }
  end

  def wait_sandbox(args)
    raw_ids = args["sandbox_ids"]
    ids = raw_ids.is_a?(Array) ? raw_ids.map(&:to_s).reject(&:empty?) : Array(raw_ids).map(&:to_s).reject(&:empty?)
    raise ToolError.new("invalid_arguments", "sandbox_ids is required") if ids.empty?

    records = ManagedSandbox.where(session_id: @session_id, sandbox_id: ids).index_by(&:sandbox_id)
    missing = ids.reject { |id| records.key?(id) }
    raise ToolError.new("not_found", "Sandbox not found: #{missing.join(", ")}") if missing.any?

    timeout = clamp_timeout(args["timeout_seconds"], DEFAULT_WAIT_TIMEOUT)
    deadline = monotonic_now + timeout

    ordered = nil
    poll_without_n_plus_one do
      loop do
        current = ManagedSandbox.uncached do
          ManagedSandbox.where(session_id: @session_id, sandbox_id: ids).index_by(&:sandbox_id)
        end
        ordered = ids.map { |id| current.fetch(id) }
        break if ordered.all?(&:terminal?)
        break if monotonic_now >= deadline
        sleep POLL_INTERVAL
      end
    end

    {
      "sandboxes" => ordered.map(&:to_api_hash),
      "timed_out" => !ordered.all?(&:terminal?)
    }
  end

  def sandbox_logs(args)
    sandbox_id = args["sandbox_id"].presence&.to_s
    raise ToolError.new("invalid_arguments", "sandbox_id is required") unless sandbox_id

    sandbox = find_session_sandbox!(sandbox_id)
    until_pattern = args["until"].presence&.to_s
    matched = nil

    if until_pattern
      matcher = begin
        Regexp.new(until_pattern)
      rescue RegexpError
        nil
      end
      timeout = clamp_timeout(args["timeout_seconds"], DEFAULT_WAIT_TIMEOUT)
      deadline = monotonic_now + timeout

      poll_without_n_plus_one do
        loop do
          ManagedSandbox.uncached { sandbox.reload }
          log_text = sandbox.output_log.to_s
          matched = matcher ? matcher.match?(log_text) : log_text.include?(until_pattern)
          break if matched || sandbox.terminal? || monotonic_now >= deadline
          sleep POLL_INTERVAL
        end
      end
    end

    full_log = sandbox.output_log.to_s
    output = full_log
    if !args["offset"].nil?
      byte_offset = [args["offset"].to_i, 0].max
      output = output.byteslice(byte_offset..) || ""
    end
    if args["tail"] && args["tail"].to_i > 0
      output = output.lines.last(args["tail"].to_i).join
    end

    result = {
      "sandbox_id" => sandbox.sandbox_id,
      "status" => sandbox.status,
      "output" => output,
      "next_offset" => full_log.bytesize
    }
    result["matched"] = matched unless until_pattern.nil?
    result
  end

  def read_sandbox_artifact(args)
    sandbox_id = args["sandbox_id"].presence&.to_s
    path = args["path"].presence&.to_s
    raise ToolError.new("invalid_arguments", "sandbox_id and path are required") unless sandbox_id && path

    find_session_sandbox!(sandbox_id)
    ArtifactStore.read_artifact(sandbox_id: sandbox_id, session_id: @session_id, path: path)
  rescue ArtifactStore::NotFound => e
    raise ToolError.new("not_found", e.message)
  rescue ArtifactStore::InvalidPath => e
    raise ToolError.new("invalid_path", e.message)
  end

  def enforce_features!(requested)
    return if requested.empty?

    allowed = Array(@grant["allowed_features"]).map(&:to_s).reject(&:empty?)
    disallowed = requested - allowed
    return if disallowed.empty?

    raise ToolError.new("feature_not_allowed", "Features not allowed by grant: #{disallowed.join(", ")}")
  end

  def enforce_resources!(requested)
    if requested["cpus"] && @grant["max_cpus"] && requested["cpus"].to_f > @grant["max_cpus"].to_f
      raise ToolError.new("resource_limit_exceeded", "Requested cpus (#{requested["cpus"]}) exceeds grant max_cpus (#{@grant["max_cpus"]})")
    end
    if requested["memory_mib"] && @grant["max_memory_mib"] && requested["memory_mib"].to_i > @grant["max_memory_mib"].to_i
      raise ToolError.new("resource_limit_exceeded", "Requested memory_mib (#{requested["memory_mib"]}) exceeds grant max_memory_mib (#{@grant["max_memory_mib"]})")
    end
  end

  def enforce_max_concurrent!
    limit = @grant["max_concurrent"]&.to_i
    return unless limit && limit > 0

    active = ManagedSandbox.where(session_id: @session_id, status: ManagedSandbox::ACTIVE_STATUSES).count
    if active >= limit
      raise ToolError.new("concurrency_limit_exceeded", "Active sandboxes (#{active}) reached max_concurrent (#{limit})")
    end
  end

  def select_compute_surface!(runtime:, resources:, features:, mode: "interactive")
    required_surfaces = Array(@grant["compute_surfaces"] || @grant["required_surfaces"]).map(&:to_s).reject(&:empty?)
    preferred_surfaces = Array(@grant["preferred_surfaces"]).map(&:to_s).reject(&:empty?)
    required_operations = ComputeSurfaceContract.required_operations_for(
      workload: "sandbox",
      mode: mode,
      network: @grant["network"]
    )
    SurfacePlacementService.new.place!(
      workload: "sandbox",
      runtime: runtime,
      resources: resources,
      features: features,
      os: @grant["os"],
      arch: @grant["arch"],
      required_surfaces: required_surfaces,
      preferred_surfaces: preferred_surfaces,
      required_operations: required_operations,
      required_tier: @grant["tier"]
    )
  rescue SurfacePlacementService::NoQualifyingSurfaceError => e
    raise ToolError.new("no_qualifying_surface", e.message)
  end

  def maybe_rerun_setup!(workspace_dir:, snapshot_commit:, target_commit:)
    effective_target = target_commit.presence || resolve_head_commit(workspace_dir)
    if snapshot_commit.present? && effective_target.present? && snapshot_commit.to_s == effective_target.to_s
      return false
    end

    run_workspace_hook!(
      workspace_dir: workspace_dir,
      relative_path: File.join(".agents", "setup"),
      fallback_script: @grant["setup_script"],
      phase: "setup"
    )
  end

  def run_resume_script!(workspace_dir)
    run_workspace_hook!(
      workspace_dir: workspace_dir,
      relative_path: File.join(".agents", "resume"),
      fallback_script: @grant["resume_script"],
      phase: "resume"
    )
  end

  def run_workspace_hook!(workspace_dir:, relative_path:, fallback_script:, phase:)
    repo_script = File.join(workspace_dir, relative_path)
    if File.file?(repo_script)
      result = SandboxIsolationRunner.run_script(
        workspace_dir: workspace_dir,
        relative_script_path: relative_path
      )
      unless result[:exit_code] == 0
        output = [result[:stdout], result[:stderr]].reject(&:empty?).join("\n").strip
        raise ToolError.new("#{phase}_failed", "#{phase} script failed (exit #{result[:exit_code]}): #{output}")
      end
      return true
    end

    if fallback_script.is_a?(String) && !fallback_script.strip.empty?
      result = SandboxIsolationRunner.run_inline_script(
        workspace_dir: workspace_dir,
        script: fallback_script
      )
      unless result[:exit_code] == 0
        output = [result[:stdout], result[:stderr]].reject(&:empty?).join("\n").strip
        raise ToolError.new("#{phase}_failed", "#{phase} fallback script failed (exit #{result[:exit_code]}): #{output}")
      end
      return true
    end

    false
  rescue SandboxIsolationRunner::Error => e
    raise ToolError.new("#{phase}_failed", "#{phase} script failed: #{e.message}")
  end

  def resolve_head_commit(workspace_dir)
    out, status = Open3.capture2("git", "-C", workspace_dir, "rev-parse", "--verify", "HEAD", err: File::NULL)
    return nil unless status.success?

    sha = out.strip
    sha.empty? ? nil : sha
  rescue SystemCallError
    nil
  end

  def prepare_workspace!(workspace_dir, requested_ref:, mode:)
    if requested_ref.present?
      ref = requested_ref.to_s
      if ref.start_with?("refs/scratch/")
        ScratchGitStore.checkout_snapshot!(session_id: @session_id, ref: ref, target_dir: workspace_dir)
      else
        ScratchGitStore.run_git!({}, "git", "-C", workspace_dir, "init", "--quiet")
      end
      return ref
    end

    default_sb = ManagedSandbox.where(
      session_id: @session_id,
      is_default: true,
      status: ManagedSandbox::ACTIVE_STATUSES
    ).order(created_at: :desc).first

    if default_sb && default_sb.workspace_dir.present? && Dir.exist?(default_sb.workspace_dir)
      snap = ScratchGitStore.snapshot_workspace!(session_id: @session_id, workspace_dir: default_sb.workspace_dir)
      ScratchGitStore.checkout_snapshot!(session_id: @session_id, ref: snap[:ref], target_dir: workspace_dir)
      return snap[:ref]
    end

    ScratchGitStore.run_git!({}, "git", "-C", workspace_dir, "init", "--quiet")
    nil
  rescue ScratchGitStore::Error => e
    FileUtils.rm_rf(workspace_dir)
    raise ToolError.new("workspace_error", e.message)
  end

  def session_exec_env
    env = {}
    harness = @grant["harness"]
    model = @grant["model"]
    env["AP_HARNESS"] = harness if harness.is_a?(String) && !harness.strip.empty?
    env["AP_MODEL"] = model if model.is_a?(String) && !model.strip.empty?
    env
  end

  def launch_oneshot_thread(sandbox, command, workspace_dir, artifacts_globs)
    sandbox_id = sandbox.sandbox_id
    extra_env = session_exec_env

    Thread.new do
      begin
        with_db_retry do
          ManagedSandbox.where(sandbox_id: sandbox_id, status: "starting")
            .update_all(status: "running", updated_at: Time.current)
        end

        exit_code = SandboxIsolationRunner.stream_exec(
          workspace_dir: workspace_dir,
          command: command,
          extra_env: extra_env,
          on_start: ->(pid) do
            self.class.register_process(sandbox_id, pid: pid, thread: Thread.current)
            if self.class.process_cancelled?(sandbox_id)
              self.class.kill_process_group(pid)
            end
          end,
          on_chunk: ->(chunk) do
            utf8_chunk = chunk.encode(Encoding::UTF_8, invalid: :replace, undef: :replace)
            with_db_retry do
              ManagedSandbox.where(sandbox_id: sandbox_id).update_all([
                "output_log = COALESCE(output_log, '') || ?, updated_at = ?",
                utf8_chunk,
                Time.current
              ])
            end
          end
        )

        unless self.class.process_cancelled?(sandbox_id)
          manifest = []
          with_db_retry do
            current = ManagedSandbox.find_by(sandbox_id: sandbox_id)
            if current && current.active?
              manifest = ArtifactStore.capture!(
                sandbox: current,
                workspace_dir: workspace_dir,
                globs: artifacts_globs
              )
              FileUtils.rm_rf(workspace_dir) if workspace_dir.present? && Dir.exist?(workspace_dir)
              final_status = exit_code == 0 ? "finished" : "failed"
              ManagedSandbox.where(sandbox_id: sandbox_id, status: ManagedSandbox::ACTIVE_STATUSES).update_all(
                status: final_status,
                exit_code: exit_code,
                artifacts_manifest_json: JSON.generate(manifest),
                finished_at: Time.current,
                updated_at: Time.current
              )
            end
          end
        end
      rescue => e
        with_db_retry do
          ManagedSandbox.where(sandbox_id: sandbox_id, status: ManagedSandbox::ACTIVE_STATUSES).update_all([
            "status = ?, output_log = COALESCE(output_log, '') || ?, finished_at = ?, updated_at = ?",
            "failed",
            "\n[provisioner error] #{e.message}\n",
            Time.current,
            Time.current
          ])
        end
      ensure
        self.class.unregister_process(sandbox_id)
        SandboxServiceManager.stop_services!(sandbox_id)
        FileUtils.rm_rf(workspace_dir) if workspace_dir.present? && Dir.exist?(workspace_dir)
      end
    end
  end

  def with_db_retry(attempts: 8)
    tries = 0
    ActiveRecord::Base.connection_pool.with_connection do
      yield
    end
  rescue ActiveRecord::StatementInvalid => e
    tries += 1
    if tries < attempts && e.message.include?("database is locked")
      sleep 0.05
      retry
    end
    raise
  end

  def find_session_sandbox!(sandbox_id)
    sandbox = ManagedSandbox.find_by(sandbox_id: sandbox_id, session_id: @session_id)
    raise ToolError.new("not_found", "Sandbox not found: #{sandbox_id}") unless sandbox
    sandbox
  end

  def resolve_runtime_sandbox_id(requested_sandbox_id)
    candidate = requested_sandbox_id.presence&.to_s || @grant["default_sandbox_id"].presence&.to_s
    return nil unless candidate && /\A[0-9a-f]{32}\z/.match?(candidate)
    return nil if ManagedSandbox.where(sandbox_id: candidate, session_id: @session_id).exists?
    return nil unless SandboxOperation.where(sandbox_id: candidate).exists?

    candidate
  end

  def call_runtime_tool!(sandbox_id, payload, timeout: 30)
    config = Rails.application.config.x.provisioner
    resp = RuntimeClient.new(config).sandbox_tool(sandbox_id, body: JSON.generate(payload), timeout: timeout)
    unless resp.status == 200
      if resp.status == 409
        detail = extract_runtime_error_detail(resp.body)
        suffix = detail ? " (#{detail})" : ""
        raise ToolError.new(
          "sandbox_unavailable",
          "Interactive sandbox #{sandbox_id} is no longer running#{suffix}. It may have crashed, OOMed, or been suspended; call create_sandbox to start a fresh sandbox or retry."
        )
      end
      raise ToolError.new("runtime_error", "Runtime sandbox tool call returned HTTP #{resp.status}")
    end
    JSON.parse(resp.body)
  rescue JSON::ParserError
    raise ToolError.new("runtime_error", "Invalid JSON response from runtime sandbox tool endpoint")
  end

  def extract_runtime_error_detail(raw_body)
    return nil if raw_body.nil? || raw_body.strip.empty?

    parsed = JSON.parse(raw_body)
    return nil unless parsed.is_a?(Hash)

    parts = [parsed["error"], parsed["detail"]].filter_map do |value|
      value.is_a?(String) && !value.strip.empty? ? value.strip : nil
    end
    parts.empty? ? nil : parts.join(": ")
  rescue JSON::ParserError
    nil
  end

  def resolve_interactive_sandbox!(sandbox_id)
    sandbox = if sandbox_id.present?
      find_session_sandbox!(sandbox_id.to_s)
    else
      ManagedSandbox.where(
        session_id: @session_id,
        is_default: true,
        status: ["running", ManagedSandbox::SUSPENDED]
      ).order(created_at: :desc).first ||
        raise(ToolError.new("not_found", "No running default interactive sandbox for session"))
    end

    if sandbox.suspended?
      begin
        sandbox = SandboxLifecycleService.wake!(sandbox)
      rescue SandboxLifecycleService::WorkspaceMissing => e
        raise ToolError.new("workspace_missing", e.message)
      rescue SandboxLifecycleService::InvalidState => e
        raise ToolError.new("invalid_state", e.message)
      end
    end

    raise ToolError.new("invalid_state", "Sandbox #{sandbox.sandbox_id} is not running (status: #{sandbox.status})") unless sandbox.status == "running"
    unless plugin_surface_for(sandbox)
      raise ToolError.new("workspace_missing", "Workspace directory is unavailable") unless sandbox.workspace_dir.present? && Dir.exist?(sandbox.workspace_dir)
    end

    sandbox.touch_activity!
    sandbox
  end

  def plugin_surface_for(sandbox)
    return nil unless sandbox&.compute_surface.present?

    surface = ComputeSurfaceRegistry.default.find(sandbox.compute_surface)
    surface&.plugin? ? surface : nil
  end

  def invoke_plugin_surface!(surface, operation:, params:)
    ComputeSurfaceAdapter.new(surface).invoke!(operation: operation, params: params)
  rescue ComputeSurfaceContract::StructuredError => e
    raise ToolError.new(e.reason_code, e.safe_message)
  end

  def create_plugin_sandbox!(sandbox_id:, selected_surface:, mode:, command:, args:, requested_features:, requested_resources:, supersede_key:, has_active_default:)
    artifacts_globs = Array(args["artifacts"]).map(&:to_s).reject(&:empty?)
    declared_services = args["services"].is_a?(Array) ? args["services"] : @grant["services"]
    expires_at = @grant["expires_at"] ? Time.at(@grant["expires_at"].to_i) : (Time.current + 3600)

    invoke_plugin_surface!(
      selected_surface,
      operation: "create",
      params: {
        "sandbox_id" => sandbox_id,
        "identity" => sandbox_id,
        "runtime" => args["runtime"].presence || @grant["runtime"].presence || selected_surface.runtimes.first,
        "resources" => requested_resources,
        "expires_at" => expires_at.to_i,
        "repository" => @grant["repository"],
        "ref" => args["ref"]
      }.compact
    )

    skip_setup = args["skip_setup"] == true
    setup_rerun = false
    if !skip_setup && @grant["setup_script"].present?
      res = invoke_plugin_surface!(
        selected_surface,
        operation: "exec_bounded",
        params: {
          "sandbox_id" => sandbox_id,
          "command" => ["/bin/sh", "-c", @grant["setup_script"]],
          "timeout_ms" => 300_000,
          "max_output_bytes" => 256 * 1024,
          "expires_at" => expires_at.to_i
        }
      )
      raise ToolError.new("setup_failed", "setup script failed (exit #{res["exit_code"]})") unless res["exit_code"].to_i == 0
      setup_rerun = true
    end

    if @grant["resume_script"].present?
      res = invoke_plugin_surface!(
        selected_surface,
        operation: "exec_bounded",
        params: {
          "sandbox_id" => sandbox_id,
          "command" => ["/bin/sh", "-c", @grant["resume_script"]],
          "timeout_ms" => 120_000,
          "max_output_bytes" => 256 * 1024,
          "expires_at" => expires_at.to_i
        }
      )
      raise ToolError.new("resume_failed", "resume script failed (exit #{res["exit_code"]})") unless res["exit_code"].to_i == 0
    end

    if mode == "interactive"
      sandbox = ManagedSandbox.create!(
        sandbox_id: sandbox_id,
        session_id: @session_id,
        compartment: @grant["compartment"],
        project: @grant["project"],
        repository: @grant["repository"],
        name: args["name"].presence&.to_s,
        mode: "interactive",
        status: "running",
        command: command,
        git_ref: args["ref"],
        supersede_key: supersede_key,
        features_json: JSON.generate(requested_features),
        resources_json: JSON.generate(requested_resources),
        priority: args["priority"].presence&.to_s,
        compute_surface: selected_surface.id,
        template_lifecycle_json: @grant["lifecycle"] && JSON.generate(@grant["lifecycle"]),
        services_json: JSON.generate(Array(declared_services)),
        artifacts_globs_json: JSON.generate(artifacts_globs),
        workspace_dir: nil,
        endpoint_url: "sandbox://#{sandbox_id}",
        is_default: !has_active_default,
        started_at: Time.current,
        last_activity_at: Time.current,
        expires_at: expires_at
      )
      return sandbox.to_api_hash.merge("setup_rerun" => setup_rerun, "running_services" => [])
    end

    sandbox = ManagedSandbox.create!(
      sandbox_id: sandbox_id,
      session_id: @session_id,
      compartment: @grant["compartment"],
      project: @grant["project"],
      repository: @grant["repository"],
      name: args["name"].presence&.to_s,
      mode: "oneshot",
      status: "starting",
      command: command,
      git_ref: args["ref"],
      supersede_key: supersede_key,
      features_json: JSON.generate(requested_features),
      resources_json: JSON.generate(requested_resources),
      priority: args["priority"].presence&.to_s,
      compute_surface: selected_surface.id,
      template_lifecycle_json: @grant["lifecycle"] && JSON.generate(@grant["lifecycle"]),
      services_json: JSON.generate(Array(declared_services)),
      artifacts_globs_json: JSON.generate(artifacts_globs),
      workspace_dir: nil,
      is_default: false,
      started_at: Time.current,
      expires_at: expires_at
    )

    launch_plugin_oneshot_thread(sandbox, selected_surface, command, artifacts_globs)

    wait_seconds = args["wait_seconds"]&.to_f
    if wait_seconds && wait_seconds > 0
      deadline = monotonic_now + [wait_seconds, MAX_TIMEOUT_SECONDS].min
      poll_without_n_plus_one do
        loop do
          ManagedSandbox.uncached { sandbox.reload }
          break if sandbox.terminal?
          break if monotonic_now >= deadline
          sleep POLL_INTERVAL
        end
      end
    end

    ManagedSandbox.uncached { sandbox.reload }.to_api_hash.merge("setup_rerun" => setup_rerun, "running_services" => [])
  end

  def launch_plugin_oneshot_thread(sandbox, surface, command, artifacts_globs)
    sandbox_id = sandbox.sandbox_id
    Thread.new do
      terminated = false
      begin
        with_db_retry do
          ManagedSandbox.where(sandbox_id: sandbox_id, status: "starting")
            .update_all(status: "running", updated_at: Time.current)
        end

        adapter = ComputeSurfaceAdapter.new(surface)
        res = adapter.invoke!(
          operation: "exec_bounded",
          params: {
            "sandbox_id" => sandbox_id,
            "command" => SandboxIsolationRunner.shell_command_argv(command),
            "timeout_ms" => MAX_TIMEOUT_SECONDS * 1000,
            "max_output_bytes" => 256 * 1024
          }
        )
        combined = [res["stdout"].to_s, res["stderr"].to_s].reject(&:empty?).join
        exit_code = res["exit_code"].to_i

        manifest = []
        current = with_db_retry { ManagedSandbox.find_by(sandbox_id: sandbox_id) }
        if current && current.active?
          manifest = capture_plugin_artifacts(current, surface, adapter, artifacts_globs)
        end
        begin
          adapter.invoke!(operation: "terminate", params: {"sandbox_id" => sandbox_id})
          terminated = true
        rescue ComputeSurfaceContract::StructuredError
          nil
        end

        with_db_retry do
          final_status = exit_code == 0 ? "finished" : "failed"
          ManagedSandbox.where(sandbox_id: sandbox_id, status: ManagedSandbox::ACTIVE_STATUSES).update_all(
            status: final_status,
            exit_code: exit_code,
            output_log: combined,
            artifacts_manifest_json: JSON.generate(manifest),
            finished_at: Time.current,
            updated_at: Time.current
          )
        end
      rescue => e
        unless terminated
          begin
            ComputeSurfaceAdapter.new(surface).invoke!(operation: "terminate", params: {"sandbox_id" => sandbox_id})
            terminated = true
          rescue ComputeSurfaceContract::StructuredError
            nil
          end
        end
        with_db_retry do
          ManagedSandbox.where(sandbox_id: sandbox_id, status: ManagedSandbox::ACTIVE_STATUSES).update_all(
            status: "failed",
            output_log: "\n[provisioner error] #{e.message}\n",
            finished_at: Time.current,
            updated_at: Time.current
          )
        end
      ensure
        unless terminated
          begin
            ComputeSurfaceAdapter.new(surface).invoke!(operation: "terminate", params: {"sandbox_id" => sandbox_id})
          rescue ComputeSurfaceContract::StructuredError
            nil
          end
        end
      end
    end
  end

  def capture_plugin_artifacts(sandbox, surface, adapter, globs)
    return [] if globs.empty? || !surface.supports_operation?("read_file")

    Dir.mktmpdir("ap-plugin-artifacts-") do |stage_dir|
      globs.each do |rel_path|
        next if rel_path.include?("*") || rel_path.include?("?")
        next if rel_path.include?("\0") || rel_path.start_with?("/") || rel_path.split("/").include?("..")

        file_res = adapter.invoke!(operation: "read_file", params: {"sandbox_id" => sandbox.sandbox_id, "path" => rel_path})
        target = File.join(stage_dir, rel_path)
        FileUtils.mkdir_p(File.dirname(target))
        File.write(target, file_res["content"].to_s)
      rescue ComputeSurfaceContract::StructuredError
        next
      end
      ArtifactStore.capture!(sandbox: sandbox, workspace_dir: stage_dir, globs: globs)
    end
  end

  def confine_path!(workspace_dir, rel_path, allow_missing:)
    if rel_path.include?("\0") || rel_path.start_with?("/") || rel_path.split("/").include?("..")
      raise ToolError.new("invalid_path", "Path escapes workspace root: #{rel_path}")
    end

    workspace_real = File.realpath(workspace_dir)
    candidate = File.expand_path(rel_path, workspace_real)
    unless candidate.start_with?("#{workspace_real}/")
      raise ToolError.new("invalid_path", "Path escapes workspace root: #{rel_path}")
    end

    if File.exist?(candidate) || File.symlink?(candidate)
      begin
        real_target = File.realpath(candidate)
        unless real_target.start_with?("#{workspace_real}/")
          raise ToolError.new("invalid_path", "Symlink escapes workspace root: #{rel_path}")
        end
      rescue Errno::ENOENT
        raise ToolError.new("not_found", "File not found: #{rel_path}") unless allow_missing
      end
    else
      raise ToolError.new("not_found", "File not found: #{rel_path}") unless allow_missing
      ancestor = File.dirname(candidate)
      while ancestor != workspace_real && ancestor.start_with?("#{workspace_real}/")
        if File.exist?(ancestor) || File.symlink?(ancestor)
          real_ancestor = File.realpath(ancestor)
          unless real_ancestor == workspace_real || real_ancestor.start_with?("#{workspace_real}/")
            raise ToolError.new("invalid_path", "Parent directory symlink escapes workspace root: #{rel_path}")
          end
          break
        end
        ancestor = File.dirname(ancestor)
      end
    end

    candidate
  end

  def clamp_timeout(value, default)
    return default if value.nil?
    t = value.to_f
    return default if t <= 0
    [t, MAX_TIMEOUT_SECONDS].min
  end

  def monotonic_now
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def poll_without_n_plus_one(&block)
    defined?(Prosopite) ? Prosopite.pause(&block) : yield
  end
end
