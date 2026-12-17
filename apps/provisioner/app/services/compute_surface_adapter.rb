# frozen_string_literal: true

require "fileutils"
require "open3"
require "timeout"

# Uniform compute surface contract adapter for both built-in surfaces
# (local, nomad, kubernetes) and out-of-process JSON-RPC plugins.
class ComputeSurfaceAdapter
  DEFAULT_EXEC_TIMEOUT_MS = 10_000
  DEFAULT_MAX_OUTPUT_BYTES = 64 * 1024

  attr_reader :surface

  def initialize(surface, workspace_root: nil)
    @surface = surface
    @workspace_root = workspace_root || default_workspace_root
  end

  def capabilities
    {
      "mandatory" => @surface.mandatory_operations,
      "optional" => @surface.optional_operations
    }
  end

  def invoke!(operation:, params: {}, sealed_operation_credential: nil, forbidden_values: [])
    op = operation.to_s.strip.downcase
    unless ComputeSurfaceContract.valid_operation?(op)
      raise ComputeSurfaceContract::StructuredError.new(
        reason_code: "invalid_parameters",
        message: "Unknown compute surface operation '#{op}'.",
        corrective_action: "Use one of the documented compute surface contract operations."
      )
    end

    if ComputeSurfaceContract.optional_operation?(op) && !@surface.supports_operation?(op)
      raise ComputeSurfaceContract::StructuredError.new(
        reason_code: "unsupported_operation",
        message: "Compute surface '#{@surface.id}' does not advertise optional operation '#{op}'.",
        corrective_action: "Select a compute surface that advertises '#{op}' or remove the requirement."
      )
    end

    if @surface.plugin?
      driver = JsonRpcSurfacePluginDriver.new(@surface)
      return driver.call(
        operation: op,
        params: params,
        sealed_operation_credential: sealed_operation_credential,
        forbidden_values: forbidden_values
      )
    end

    invoke_builtin!(op, params.is_a?(Hash) ? params.deep_stringify_keys : {})
  end

  private

  def invoke_builtin!(op, params)
    sandbox_id = params["sandbox_id"].to_s.strip

    case op
    when "create"
      require_sandbox_id!(sandbox_id)
      runtime = params["runtime"].to_s.strip.downcase
      runtime = @surface.runtimes.first.to_s if runtime.empty?
      unless @surface.supports_runtime?(runtime)
        raise ComputeSurfaceContract::StructuredError.new(
          reason_code: "invalid_parameters",
          message: "Surface '#{@surface.id}' does not support runtime '#{runtime}'.",
          corrective_action: "Choose a supported runtime for '#{@surface.id}': #{@surface.runtimes.join(", ")}."
        )
      end

      dir = sandbox_dir(sandbox_id)
      FileUtils.mkdir_p(File.join(dir, "workspace"))
      meta = {
        "sandbox_id" => sandbox_id,
        "surface_id" => @surface.id,
        "surface_kind" => @surface.kind,
        "runtime" => runtime,
        "state" => "running",
        "resources" => params["resources"] || {},
        "identity_bound" => params["identity"].present?
      }
      write_meta(dir, meta)
      meta
    when "state"
      require_sandbox_id!(sandbox_id)
      meta = read_meta(sandbox_dir(sandbox_id))
      if meta.nil?
        {"sandbox_id" => sandbox_id, "surface_id" => @surface.id, "state" => "missing"}
      else
        {"sandbox_id" => sandbox_id, "surface_id" => @surface.id, "state" => meta.fetch("state", "stopped")}
      end
    when "exec_bounded"
      require_sandbox_id!(sandbox_id)
      meta = require_running_sandbox!(sandbox_id)
      command = params["command"]
      unless command.is_a?(Array) && !command.empty? && command.all? { |c| c.is_a?(String) }
        raise ComputeSurfaceContract::StructuredError.new(
          reason_code: "invalid_parameters",
          message: "exec_bounded requires a non-empty command argv array.",
          corrective_action: "Pass command as an array of strings, e.g. [\"/bin/echo\", \"hello\"]."
        )
      end

      timeout_ms = Integer(params.fetch("timeout_ms", DEFAULT_EXEC_TIMEOUT_MS))
      max_output_bytes = Integer(params.fetch("max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES))
      raise ArgumentError, "timeout_ms must be positive" unless timeout_ms > 0
      raise ArgumentError, "max_output_bytes must be positive" unless max_output_bytes > 0

      run_bounded_command(File.join(sandbox_dir(sandbox_id), "workspace"), command, timeout_ms, max_output_bytes)
        .merge("sandbox_id" => sandbox_id, "surface_id" => @surface.id, "runtime" => meta["runtime"])
    when "read_file"
      require_sandbox_id!(sandbox_id)
      require_existing_sandbox!(sandbox_id)
      target = resolve_workspace_path!(sandbox_id, params["path"])
      unless File.file?(target)
        raise ComputeSurfaceContract::StructuredError.new(
          reason_code: "invalid_parameters",
          message: "Workspace file does not exist.",
          corrective_action: "Verify the file path within the sandbox workspace."
        )
      end
      {"sandbox_id" => sandbox_id, "path" => params["path"].to_s, "content" => File.read(target)}
    when "write_file"
      require_sandbox_id!(sandbox_id)
      require_existing_sandbox!(sandbox_id)
      target = resolve_workspace_path!(sandbox_id, params["path"])
      FileUtils.mkdir_p(File.dirname(target))
      content = params["content"].to_s
      File.write(target, content)
      {"sandbox_id" => sandbox_id, "path" => params["path"].to_s, "bytes_written" => content.bytesize}
    when "terminate"
      require_sandbox_id!(sandbox_id)
      dir = sandbox_dir(sandbox_id)
      existed = Dir.exist?(dir)
      FileUtils.rm_rf(dir) if existed
      {"sandbox_id" => sandbox_id, "surface_id" => @surface.id, "state" => "missing", "already_absent" => !existed}
    when "suspend"
      require_sandbox_id!(sandbox_id)
      meta = require_existing_sandbox!(sandbox_id)
      meta["state"] = "stopped"
      meta["identity_bound"] = false
      write_meta(sandbox_dir(sandbox_id), meta)
      {"sandbox_id" => sandbox_id, "surface_id" => @surface.id, "state" => "stopped", "identity_bound" => false}
    when "wake"
      require_sandbox_id!(sandbox_id)
      meta = require_existing_sandbox!(sandbox_id)
      meta["state"] = "running"
      meta["identity_bound"] = true
      write_meta(sandbox_dir(sandbox_id), meta)
      {"sandbox_id" => sandbox_id, "surface_id" => @surface.id, "state" => "running", "identity_bound" => true}
    when "prepare_image", "snapshot", "place_harness", "egress_policy", "preview_tunnel"
      {
        "surface_id" => @surface.id,
        "surface_kind" => @surface.kind,
        "operation" => op,
        "status" => "accepted"
      }
    end
  rescue ArgumentError => e
    raise ComputeSurfaceContract::StructuredError.new(
      reason_code: "invalid_parameters",
      message: e.message,
      corrective_action: "Provide valid parameters for '#{op}'."
    )
  end

  def run_bounded_command(workdir, command, timeout_ms, max_output_bytes)
    timed_out = false
    truncated = false
    stdout_buf = +""
    stderr_buf = +""
    exit_code = nil

    Open3.popen3({"PATH" => JsonRpcSurfacePluginDriver::SAFE_PATH, "HOME" => workdir}, *command, unsetenv_others: true, chdir: workdir) do |stdin, stdout, stderr, wait_thread|
      stdin.close
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + (timeout_ms / 1000.0)
      readers = [stdout, stderr]

      while readers.any?
        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        if remaining <= 0
          timed_out = true
          begin
            Process.kill("KILL", wait_thread.pid)
          rescue Errno::ESRCH, Errno::EPERM
            nil
          end
          break
        end

        ready, = IO.select(readers, nil, nil, [remaining, 0.05].min)
        next unless ready

        ready.each do |io|
          chunk = io.read_nonblock(4096)
          target = (io == stdout) ? stdout_buf : stderr_buf
          budget = max_output_bytes - (stdout_buf.bytesize + stderr_buf.bytesize)
          if budget <= 0
            truncated = true
          elsif chunk.bytesize > budget
            target << chunk.byteslice(0, budget)
            truncated = true
          else
            target << chunk
          end
        rescue IO::WaitReadable
          next
        rescue EOFError
          readers.delete(io)
        end
      end

      status = wait_thread.value
      exit_code = timed_out ? nil : status.exitstatus
    end

    {
      "exit_code" => exit_code,
      "stdout" => stdout_buf,
      "stderr" => stderr_buf,
      "timed_out" => timed_out,
      "truncated" => truncated
    }
  end

  def default_workspace_root
    base = ENV["PROVISIONER_DATA_DIR"].to_s.strip
    base = File.join(Dir.tmpdir, "ap-provisioner-surfaces") if base.empty?
    File.join(base, "surfaces", @surface.id)
  end

  def sandbox_dir(sandbox_id)
    unless /\A[a-zA-Z0-9._-]{1,128}\z/.match?(sandbox_id)
      raise ComputeSurfaceContract::StructuredError.new(
        reason_code: "invalid_parameters",
        message: "Invalid sandbox_id format.",
        corrective_action: "Use an alphanumeric sandbox_id."
      )
    end
    File.join(@workspace_root, sandbox_id)
  end

  def resolve_workspace_path!(sandbox_id, rel_path)
    rel = rel_path.to_s
    raise ArgumentError, "path is required" if rel.empty?

    workspace = File.expand_path(File.join(sandbox_dir(sandbox_id), "workspace"))
    candidate = File.expand_path(rel, workspace)
    unless candidate == workspace || candidate.start_with?("#{workspace}/")
      raise ComputeSurfaceContract::StructuredError.new(
        reason_code: "invalid_parameters",
        message: "Workspace path escapes sandbox root.",
        corrective_action: "Use a relative path inside the sandbox workspace."
      )
    end
    candidate
  end

  def require_sandbox_id!(sandbox_id)
    return unless sandbox_id.empty?

    raise ComputeSurfaceContract::StructuredError.new(
      reason_code: "invalid_parameters",
      message: "sandbox_id is required.",
      corrective_action: "Provide a valid sandbox_id."
    )
  end

  def require_existing_sandbox!(sandbox_id)
    meta = read_meta(sandbox_dir(sandbox_id))
    return meta if meta

    raise ComputeSurfaceContract::StructuredError.new(
      reason_code: "sandbox_not_found",
      message: "Sandbox '#{sandbox_id}' was not found on surface '#{@surface.id}'.",
      corrective_action: "Create the sandbox before invoking workspace operations."
    )
  end

  def require_running_sandbox!(sandbox_id)
    meta = require_existing_sandbox!(sandbox_id)
    return meta if meta["state"] == "running"

    raise ComputeSurfaceContract::StructuredError.new(
      reason_code: "invalid_parameters",
      message: "Sandbox '#{sandbox_id}' is not running (state: #{meta["state"]}).",
      corrective_action: "Wake or create the sandbox before executing commands."
    )
  end

  def write_meta(dir, meta)
    FileUtils.mkdir_p(dir)
    File.write(File.join(dir, "meta.json"), JSON.generate(meta))
  end

  def read_meta(dir)
    path = File.join(dir, "meta.json")
    return nil unless File.file?(path)

    JSON.parse(File.read(path))
  end
end
