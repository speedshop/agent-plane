# frozen_string_literal: true

require "fileutils"
require "open3"
require "rbconfig"
require "tmpdir"

class SandboxIsolationRunner
  class Error < StandardError; end
  class IsolationUnavailableError < Error; end
  class TimeoutError < Error; end
  class InvalidPathError < Error; end

  DEFAULT_TIMEOUT = 30
  DOCKER_DEFAULT_IMAGE = "mirror.gcr.io/library/debian:bookworm-slim"

  BLOCKED_ENV_KEYS = %w[
    BASH_ENV
    DYLD_FALLBACK_LIBRARY_PATH
    DYLD_INSERT_LIBRARIES
    DYLD_LIBRARY_PATH
    ENV
    IFS
    LD_AUDIT
    LD_LIBRARY_PATH
    LD_PRELOAD
  ].freeze

  LINUX_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  DARWIN_PATH = "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
  BASH_PATH = "/bin/bash"
  SH_PATH = "/bin/sh"
  SHELL_EXEC_WRAPPER = 'if [ -x /bin/bash ]; then SHELL=/bin/bash exec /bin/bash -c "$1"; else exec /bin/sh -c "$1"; fi'

  PROBE_MUTEX = Mutex.new

  class << self
    def reset!
      PROBE_MUTEX.synchronize do
        @cached_backend = nil
        @bwrap_supports_proc = nil
      end
    end

    def backend
      requested = ENV["PROVISIONER_SANDBOX_ISOLATION"].to_s.strip.downcase
      return resolve_explicit_backend(requested) unless requested.empty? || requested == "auto"

      PROBE_MUTEX.synchronize do
        @cached_backend ||= detect_backend!
      end
    end

    def shell_command_argv(command, env: {})
      argv = [SH_PATH, "-c", SHELL_EXEC_WRAPPER, "sh", command.to_s]
      return argv if env.nil? || env.empty?

      ["/usr/bin/env", *env.map { |k, v| "#{k}=#{v}" }, *argv]
    end

    def exec(workspace_dir:, command:, working_dir: nil, extra_env: {}, stdin_data: nil, timeout: DEFAULT_TIMEOUT)
      real_ws, real_wd = resolve_workspace_dirs!(workspace_dir, working_dir)
      sanitized_env = sanitize_extra_env!(extra_env)
      guest_argv, shell_env = agent_shell_invocation(command, sanitized_env)

      with_sandbox_tmp do |tmp_dir|
        spawn_env, argv, spawn_opts = build_invocation(
          workspace_dir: real_ws,
          working_dir: real_wd,
          guest_argv: guest_argv,
          extra_env: shell_env,
          tmp_dir: tmp_dir
        )

        stdout_str = +""
        stderr_str = +""
        exit_code = nil

        Open3.popen3(spawn_env, *argv, **spawn_opts, pgroup: true) do |stdin, stdout, stderr, wait_thread|
          if stdin_data
            begin
              stdin.write(stdin_data)
            rescue Errno::EPIPE
              nil
            end
          end
          stdin.close

          out_reader = Thread.new { stdout.read }
          err_reader = Thread.new { stderr.read }

          unless wait_thread.join(timeout)
            terminate_process_group(wait_thread.pid)
            wait_thread.join(1)
            force_kill_process_group(wait_thread.pid)
            out_reader.join(0.5)
            err_reader.join(0.5)
            raise TimeoutError, "Command timed out after #{timeout}s"
          end

          stdout_str = out_reader.value.to_s
          stderr_str = err_reader.value.to_s
          exit_code = wait_thread.value.exitstatus || 125
        end

        {
          exit_code: exit_code,
          stdout: stdout_str,
          stderr: stderr_str
        }
      end
    end

    def run_script(workspace_dir:, relative_script_path:, extra_env: {}, timeout: DEFAULT_TIMEOUT)
      real_ws, = resolve_workspace_dirs!(workspace_dir, nil)
      rel = confine_relative_path!(real_ws, relative_script_path)
      guest_script = (backend == :seatbelt) ? File.join(real_ws, rel) : "/workspace/#{rel}"
      sanitized_env = sanitize_extra_env!(extra_env)

      with_sandbox_tmp do |tmp_dir|
        spawn_env, argv, spawn_opts = build_invocation(
          workspace_dir: real_ws,
          working_dir: real_ws,
          guest_argv: ["/bin/sh", guest_script],
          extra_env: sanitized_env,
          tmp_dir: tmp_dir
        )

        stdout_str = +""
        stderr_str = +""
        exit_code = nil

        Open3.popen3(spawn_env, *argv, **spawn_opts, pgroup: true) do |stdin, stdout, stderr, wait_thread|
          stdin.close
          out_reader = Thread.new { stdout.read }
          err_reader = Thread.new { stderr.read }

          unless wait_thread.join(timeout)
            terminate_process_group(wait_thread.pid)
            wait_thread.join(1)
            force_kill_process_group(wait_thread.pid)
            out_reader.join(0.5)
            err_reader.join(0.5)
            raise TimeoutError, "Script timed out after #{timeout}s"
          end

          stdout_str = out_reader.value.to_s
          stderr_str = err_reader.value.to_s
          exit_code = wait_thread.value.exitstatus || 125
        end

        {
          exit_code: exit_code,
          stdout: stdout_str,
          stderr: stderr_str
        }
      end
    end

    def run_inline_script(workspace_dir:, script:, extra_env: {}, timeout: DEFAULT_TIMEOUT)
      real_ws, = resolve_workspace_dirs!(workspace_dir, nil)
      sanitized_env = sanitize_extra_env!(extra_env)

      with_sandbox_tmp do |tmp_dir|
        spawn_env, argv, spawn_opts = build_invocation(
          workspace_dir: real_ws,
          working_dir: real_ws,
          guest_argv: ["/bin/sh", "-e"],
          extra_env: sanitized_env,
          tmp_dir: tmp_dir
        )

        stdout_str = +""
        stderr_str = +""
        exit_code = nil

        Open3.popen3(spawn_env, *argv, **spawn_opts, pgroup: true) do |stdin, stdout, stderr, wait_thread|
          begin
            stdin.write(script.to_s)
          rescue Errno::EPIPE
            nil
          end
          stdin.close

          out_reader = Thread.new { stdout.read }
          err_reader = Thread.new { stderr.read }

          unless wait_thread.join(timeout)
            terminate_process_group(wait_thread.pid)
            wait_thread.join(1)
            force_kill_process_group(wait_thread.pid)
            out_reader.join(0.5)
            err_reader.join(0.5)
            raise TimeoutError, "Script timed out after #{timeout}s"
          end

          stdout_str = out_reader.value.to_s
          stderr_str = err_reader.value.to_s
          exit_code = wait_thread.value.exitstatus || 125
        end

        {
          exit_code: exit_code,
          stdout: stdout_str,
          stderr: stderr_str
        }
      end
    end

    def stream_exec(workspace_dir:, command:, working_dir: nil, extra_env: {}, on_start: nil, on_chunk: nil)
      real_ws, real_wd = resolve_workspace_dirs!(workspace_dir, working_dir)
      sanitized_env = sanitize_extra_env!(extra_env)
      guest_argv, shell_env = agent_shell_invocation(command, sanitized_env)

      with_sandbox_tmp do |tmp_dir|
        spawn_env, argv, spawn_opts = build_invocation(
          workspace_dir: real_ws,
          working_dir: real_wd,
          guest_argv: guest_argv,
          extra_env: shell_env,
          tmp_dir: tmp_dir
        )

        exit_code = nil
        Open3.popen2e(spawn_env, *argv, **spawn_opts, pgroup: true) do |stdin, output_io, wait_thread|
          stdin.close
          on_start&.call(wait_thread.pid)

          loop do
            chunk = output_io.readpartial(4096)
            next if chunk.empty?

            on_chunk&.call(chunk)
          rescue EOFError, IOError
            break
          end

          exit_code = wait_thread.value.exitstatus || 125
        end

        exit_code
      end
    end

    def spawn_background(workspace_dir:, working_dir: nil, command:, extra_env: {}, log_path:)
      real_ws, real_wd = resolve_workspace_dirs!(workspace_dir, working_dir)
      sanitized_env = sanitize_extra_env!(extra_env)
      guest_argv, shell_env = agent_shell_invocation(command, sanitized_env)

      tmp_dir = File.join(real_ws, ".ap-services", "tmp")
      FileUtils.mkdir_p(tmp_dir)

      spawn_env, argv, spawn_opts = build_invocation(
        workspace_dir: real_ws,
        working_dir: real_wd,
        guest_argv: guest_argv,
        extra_env: shell_env,
        tmp_dir: tmp_dir
      )

      pid = Process.spawn(
        spawn_env,
        *argv,
        **spawn_opts,
        pgroup: true,
        in: File::NULL,
        out: [log_path, "a"],
        err: [log_path, "a"]
      )
      Process.detach(pid)
      pid
    end

    private

    def agent_shell_invocation(command, sanitized_env)
      if backend == :docker
        return [shell_command_argv(command), sanitized_env]
      end

      if File.executable?(BASH_PATH)
        [[BASH_PATH, "-c", command.to_s], {"SHELL" => BASH_PATH}.merge(sanitized_env)]
      else
        [[SH_PATH, "-c", command.to_s], sanitized_env]
      end
    end

    def resolve_explicit_backend(name)
      case name
      when "bwrap"
        raise IsolationUnavailableError, "bwrap isolation backend is unavailable on this host" unless bwrap_available?
        :bwrap
      when "seatbelt"
        raise IsolationUnavailableError, "seatbelt (/usr/bin/sandbox-exec) isolation backend is unavailable on this host" unless seatbelt_available?
        :seatbelt
      when "docker"
        raise IsolationUnavailableError, "docker isolation backend is unavailable on this host" unless docker_available?
        :docker
      else
        raise IsolationUnavailableError, "Unsupported PROVISIONER_SANDBOX_ISOLATION backend: #{name.inspect} (valid: auto, bwrap, seatbelt, docker)"
      end
    end

    def detect_backend!
      case host_os
      when "linux"
        return :bwrap if bwrap_available?
        return :docker if docker_available?
      when "darwin"
        return :seatbelt if seatbelt_available?
        return :docker if docker_available?
      end

      raise IsolationUnavailableError,
        "No isolated sandbox runtime backend available (checked bwrap, seatbelt, docker); refusing unisolated host execution"
    end

    def host_os
      case RbConfig::CONFIG["host_os"]
      when /darwin/i then "darwin"
      when /linux/i then "linux"
      else RbConfig::CONFIG["host_os"].to_s.downcase
      end
    end

    def bwrap_path
      @bwrap_path ||= find_executable("bwrap")
    end

    def docker_path
      @docker_path ||= find_executable("docker")
    end

    def seatbelt_available?
      host_os == "darwin" && File.executable?("/usr/bin/sandbox-exec")
    end

    def bwrap_available?
      return false unless host_os == "linux"
      bin = bwrap_path
      return false unless bin

      probe_bwrap!(bin)
    end

    def probe_bwrap!(bin)
      base_args = [
        "--unshare-user",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-net",
        "--unshare-pid",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/bin", "/bin",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--clearenv",
        "--setenv", "PATH", LINUX_PATH
      ]

      _out, status = Open3.capture2e(bin, *base_args, "--proc", "/proc", "/bin/true")
      if status.success?
        @bwrap_supports_proc = true
        return true
      end

      _out2, status2 = Open3.capture2e(bin, *base_args, "/bin/true")
      if status2.success?
        @bwrap_supports_proc = false
        return true
      end

      false
    rescue SystemCallError
      false
    end

    def docker_available?
      bin = docker_path
      return false unless bin

      _out, status = Open3.capture2e(bin, "info", "--format", "{{.ServerVersion}}")
      status.success?
    rescue SystemCallError
      false
    end

    def find_executable(name)
      ENV.fetch("PATH", "/usr/local/bin:/usr/bin:/bin").split(File::PATH_SEPARATOR).each do |dir|
        next if dir.empty?

        candidate = File.join(dir, name)
        return candidate if File.file?(candidate) && File.executable?(candidate)
      end
      nil
    end

    def build_invocation(workspace_dir:, working_dir:, guest_argv:, extra_env:, tmp_dir:)
      case backend
      when :bwrap
        build_bwrap_invocation(workspace_dir:, working_dir:, guest_argv:, extra_env:)
      when :seatbelt
        build_seatbelt_invocation(workspace_dir:, working_dir:, guest_argv:, extra_env:, tmp_dir:)
      when :docker
        build_docker_invocation(workspace_dir:, working_dir:, guest_argv:, extra_env:)
      else
        raise IsolationUnavailableError, "Unsupported isolation backend: #{backend.inspect}"
      end
    end

    def build_bwrap_invocation(workspace_dir:, working_dir:, guest_argv:, extra_env:)
      guest_wd = guest_working_dir(workspace_dir, working_dir)
      args = [
        bwrap_path,
        "--unshare-user",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-net",
        "--unshare-pid",
        "--die-with-parent",
        "--new-session",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/bin", "/bin",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/sbin", "/sbin",
        "--ro-bind-try", "/etc/alternatives", "/etc/alternatives",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--bind", workspace_dir, "/workspace",
        "--chdir", guest_wd,
        "--clearenv",
        "--setenv", "PATH", LINUX_PATH,
        "--setenv", "HOME", "/workspace",
        "--setenv", "TMPDIR", "/tmp",
        "--setenv", "LC_ALL", "C"
      ]
      args.push("--proc", "/proc") if @bwrap_supports_proc

      extra_env.each do |k, v|
        args.push("--setenv", k, v)
      end

      args.push("--", *guest_argv)
      [{}, args, {unsetenv_others: true}]
    end

    def build_seatbelt_invocation(workspace_dir:, working_dir:, guest_argv:, extra_env:, tmp_dir:)
      real_tmp = File.realpath(tmp_dir)
      denied_roots = seatbelt_denied_roots(workspace_dir)
      profile = seatbelt_profile(
        workspace_dir: workspace_dir,
        tmp_dir: real_tmp,
        denied_roots: denied_roots
      )

      env = {
        "PATH" => DARWIN_PATH,
        "HOME" => workspace_dir,
        "TMPDIR" => real_tmp,
        "LC_ALL" => "C"
      }.merge(extra_env)

      argv = ["/usr/bin/sandbox-exec", "-p", profile, *guest_argv]
      [env, argv, {chdir: working_dir, unsetenv_others: true}]
    end

    def build_docker_invocation(workspace_dir:, working_dir:, guest_argv:, extra_env:)
      guest_wd = guest_working_dir(workspace_dir, working_dir)
      image = ENV["PROVISIONER_SANDBOX_DOCKER_IMAGE"].presence || DOCKER_DEFAULT_IMAGE
      args = [
        docker_path, "run", "--rm", "--init", "-i",
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit=256",
        "-v", "#{workspace_dir}:/workspace:rw",
        "-w", guest_wd,
        "-e", "PATH=#{LINUX_PATH}",
        "-e", "HOME=/workspace",
        "-e", "TMPDIR=/tmp",
        "-e", "LC_ALL=C"
      ]
      extra_env.each do |k, v|
        args.push("-e", "#{k}=#{v}")
      end
      args.push(image, *guest_argv)
      [{}, args, {unsetenv_others: true}]
    end

    def seatbelt_denied_roots(workspace_dir)
      roots = []
      data_dir = ENV["PROVISIONER_DATA_DIR"].presence
      if data_dir && Dir.exist?(data_dir)
        roots << File.realpath(data_dir)
      end
      ws_parent = File.dirname(workspace_dir)
      roots << File.realpath(ws_parent) if Dir.exist?(ws_parent)
      roots.uniq
    end

    def seatbelt_profile(workspace_dir:, tmp_dir:, denied_roots:)
      deny_lines = denied_roots.map do |root|
        "  (deny file-read* file-write* (subpath \"#{escape_sbpl(root)}\"))"
      end.join("\n")

      <<~SBPL
        (version 1)
        (deny default)
        (import "system.sb")
        (allow process-fork)
        (allow process-exec)
        (allow signal (target same-sandbox))
        (allow file-read-metadata)
        (allow file-read*
          (subpath "/bin")
          (subpath "/sbin")
          (subpath "/usr")
          (subpath "/System")
          (subpath "/Library/Apple")
          (subpath "/Library/Developer/CommandLineTools")
          (subpath "/Applications/Xcode.app/Contents/Developer")
          (subpath "/opt/homebrew")
          (subpath "/private/var/select")
        )
        (deny network*)
        #{deny_lines}
        (allow file-read* file-write*
          (subpath "#{escape_sbpl(workspace_dir)}")
          (subpath "#{escape_sbpl(tmp_dir)}")
        )
      SBPL
    end

    def escape_sbpl(path)
      str = path.to_s
      raise InvalidPathError, "Path contains control characters" if str.match?(/[\0\r\n]/)

      str.gsub("\\", "\\\\\\\\").gsub("\"", "\\\"")
    end

    def resolve_workspace_dirs!(workspace_dir, working_dir)
      raise InvalidPathError, "workspace_dir is required" if workspace_dir.nil? || workspace_dir.to_s.empty?
      raise InvalidPathError, "workspace_dir does not exist: #{workspace_dir}" unless Dir.exist?(workspace_dir)

      real_ws = File.realpath(workspace_dir)
      real_wd = if working_dir && !working_dir.to_s.empty?
        candidate = File.realpath(working_dir)
        unless candidate == real_ws || candidate.start_with?("#{real_ws}/")
          raise InvalidPathError, "working_dir escapes workspace_dir"
        end
        candidate
      else
        real_ws
      end

      [real_ws, real_wd]
    end

    def guest_working_dir(real_ws, real_wd)
      return "/workspace" if real_wd == real_ws

      rel = real_wd.delete_prefix("#{real_ws}/")
      "/workspace/#{rel}"
    end

    def confine_relative_path!(real_ws, relative_path)
      rel = relative_path.to_s
      if rel.empty? || rel.include?("\0") || rel.start_with?("/") || rel.split("/").include?("..")
        raise InvalidPathError, "Script path escapes workspace: #{rel}"
      end

      full = File.expand_path(rel, real_ws)
      unless full.start_with?("#{real_ws}/") && File.file?(full)
        raise InvalidPathError, "Script not found inside workspace: #{rel}"
      end

      real_target = File.realpath(full)
      unless real_target.start_with?("#{real_ws}/")
        raise InvalidPathError, "Script symlink escapes workspace: #{rel}"
      end

      real_target.delete_prefix("#{real_ws}/")
    end

    def sanitize_extra_env!(extra_env)
      return {} unless extra_env.is_a?(Hash)

      sanitized = {}
      extra_env.each do |k, v|
        key = k.to_s
        next if BLOCKED_ENV_KEYS.include?(key)
        next unless /\A[A-Za-z_][A-Za-z0-9_]{0,127}\z/.match?(key)

        sanitized[key] = v.to_s
      end
      sanitized
    end

    def with_sandbox_tmp
      if backend == :seatbelt
        dir = Dir.mktmpdir("ap-sb-tmp-")
        begin
          yield dir
        ensure
          FileUtils.rm_rf(dir)
        end
      else
        yield nil
      end
    end

    def terminate_process_group(pid)
      Process.kill("TERM", -pid)
    rescue Errno::ESRCH, Errno::EPERM
      begin
        Process.kill("TERM", pid)
      rescue Errno::ESRCH, Errno::EPERM
        nil
      end
    end

    def force_kill_process_group(pid)
      Process.kill("KILL", -pid)
    rescue Errno::ESRCH, Errno::EPERM
      begin
        Process.kill("KILL", pid)
      rescue Errno::ESRCH, Errno::EPERM
        nil
      end
    end
  end
end
