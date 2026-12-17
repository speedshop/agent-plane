# frozen_string_literal: true

require "fileutils"
require "open3"
require "yaml"

class SandboxServiceManager
  class ServiceError < StandardError; end

  NAME_FORMAT = /\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\z/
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
  DEFAULT_READY_TIMEOUT = 10.0
  POLL_INTERVAL = 0.05

  MUTEX = Mutex.new
  LIVE_SERVICES = {}

  def self.discover_and_normalize(workspace_dir:, declared_services: nil)
    specs = []
    seen = {}

    yaml_path = File.join(workspace_dir, ".agents", "services.yaml")
    if File.file?(yaml_path)
      parsed = YAML.safe_load_file(yaml_path, permitted_classes: [], aliases: false)
      if parsed.is_a?(Hash) && parsed["services"].is_a?(Hash)
        parsed["services"].each do |name, raw|
          next unless raw.is_a?(Hash)

          spec = normalize_spec(raw.merge("name" => name), workspace_dir: workspace_dir)
          specs << spec
          seen[spec["name"]] = true
        end
      end
    end

    Array(declared_services).each do |raw|
      next unless raw.is_a?(Hash)

      spec = normalize_spec(raw, workspace_dir: workspace_dir)
      next if seen[spec["name"]]

      specs << spec
      seen[spec["name"]] = true
    end

    specs
  end

  def self.start_services!(sandbox_id:, workspace_dir:, declared_services: nil)
    specs = discover_and_normalize(workspace_dir: workspace_dir, declared_services: declared_services)
    return [] if specs.empty?

    stop_services!(sandbox_id)

    logs_dir = File.join(workspace_dir, ".ap-services")
    FileUtils.mkdir_p(logs_dir)

    started = []
    begin
      specs.each do |spec|
        log_path = File.join(logs_dir, "#{spec["name"]}.log")
        FileUtils.touch(log_path)

        env = safe_env(spec["env"])
        pid = SandboxIsolationRunner.spawn_background(
          workspace_dir: workspace_dir,
          working_dir: spec["working_dir"],
          command: spec["command"],
          extra_env: env,
          log_path: log_path
        )

        entry = {
          name: spec["name"],
          command: spec["command"],
          pid: pid,
          log_path: log_path,
          ready: true
        }
        started << entry

        wait_until_ready!(spec: spec, pid: pid, log_path: log_path, workspace_dir: workspace_dir, working_dir: spec["working_dir"])
      end
    rescue => e
      started.each { |entry| terminate_pid(entry[:pid]) }
      raise e
    end

    MUTEX.synchronize do
      LIVE_SERVICES[sandbox_id] = started
    end

    started.map do |entry|
      {
        "name" => entry[:name],
        "pid" => entry[:pid],
        "status" => process_alive?(entry[:pid]) ? "running" : "exited"
      }
    end
  end

  def self.running_services(sandbox_id)
    entries = MUTEX.synchronize { Array(LIVE_SERVICES[sandbox_id]).dup }
    entries.map do |entry|
      {
        "name" => entry[:name],
        "pid" => entry[:pid],
        "status" => process_alive?(entry[:pid]) ? "running" : "exited"
      }
    end
  end

  def self.stop_services!(sandbox_id)
    entries = MUTEX.synchronize { LIVE_SERVICES.delete(sandbox_id) }
    return if entries.nil? || entries.empty?

    entries.each { |entry| terminate_pid(entry[:pid]) }
  end

  def self.normalize_spec(raw, workspace_dir:)
    h = raw.transform_keys(&:to_s)
    name = h["name"].to_s.strip
    raise ServiceError, "Invalid service name: #{name.inspect}" unless NAME_FORMAT.match?(name)

    command = h["command"].to_s
    raise ServiceError, "Service #{name} command must not be empty" if command.strip.empty?
    raise ServiceError, "Service #{name} command contains control characters" if command.match?(/[\0\r\n]/)

    working_dir = if h["working_dir"].present?
      resolved = File.expand_path(h["working_dir"].to_s, workspace_dir)
      real_root = File.realpath(workspace_dir)
      real_dir = File.exist?(resolved) ? File.realpath(resolved) : resolved
      unless real_dir == real_root || real_dir.start_with?("#{real_root}/")
        raise ServiceError, "Service #{name} working_dir escapes workspace"
      end
      real_dir
    else
      workspace_dir
    end

    env = {}
    if h["env"].is_a?(Hash)
      h["env"].each do |k, v|
        key = k.to_s
        raise ServiceError, "Service #{name} sets disallowed env key: #{key}" if BLOCKED_ENV_KEYS.include?(key)
        raise ServiceError, "Service #{name} has invalid env key: #{key}" unless /\A[A-Za-z_][A-Za-z0-9_]{0,127}\z/.match?(key)

        env[key] = v.to_s
      end
    end

    {
      "name" => name,
      "command" => command,
      "working_dir" => working_dir,
      "env" => env,
      "ready_cmd" => h["ready_cmd"].presence&.to_s,
      "until" => h["until"].presence&.to_s,
      "ready_timeout_seconds" => (h["ready_timeout_seconds"] || DEFAULT_READY_TIMEOUT).to_f
    }
  end
  private_class_method :normalize_spec

  def self.safe_env(extra)
    extra.is_a?(Hash) ? extra : {}
  end
  private_class_method :safe_env

  def self.wait_until_ready!(spec:, pid:, log_path:, workspace_dir:, working_dir: nil)
    ready_cmd = spec["ready_cmd"]
    until_pattern = spec["until"]
    return if ready_cmd.nil? && until_pattern.nil?

    timeout = [[spec["ready_timeout_seconds"].to_f, 0.2].max, 30.0].min
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    matcher = until_pattern ? (begin; Regexp.new(until_pattern); rescue RegexpError; nil; end) : nil

    loop do
      unless process_alive?(pid)
        raise ServiceError, "Service #{spec["name"]} exited before becoming ready"
      end

      ready = true
      if until_pattern
        content = File.exist?(log_path) ? File.read(log_path) : ""
        ready &&= matcher ? matcher.match?(content) : content.include?(until_pattern)
      end

      if ready && ready_cmd
        remaining = [deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC), 0.2].max
        result = begin
          SandboxIsolationRunner.exec(
            workspace_dir: workspace_dir,
            working_dir: working_dir || workspace_dir,
            command: ready_cmd,
            timeout: remaining
          )
        rescue SandboxIsolationRunner::TimeoutError
          {exit_code: 124}
        end
        ready &&= result[:exit_code] == 0
      end

      return true if ready
      break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep POLL_INTERVAL
    end

    raise ServiceError, "Service #{spec["name"]} did not become ready within #{timeout}s"
  end
  private_class_method :wait_until_ready!

  def self.process_alive?(pid)
    return false unless pid

    Process.kill(0, pid)
    true
  rescue Errno::ESRCH
    false
  rescue Errno::EPERM
    true
  end
  private_class_method :process_alive?

  def self.terminate_pid(pid)
    return unless pid

    begin
      Process.kill("TERM", -pid)
    rescue Errno::ESRCH, Errno::EPERM
      begin
        Process.kill("TERM", pid)
      rescue Errno::ESRCH, Errno::EPERM
        return
      end
    end

    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 0.5
    while process_alive?(pid) && Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      sleep 0.02
    end

    if process_alive?(pid)
      begin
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
  private_class_method :terminate_pid
end
