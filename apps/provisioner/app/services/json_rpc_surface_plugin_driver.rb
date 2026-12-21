# frozen_string_literal: true

require "digest"
require "fileutils"
require "httpx"
require "json"
require "open3"
require "securerandom"
require "socket"
require "timeout"
require "tmpdir"

class JsonRpcSurfacePluginDriver
  DEFAULT_TIMEOUT_SECONDS = 60
  LONG_OPERATION_TIMEOUT_SECONDS = 300
  MAX_OPERATION_TIMEOUT_SECONDS = 3600
  MAX_EXEC_TIMEOUT_SECONDS = 615
  LONG_OPERATIONS = %w[create wake snapshot prepare_image].freeze
  MAX_RESPONSE_BYTES = 4 * 1024 * 1024
  SAFE_PATH = "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin:/run/current-system/sw/bin"

  attr_reader :surface

  def initialize(surface, timeout_seconds: nil)
    @surface = surface
    @timeout_seconds = timeout_seconds&.to_f
    @plugin = surface.plugin
    valid = @plugin.is_a?(Hash) && (
      (@plugin["socket"].is_a?(String) && !@plugin["socket"].empty?) ||
      (@plugin["url"].is_a?(String) && !@plugin["url"].empty?) ||
      (@plugin["command"].is_a?(Array) && !@plugin["command"].empty?)
    )
    raise ComputeSurfaceContract::StructuredError.new(
      reason_code: "invalid_surface",
      message: "Surface '#{surface.id}' has no plugin transport configured.",
      corrective_action: "Enroll the surface with a Unix socket, HTTP URL, or verified plugin binary."
    ) unless valid
  end

  def capabilities
    result = invoke_rpc!("surface.capabilities", {}, forbidden_values: [], timeout_seconds: resolve_timeout("capabilities", {}))
    mandatory = Array(result["mandatory"]).map(&:to_s)
    optional = Array(result["optional"]).map(&:to_s)
    advertised = Array(result["operations"]).map(&:to_s)
    if advertised.any?
      normalized = ComputeSurfaceContract.normalize_operations(advertised)
      return {
        "operations" => normalized,
        "mandatory" => normalized & ComputeSurfaceContract::MANDATORY_OPERATIONS,
        "optional" => normalized & ComputeSurfaceContract::OPTIONAL_OPERATIONS
      }
    end
    missing = ComputeSurfaceContract::MANDATORY_OPERATIONS - mandatory
    if missing.any?
      raise ComputeSurfaceContract::StructuredError.new(
        reason_code: "plugin_protocol_error",
        message: "Plugin '#{@surface.id}' does not implement mandatory operations: #{missing.join(", ")}.",
        corrective_action: "Upgrade the compute surface plugin to implement the full mandatory contract."
      )
    end
    normalized_opt = ComputeSurfaceContract.normalize_optional_operations(optional)
    {
      "operations" => (ComputeSurfaceContract::MANDATORY_OPERATIONS + normalized_opt).uniq,
      "mandatory" => ComputeSurfaceContract::MANDATORY_OPERATIONS,
      "optional" => normalized_opt
    }
  rescue ArgumentError => e
    raise ComputeSurfaceContract::StructuredError.new(
      reason_code: "plugin_protocol_error",
      message: "Plugin '#{@surface.id}' advertised invalid optional operations: #{e.message}",
      corrective_action: "Fix the plugin's surface.capabilities response to advertise valid optional operations."
    )
  end

  def call(operation:, params: {}, sealed_operation_credential: nil, forbidden_values: [], timeout_seconds: nil)
    op = operation.to_s.strip.downcase
    rpc_params = (params.is_a?(Hash) ? params.deep_stringify_keys : {})
    if ComputeSurfaceContract.contains_forbidden_secret_keys?(rpc_params)
      raise ComputeSurfaceContract::StructuredError.new(
        reason_code: "invalid_parameters",
        message: "Raw credentials are forbidden in compute surface operation parameters.",
        corrective_action: "Pass only a broker-sealed per-operation credential envelope."
      )
    end

    rpc_params["surface_id"] = @surface.id
    rpc_params["operation"] = op
    if sealed_operation_credential
      rpc_params["sealed_operation_credential"] = sealed_operation_credential
    end

    scrub_list = Array(forbidden_values).dup
    if sealed_operation_credential.is_a?(String)
      scrub_list << sealed_operation_credential
    elsif sealed_operation_credential.is_a?(Hash)
      scrub_list << sealed_operation_credential["ciphertext"].to_s if sealed_operation_credential["ciphertext"]
    end

    effective_timeout = timeout_seconds&.to_f || resolve_timeout(op, rpc_params)
    result = invoke_rpc!("surface.#{op}", rpc_params, forbidden_values: scrub_list, timeout_seconds: effective_timeout)
    validate_operation_result!(op, result)
    result
  end

  private

  def verify_plugin_binary!
    executable = @plugin["command"].first.to_s
    unless File.file?(executable) && File.executable?(executable)
      raise ComputeSurfaceContract::StructuredError.new(
        reason_code: "plugin_transport_error",
        message: "Compute surface plugin executable is missing or not executable.",
        corrective_action: "Re-enroll the compute surface via `ap surface add` to install the verified plugin."
      )
    end

    expected_sha256 = @plugin["sha256"]
    return if expected_sha256.nil? || expected_sha256.empty?

    actual_sha256 = Digest::SHA256.file(executable).hexdigest
    unless ActiveSupport::SecurityUtils.secure_compare(actual_sha256, expected_sha256.downcase)
      raise ComputeSurfaceContract::StructuredError.new(
        reason_code: "unauthorized_operation",
        message: "Compute surface plugin binary digest verification failed.",
        corrective_action: "Reinstall the verified plugin binary matching the enrolled SHA-256 digest."
      )
    end
  end

  def resolve_timeout(op, params)
    return @timeout_seconds if @timeout_seconds && @timeout_seconds > 0

    lease_remaining = remaining_lease_seconds(params["expires_at"] || params["expires"])
    base = if op == "exec_bounded" && params["timeout_ms"]
      (params["timeout_ms"].to_f / 1000.0) + 15.0
    elsif LONG_OPERATIONS.include?(op)
      LONG_OPERATION_TIMEOUT_SECONDS.to_f
    else
      DEFAULT_TIMEOUT_SECONDS.to_f
    end

    cap = (op == "exec_bounded") ? MAX_EXEC_TIMEOUT_SECONDS.to_f : MAX_OPERATION_TIMEOUT_SECONDS.to_f
    timeout = [base, cap].min
    if lease_remaining
      timeout = [timeout, [lease_remaining, 5.0].max].min
    end
    timeout
  end

  def remaining_lease_seconds(expires)
    return nil if expires.nil?

    exp_time = case expires
    when Integer, Float then Time.at(expires)
    when Time then expires
    when String then Time.iso8601(expires)
    end
    return nil unless exp_time

    exp_time - Time.now
  rescue ArgumentError
    nil
  end

  def invoke_rpc!(method_name, params, forbidden_values:, timeout_seconds: DEFAULT_TIMEOUT_SECONDS)
    request_id = SecureRandom.hex(8)
    request_payload = JSON.generate({
      "jsonrpc" => "2.0",
      "id" => request_id,
      "method" => method_name,
      "params" => params
    })

    stdout_raw, exit_code, stderr_raw = case @plugin["transport"]
    when "unix"
      [invoke_unix!(request_payload, method_name: method_name, timeout_seconds: timeout_seconds), nil, nil]
    when "http"
      [invoke_http!(request_payload, method_name: method_name, timeout_seconds: timeout_seconds), nil, nil]
    else
      invoke_stdio!(request_payload, method_name: method_name, timeout_seconds: timeout_seconds, forbidden_values: forbidden_values)
    end

    if stdout_raw.nil? || stdout_raw.strip.empty?
      log_plugin_stderr(method_name, stderr_raw, forbidden_values: forbidden_values, context: "empty_stdout exit=#{exit_code.inspect}")
      raise ComputeSurfaceContract::StructuredError.new(
        reason_code: exit_code && exit_code != 0 ? "plugin_crashed" : "plugin_transport_error",
        message: "Compute surface plugin '#{@surface.id}' returned no response (exit #{exit_code.inspect}).",
        corrective_action: "Verify the compute surface plugin health and retry.",
        retry_after_seconds: 5,
        forbidden_values: forbidden_values
      )
    end

    parse_jsonrpc_response!(
      stdout_raw,
      request_id: request_id,
      method_name: method_name,
      stderr_raw: stderr_raw,
      forbidden_values: forbidden_values
    )
  rescue JSON::ParserError
    log_plugin_stderr(method_name, stderr_raw, forbidden_values: forbidden_values, context: "malformed_json")
    raise ComputeSurfaceContract::StructuredError.new(
      reason_code: "plugin_protocol_error",
      message: "Compute surface plugin '#{@surface.id}' emitted malformed JSON.",
      corrective_action: "Inspect plugin output handling so only valid JSON-RPC frames are written."
    )
  rescue Errno::ENOENT, Errno::EACCES, Errno::EPIPE, Errno::ECONNREFUSED, Errno::ECONNRESET => e
    raise ComputeSurfaceContract::StructuredError.new(
      reason_code: "plugin_transport_error",
      message: "Failed to communicate with compute surface plugin '#{@surface.id}': #{e.class.name}.",
      corrective_action: "Verify plugin installation and retry.",
      retry_after_seconds: 5
    )
  end

  def invoke_unix!(request_payload, method_name:, timeout_seconds:)
    socket_path = @plugin.fetch("socket")
    Timeout.timeout(timeout_seconds) do
      UNIXSocket.open(socket_path) do |sock|
        sock.write("#{request_payload}\n")
        sock.flush
        read_bounded(sock, MAX_RESPONSE_BYTES)
      end
    end
  rescue Timeout::Error
    raise ComputeSurfaceContract::StructuredError.new(
      reason_code: "plugin_timeout",
      message: "Compute surface plugin '#{@surface.id}' timed out during #{method_name}.",
      corrective_action: "Check compute surface availability and retry the operation.",
      retry_after_seconds: 5
    )
  end

  def invoke_http!(request_payload, method_name:, timeout_seconds:)
    url = @plugin.fetch("url")
    session = HTTPX.with(
      timeout: {connect_timeout: 5, operation_timeout: timeout_seconds, request_timeout: timeout_seconds},
      headers: {
        "Content-Type" => "application/json",
        "Accept" => "application/json",
        "X-AP-Surface-Id" => @surface.id
      },
      body_threshold_size: Float::INFINITY,
      max_response_body_size: MAX_RESPONSE_BYTES
    )
    resp = session.post(url, body: request_payload)
    if resp.is_a?(HTTPX::ErrorResponse)
      if resp.error.is_a?(HTTPX::TimeoutError)
        raise ComputeSurfaceContract::StructuredError.new(
          reason_code: "plugin_timeout",
          message: "Compute surface plugin '#{@surface.id}' timed out during #{method_name}.",
          corrective_action: "Check compute surface availability and retry the operation.",
          retry_after_seconds: 5
        )
      end
      raise ComputeSurfaceContract::StructuredError.new(
        reason_code: "plugin_transport_error",
        message: "HTTP request to compute surface plugin '#{@surface.id}' failed: #{resp.error.class.name}.",
        corrective_action: "Verify the plugin HTTP endpoint is reachable and retry.",
        retry_after_seconds: 5
      )
    end
    unless resp.status == 200
      raise ComputeSurfaceContract::StructuredError.new(
        reason_code: "upstream_unavailable",
        message: "Compute surface plugin '#{@surface.id}' returned HTTP #{resp.status}.",
        corrective_action: "Check compute surface plugin logs and retry.",
        retry_after_seconds: 5
      )
    end
    resp.to_s
  ensure
    session&.close
  end

  def invoke_stdio!(request_payload, method_name:, timeout_seconds:, forbidden_values: [])
    verify_plugin_binary!

    stdout_raw = nil
    stderr_raw = nil
    status = nil

    Dir.mktmpdir("ap-surface-plugin-") do |plugin_tmp|
      FileUtils.chmod(0o700, plugin_tmp)
      clean_env = {
        "PATH" => SAFE_PATH,
        "LANG" => "C.UTF-8",
        "LC_ALL" => "C",
        "TMPDIR" => plugin_tmp,
        "HOME" => plugin_tmp,
        "AP_SURFACE_ID" => @surface.id,
        "AP_PLUGIN_BOUNDARY" => "untrusted-provisioner"
      }

      cmd = @plugin["command"]
      Open3.popen3(clean_env, *cmd, unsetenv_others: true, chdir: plugin_tmp) do |stdin, stdout, stderr, wait_thread|
        begin
          Timeout.timeout(timeout_seconds) do
            stdin.write("#{request_payload}\n")
            stdin.close

            stdout_raw = read_bounded(stdout, MAX_RESPONSE_BYTES)
            stderr_raw = read_bounded(stderr, 16 * 1024)
            status = wait_thread.value
          end
        rescue Timeout::Error
          kill_child(wait_thread.pid)
          log_plugin_stderr(method_name, stderr_raw, forbidden_values: forbidden_values, context: "timeout")
          raise ComputeSurfaceContract::StructuredError.new(
            reason_code: "plugin_timeout",
            message: "Compute surface plugin '#{@surface.id}' timed out during #{method_name}.",
            corrective_action: "Check compute surface availability and retry the operation.",
            retry_after_seconds: 5
          )
        end
      end
    end

    [stdout_raw, status ? status.exitstatus : nil, stderr_raw]
  end

  def parse_jsonrpc_response!(raw, request_id:, method_name:, stderr_raw: nil, forbidden_values: [])
    response = JSON.parse(raw.lines.first.to_s)
    unless response.is_a?(Hash) && response["jsonrpc"] == "2.0" && response["id"] == request_id
      log_plugin_stderr(method_name, stderr_raw, forbidden_values: forbidden_values, context: "invalid_envelope")
      raise ComputeSurfaceContract::StructuredError.new(
        reason_code: "plugin_protocol_error",
        message: "Compute surface plugin '#{@surface.id}' returned an invalid JSON-RPC 2.0 envelope.",
        corrective_action: "Update the plugin to conform to the JSON-RPC 2.0 compute surface contract."
      )
    end

    if response["error"].is_a?(Hash)
      err = response["error"]
      data = err["data"].is_a?(Hash) ? err["data"] : {}
      reason_code = data["reason_code"] || err["reason_code"] || "upstream_unavailable"
      log_plugin_stderr(method_name, stderr_raw, forbidden_values: forbidden_values, context: "rpc_error=#{reason_code}")
      raise ComputeSurfaceContract::StructuredError.new(
        reason_code: reason_code,
        message: data["message"] || err["message"] || "Compute surface plugin reported an error.",
        corrective_action: data["corrective_action"] || "Inspect compute surface status and retry.",
        retry_after_seconds: data["retry_after_seconds"],
        forbidden_values: forbidden_values
      )
    end

    unless response.key?("result") && response["result"].is_a?(Hash)
      log_plugin_stderr(method_name, stderr_raw, forbidden_values: forbidden_values, context: "non_object_result")
      raise ComputeSurfaceContract::StructuredError.new(
        reason_code: "plugin_protocol_error",
        message: "Compute surface plugin '#{@surface.id}' returned a non-object result.",
        corrective_action: "Update the plugin to return a JSON object result."
      )
    end

    response["result"]
  end

  def validate_operation_result!(operation, result)
    case operation
    when "state"
      state = result["state"].to_s
      unless ComputeSurfaceContract::AUTHORITATIVE_STATES.include?(state)
        raise ComputeSurfaceContract::StructuredError.new(
          reason_code: "plugin_protocol_error",
          message: "Plugin '#{@surface.id}' returned invalid sandbox state '#{state}' (expected running, stopped, or missing).",
          corrective_action: "Plugin state must be one of: running, stopped, missing."
        )
      end
    when "exec_bounded"
      missing = %w[timed_out truncated].reject { |k| result.key?(k) }
      if missing.any?
        raise ComputeSurfaceContract::StructuredError.new(
          reason_code: "plugin_protocol_error",
          message: "Plugin '#{@surface.id}' exec_bounded result missing required fields: #{missing.join(", ")}.",
          corrective_action: "Update the plugin to return boolean timed_out and truncated fields."
        )
      end
    end
  end

  def log_plugin_stderr(method_name, stderr_raw, forbidden_values:, context:)
    return if stderr_raw.nil? || stderr_raw.strip.empty?
    return unless defined?(Rails) && Rails.logger

    sanitized = ComputeSurfaceContract.sanitize_text(
      stderr_raw,
      max_bytes: 512,
      forbidden_values: forbidden_values,
      fallback: ""
    )
    return if sanitized.empty?

    Rails.logger.warn("surface_plugin_stderr surface=#{@surface.id} method=#{method_name} context=#{context} stderr=#{sanitized.inspect}")
  end

  def read_bounded(io, max_bytes)
    buf = +""
    while buf.bytesize <= max_bytes
      chunk = io.read(4096)
      break unless chunk
      buf << chunk
    end
    buf.bytesize > max_bytes ? buf.byteslice(0, max_bytes) : buf
  end

  def kill_child(pid)
    return unless pid

    Process.kill("KILL", pid)
  rescue Errno::ESRCH, Errno::EPERM
    nil
  end
end
