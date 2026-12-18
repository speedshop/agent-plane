require "httpx"
require "json"
require "logger"

class RuntimeClient
  Response = Data.define(:status, :body, :content_type)
  PATH = "http://localhost/v1/sandboxes"
  HARNESSES_PATH = "http://localhost/v1/harnesses"
  NOMAD_SANDBOXES_PATH = "http://localhost/v1/nomad/sandboxes"
  NOMAD_HARNESSES_PATH = "http://localhost/v1/nomad/harnesses"
  PREVIEWS_PATH = "http://localhost/v1/previews"
  BOUNDED_TRANSPORT = {
    debug: Logger.new(nil), body_threshold_size: Float::INFINITY, max_response_body_size: 4096,
    http1_class: BoundedResponseHttp1, decompress_response_body: false
  }.freeze
  SANDBOX_OUTPUT_TRANSPORT = BOUNDED_TRANSPORT.merge(max_response_body_size: 4 * 1024 * 1024).freeze
  PANE_TRANSPORT = BOUNDED_TRANSPORT.merge(max_response_body_size: 64 * 1024).freeze
  SANDBOX_STATUSES = %w[starting running suspended archived exited].freeze
  CONNECT_RETRY_DELAYS = [0.2, 0.4, 0.8, 1.2].freeze

  def initialize(configuration)
    @configuration = configuration
  end

  def create(lease, sandbox_id:)
    path = @configuration.nomad? ? NOMAD_SANDBOXES_PATH : PATH
    request(:post, path, sandbox_id, pending: :queued, json: {lease: lease})
  end

  def lifecycle(action, lease, sandbox_id:)
    request(:post, "#{PATH}/#{sandbox_id}/#{action}", sandbox_id, json: {lease: lease})
  end

  def cancel(lease, sandbox_id:)
    request(:post, "#{PATH}/#{sandbox_id}/cancel", sandbox_id, kind: :cancel, json: {lease: lease})
  end

  def show(sandbox_id)
    request(:get, "#{PATH}/#{sandbox_id}", sandbox_id, pending: :queued)
  end

  def inspect_sandbox(sandbox_id, body:)
    headers = {
      "Authorization" => @configuration.runtime_authorization,
      "Content-Type" => "application/json",
      "Accept" => "application/json",
      "Accept-Encoding" => "identity",
      "Connection" => "close"
    }
    session = HTTPX.with(
      transport: "unix", addresses: [@configuration.runtime_socket],
      debug_level: 1, debug_redact: true, timeout: {connect_timeout: 2, total_request_timeout: 20},
      headers: headers,
      **SANDBOX_OUTPUT_TRANSPORT
    )
    upstream = session.post("#{PATH}/#{sandbox_id}/inspect", body: body)
    return failure(:runtime_unavailable) if upstream.is_a?(HTTPX::ErrorResponse)

    content_type = upstream.headers["content-type"].to_s.split(";", 2).first
    Response.new(upstream.status, upstream.to_s, (content_type == "application/json") ? content_type : "text/plain")
  ensure
    upstream&.close
    session&.close
  end

  def sandbox_tool(sandbox_id, body:, timeout: 30)
    runtime_url = ENV["PROVISIONER_RUNTIME_URL"].presence
    auth = if runtime_url
      token = ENV["PROVISIONER_RUNTIME_TOKEN"].to_s
      token.empty? ? nil : "Bearer #{token}"
    else
      @configuration.runtime_authorization
    end
    headers = {
      "Content-Type" => "application/json",
      "Accept" => "application/json",
      "Accept-Encoding" => "identity",
      "Connection" => "close"
    }
    headers["Authorization"] = auth if auth.present?
    if runtime_url
      session = HTTPX.with(
        debug_level: 1, debug_redact: true, timeout: {connect_timeout: 2, total_request_timeout: timeout},
        headers: headers,
        **SANDBOX_OUTPUT_TRANSPORT
      )
      upstream = session.post("#{runtime_url.chomp("/")}/v1/sandboxes/#{sandbox_id}/tools", body: body)
    else
      session = HTTPX.with(
        transport: "unix", addresses: [@configuration.runtime_socket],
        debug_level: 1, debug_redact: true, timeout: {connect_timeout: 2, total_request_timeout: timeout},
        headers: headers,
        **SANDBOX_OUTPUT_TRANSPORT
      )
      upstream = session.post("#{PATH}/#{sandbox_id}/tools", body: body)
    end
    return failure(:runtime_unavailable) if upstream.is_a?(HTTPX::ErrorResponse)

    content_type = upstream.headers["content-type"].to_s.split(";", 2).first
    Response.new(upstream.status, upstream.to_s, (content_type == "application/json") ? content_type : "text/plain")
  ensure
    upstream&.close
    session&.close
  end

  def create_harness(lease, harness_id:)
    path = @configuration.nomad? ? NOMAD_HARNESSES_PATH : HARNESSES_PATH
    request(:post, path, harness_id, kind: :harness, pending: :queued, json: {lease: lease})
  end

  def show_harness(harness_id)
    request(:get, "#{HARNESSES_PATH}/#{harness_id}", harness_id, kind: :harness, pending: :queued)
  end

  def suspend_harness(lease, harness_id:)
    request(:post, "#{HARNESSES_PATH}/#{harness_id}/suspend", harness_id, kind: :harness, pending: :suspend, json: {lease: lease})
  end

  def pane(harness_id, authorization:, body:)
    headers = {
      "Authorization" => authorization,
      "Content-Type" => "application/json",
      "Accept" => "application/json",
      "Accept-Encoding" => "identity",
      "Connection" => "close"
    }
    attempt = 0
    loop do
      session = HTTPX.with(
        transport: "unix", addresses: [@configuration.runtime_socket],
        debug_level: 1, debug_redact: true, timeout: {connect_timeout: 2, total_request_timeout: 10},
        headers: headers,
        **PANE_TRANSPORT
      )
      upstream = session.post("#{HARNESSES_PATH}/#{harness_id}/pane", body: body)
      if upstream.is_a?(HTTPX::ErrorResponse)
        if retryable_connect_error?(upstream.error) && (delay = CONNECT_RETRY_DELAYS[attempt])
          upstream.close
          session.close
          attempt += 1
          sleep(delay)
          next
        end
        return failure(:runtime_unavailable)
      end

      content_type = upstream.headers["content-type"].to_s.split(";", 2).first
      return Response.new(upstream.status, upstream.to_s, (content_type == "application/json") ? content_type : "text/plain")
    ensure
      upstream&.close
      session&.close
    end
  end

  def connect_preview(body, preview_id:)
    request(:post, PREVIEWS_PATH, preview_id, kind: :preview, body: body)
  end

  def replay_nomad_create(status, body, resource_id, id_key:)
    case status
    when 200
      return harness_success(body, resource_id) if id_key == :harness_id

      nomad_sandbox_success(body, resource_id, details: false, show: false)
    when 202
      queued_response(resource_id, id_key)
    when 400..499
      rejection(status)
    else
      failure(:invalid_runtime_response)
    end
  end

  private

  def request(method, url, resource_id, kind: :sandbox, pending: nil, **options)
    sandbox_show = kind == :sandbox && method == :get
    sandbox_details = kind == :sandbox && (sandbox_show || pending.nil?)
    bounded = kind != :sandbox || @configuration.nomad?
    transport = if bounded
      sandbox_details ? SANDBOX_OUTPUT_TRANSPORT : BOUNDED_TRANSPORT
    else
      {}
    end
    headers = {"Authorization" => @configuration.runtime_authorization, "Accept" => "application/json", "Connection" => "close"}
    headers["Accept-Encoding"] = "identity" if bounded
    headers["Content-Type"] = "application/json" if kind == :preview
    attempt = 0
    loop do
      session = HTTPX.with(
        transport: "unix", addresses: [@configuration.runtime_socket],
        debug_level: 1, debug_redact: true, timeout: {connect_timeout: 2, total_request_timeout: 30},
        headers: headers,
        **transport
      )
      upstream = session.request(method, url, **options)
      if upstream.is_a?(HTTPX::ErrorResponse)
        if retryable_connect_error?(upstream.error) && (delay = CONNECT_RETRY_DELAYS[attempt])
          upstream.close
          session.close
          attempt += 1
          sleep(delay)
          next
        end
        return failure(:runtime_unavailable)
      end

      if upstream.status == 200
        body = upstream.to_s
        return harness_success(body, resource_id) if kind == :harness
        return preview_success(body, resource_id) if kind == :preview
        return cancel_success(body, resource_id) if kind == :cancel
        return nomad_sandbox_success(body, resource_id, details: sandbox_details, show: sandbox_show) if @configuration.nomad?
        return failure(:invalid_runtime_response) unless valid_sandbox_success?(body, resource_id, output: sandbox_show)

        return Response.new(200, body, "application/json")
      elsif upstream.status == 202 && @configuration.nomad? && pending && upstream.to_s.empty?
        if pending == :suspend
          return Response.new(503, JSON.generate(error: :operation_pending), "application/json")
        else
          id_key = (kind == :harness) ? :harness_id : :sandbox_id
          return queued_response(resource_id, id_key)
        end
      elsif upstream.status == 404 && sandbox_show && @configuration.nomad? && upstream.to_s.empty?
        return Response.new(404, JSON.generate(error: :unknown_sandbox), "application/json")
      elsif (400..599).cover?(upstream.status)
        return rejection(upstream.status) if bounded

        content_type = upstream.headers["content-type"].to_s.split(";", 2).first
        return Response.new(upstream.status, upstream.to_s, (content_type == "application/json") ? content_type : "text/plain")
      else
        return failure(:invalid_runtime_response)
      end
    ensure
      upstream&.close
      session&.close
    end
  end

  def retryable_connect_error?(error)
    return false unless error

    error.is_a?(HTTPX::ConnectionError) || error.is_a?(Errno::ECONNREFUSED) || error.is_a?(Errno::ENOENT) ||
      (error.respond_to?(:cause) && retryable_connect_error?(error.cause))
  end

  def queued_response(resource_id, id_key)
    Response.new(202, JSON.generate(id_key => resource_id, status: "queued"), "application/json")
  end

  def rejection(status)
    Response.new(status, JSON.generate(error: :runtime_rejected), "application/json")
  end

  def failure(error)
    Rails.logger.warn("Host runtime request failed: #{error}")
    Response.new(502, JSON.generate(error: error), "application/json")
  end

  def harness_success(body, harness_id)
    result = JSON.parse(body, allow_duplicate_key: false)
    unless result.is_a?(Hash) && result.keys.sort == %w[harness_id status] &&
        result["harness_id"] == harness_id && %w[starting running suspended exited].include?(result["status"])
      return failure(:invalid_runtime_response)
    end

    Response.new(200, JSON.generate(harness_id: harness_id, status: result.fetch("status")), "application/json")
  rescue JSON::ParserError
    failure(:invalid_runtime_response)
  end

  def preview_success(body, preview_id)
    unless ascii_json_body?(body) && !body.match?(%r{[/\\]})
      return failure(:invalid_runtime_response)
    end
    expected = {"preview_id" => preview_id, "status" => "connected"}
    return failure(:invalid_runtime_response) unless JSON.parse(body, allow_duplicate_key: false) == expected

    Response.new(200, JSON.generate(expected), "application/json")
  rescue JSON::ParserError
    failure(:invalid_runtime_response)
  end

  def cancel_success(body, sandbox_id)
    return failure(:invalid_runtime_response) unless ascii_json_body?(body)

    result = JSON.parse(body, allow_comments: false, allow_duplicate_key: false, max_nesting: 4)
    unless result.is_a?(Hash) && result.keys.sort == %w[sandbox_id status] && result["sandbox_id"] == sandbox_id &&
        %w[running exited].include?(result["status"])
      return failure(:invalid_runtime_response)
    end

    Response.new(200, JSON.generate(result), "application/json")
  rescue JSON::ParserError
    failure(:invalid_runtime_response)
  end

  def ascii_json_body?(body)
    [Encoding::BINARY, Encoding::UTF_8, Encoding::US_ASCII].include?(body.encoding) && body.ascii_only?
  end

  def nomad_sandbox_success(body, sandbox_id, details:, show:)
    result = JSON.parse(body, allow_comments: false, allow_duplicate_key: false)
    return failure(:invalid_runtime_response) unless sandbox_status?(result, sandbox_id)

    keys = %w[sandbox_id status]
    if result.key?("workspace_ready")
      return failure(:invalid_runtime_response) unless result["status"] == "exited" && [true, false].include?(result["workspace_ready"])

      keys << "workspace_ready"
    end
    output_keys = %w[exit_code stdout stderr]
    if (show && result["status"] == "exited") || (details && output_keys.any? { |key| result.key?(key) })
      return failure(:invalid_runtime_response) unless sandbox_output?(result)

      keys.concat(output_keys)
    end
    return failure(:invalid_runtime_response) unless (result.keys - keys).empty?

    Response.new(200, JSON.generate(result), "application/json")
  rescue JSON::ParserError
    failure(:invalid_runtime_response)
  end

  def valid_sandbox_success?(body, sandbox_id, output:)
    result = JSON.parse(body, allow_duplicate_key: false)
    sandbox_status?(result, sandbox_id) && (!output || result["status"] != "exited" || sandbox_output?(result))
  rescue JSON::ParserError
    false
  end

  def sandbox_status?(result, sandbox_id)
    result.is_a?(Hash) && result["sandbox_id"] == sandbox_id && SANDBOX_STATUSES.include?(result["status"])
  end

  def sandbox_output?(result)
    result["exit_code"].is_a?(Integer) && result["stdout"].is_a?(String) && result["stderr"].is_a?(String)
  end
end
