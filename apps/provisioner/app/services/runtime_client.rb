require "json"
require "logger"

class RuntimeClient
  Response = Data.define(:status, :body, :content_type)
  PATH = "http://localhost/v1/sandboxes"
  HARNESSES_PATH = "http://localhost/v1/harnesses"
  NOMAD_SANDBOXES_PATH = "http://localhost/v1/nomad/sandboxes"
  NOMAD_HARNESSES_PATH = "http://localhost/v1/nomad/harnesses"
  PREVIEWS_PATH = "http://localhost/v1/previews"
  BOUNDED_MAX_BYTES = 4096
  SANDBOX_OUTPUT_MAX_BYTES = 4 * 1024 * 1024
  PANE_MAX_BYTES = 64 * 1024
  SANDBOX_STATUSES = %w[starting running suspended archived exited].freeze

  def initialize(configuration)
    @configuration = configuration
    @http = AgentPlaneShared::HttpClient.new(
      socket: @configuration.runtime_socket,
      auth_header: -> { @configuration.runtime_authorization },
      connect_timeout: 2,
      total_timeout: 30,
      max_response_bytes: BOUNDED_MAX_BYTES,
      debug_level: 1,
      debug: Logger.new(nil),
      body_threshold_size: Float::INFINITY
    )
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

  def sandbox_tool(sandbox_id, body:, timeout: 30)
    runtime_url = ENV["PROVISIONER_RUNTIME_URL"].presence
    upstream = if runtime_url
      token = ENV["PROVISIONER_RUNTIME_TOKEN"].to_s
      auth = token.empty? ? nil : "Bearer #{token}"
      client = AgentPlaneShared::HttpClient.new(
        auth_header: auth,
        connect_timeout: 2,
        total_timeout: timeout,
        max_response_bytes: SANDBOX_OUTPUT_MAX_BYTES,
        debug_level: 1,
        debug: Logger.new(nil),
        body_threshold_size: Float::INFINITY
      )
      client.json_request(:post, "#{runtime_url.chomp("/")}/v1/sandboxes/#{sandbox_id}/tools", body: body)
    else
      @http.json_request(
        :post,
        "#{PATH}/#{sandbox_id}/tools",
        body: body,
        timeout: {connect_timeout: 2, total_request_timeout: timeout},
        max_response_bytes: SANDBOX_OUTPUT_MAX_BYTES
      )
    end

    content_type = upstream.content_type
    Response.new(upstream.status, upstream.body, (content_type == "application/json") ? content_type : "text/plain")
  rescue AgentPlaneShared::HttpClient::Error => error
    failure(:runtime_unavailable, context: "op=tools sandbox_id=#{sandbox_id}", exception: error)
  end

  def create_harness(lease, harness_id:)
    path = @configuration.nomad? ? NOMAD_HARNESSES_PATH : HARNESSES_PATH
    request(:post, path, harness_id, kind: :harness, pending: :queued, json: {lease: lease})
  end

  def show_harness(harness_id)
    request(:get, "#{HARNESSES_PATH}/#{harness_id}", harness_id, kind: :harness, pending: :queued)
  end

  def renew(lease, id, harness:, expires_at:)
    path, key = harness ? [HARNESSES_PATH, "harness_id"] : [PATH, "sandbox_id"]
    reply = @http.json_request(:post, "#{path}/#{id}/renew", body: {lease: lease}, max_response_bytes: BOUNDED_MAX_BYTES)
    return rejection(reply.status) unless reply.status == 200

    receipt = JSON.parse(reply.body, allow_duplicate_key: false)
    return failure(:invalid_runtime_response) unless receipt == {key => id, "status" => "running", "expires_at" => expires_at}

    Response.new(200, reply.body, "application/json")
  rescue JSON::ParserError
    failure(:invalid_runtime_response)
  rescue AgentPlaneShared::HttpClient::Error => error
    failure(:runtime_unavailable, context: "op=renew #{key}=#{id}", exception: error)
  end

  def suspend_harness(lease, harness_id:)
    request(:post, "#{HARNESSES_PATH}/#{harness_id}/suspend", harness_id, kind: :harness, pending: :suspend, json: {lease: lease})
  end

  def pane(harness_id, authorization:, body:)
    upstream = @http.json_request(
      :post,
      "#{HARNESSES_PATH}/#{harness_id}/pane",
      body: body,
      authorization: authorization,
      idempotent: true,
      timeout: {connect_timeout: 2, total_request_timeout: 10},
      max_response_bytes: PANE_MAX_BYTES
    )

    content_type = upstream.content_type
    Response.new(upstream.status, upstream.body, (content_type == "application/json") ? content_type : "text/plain")
  rescue AgentPlaneShared::HttpClient::Error => error
    failure(:runtime_unavailable, context: "op=pane harness_id=#{harness_id}", exception: error)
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

  def request(method, url, resource_id, kind: :sandbox, pending: nil, json: nil, body: nil)
    sandbox_show = kind == :sandbox && method == :get
    sandbox_details = kind == :sandbox && (sandbox_show || pending.nil?)
    bounded = kind != :sandbox || @configuration.nomad?
    limit = sandbox_details ? SANDBOX_OUTPUT_MAX_BYTES : BOUNDED_MAX_BYTES

    upstream = @http.json_request(
      method,
      url,
      body: json.nil? ? body : json,
      idempotent: method == :get,
      bounded: bounded,
      max_response_bytes: bounded ? limit : nil
    )

    if upstream.status == 200
      reply_body = upstream.body
      return harness_success(reply_body, resource_id) if kind == :harness
      return preview_success(reply_body, resource_id) if kind == :preview
      return cancel_success(reply_body, resource_id) if kind == :cancel
      return nomad_sandbox_success(reply_body, resource_id, details: sandbox_details, show: sandbox_show) if @configuration.nomad?
      return failure(:invalid_runtime_response) unless valid_sandbox_success?(reply_body, resource_id, output: sandbox_show)

      return Response.new(200, reply_body, "application/json")
    elsif upstream.status == 202 && @configuration.nomad? && pending && upstream.body.empty?
      if pending == :suspend
        return Response.new(503, JSON.generate(error: :operation_pending), "application/json")
      else
        id_key = (kind == :harness) ? :harness_id : :sandbox_id
        return queued_response(resource_id, id_key)
      end
    elsif upstream.status == 404 && sandbox_show && @configuration.nomad? && upstream.body.empty?
      return Response.new(404, JSON.generate(error: :unknown_sandbox), "application/json")
    elsif upstream.status == 503 && capacity_exhausted_body?(upstream.body)
      return Response.new(503, JSON.generate(error: :capacity_exhausted), "application/json")
    elsif (400..599).cover?(upstream.status)
      return rejection(upstream.status) if bounded

      content_type = upstream.content_type
      return Response.new(upstream.status, upstream.body, (content_type == "application/json") ? content_type : "text/plain")
    else
      return failure(:invalid_runtime_response)
    end
  rescue AgentPlaneShared::HttpClient::Error => error
    failure(:runtime_unavailable, context: "method=#{method} path=#{path} kind=#{kind} id=#{resource_id}", exception: error)
  end

  def queued_response(resource_id, id_key)
    Response.new(202, JSON.generate(id_key => resource_id, status: "queued"), "application/json")
  end

  def rejection(status)
    Response.new(status, JSON.generate(error: :runtime_rejected), "application/json")
  end

  def capacity_exhausted_body?(body)
    return false unless ascii_json_body?(body)

    JSON.parse(body, allow_comments: false, allow_duplicate_key: false, max_nesting: 2) == {"error" => "capacity_exhausted"}
  rescue JSON::ParserError
    false
  end

  def failure(error, context: nil, exception: nil)
    parts = ["Host runtime request failed: #{error}"]
    parts << context if context
    parts << "error=#{exception.class}: #{exception.message}" if exception
    Rails.logger.warn(parts.join(" "))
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
