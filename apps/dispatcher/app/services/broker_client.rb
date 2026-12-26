require "cgi"
require "json"

class BrokerClient
  MAX_REPLY_BYTES = 4 * 1024 * 1024
  COMMAND_STATUSES = %w[starting running expired exited].freeze
  CANCEL_STATUSES = %w[running exited].freeze
  WORKSPACE_STATUSES = %w[starting running suspended archived exited expired].freeze
  DEMAND_STATUSES = (WORKSPACE_STATUSES - %w[archived]).freeze
  HARNESS_STATUSES = %w[starting running stopping suspended exited expired].freeze
  HARNESS_SUSPEND_STATUSES = %w[stopping suspended exited expired].freeze
  LIFECYCLE_STATUSES = {
    "suspend" => %w[starting running suspended],
    "archive" => %w[archived]
  }.freeze
  POST_ERRORS = {
    400 => %w[invalid_request],
    401 => %w[unauthorized],
    403 => %w[launch_not_authorized],
    409 => %w[operation_conflict capacity_exhausted catalog_revision_superseded],
    422 => %w[no_qualifying_surface],
    502 => %w[provisioner_unconfirmed],
    503 => %w[capacity_exhausted]
  }.freeze

  class Unconfirmed < StandardError
    attr_reader :retryable, :http_status

    def initialize(message = nil, retryable: true, http_status: nil)
      super(message)
      @retryable = retryable
      @http_status = http_status
    end
  end

  class NotFound < Unconfirmed
    def initialize(message = nil)
      super(message, retryable: false, http_status: 404)
    end
  end

  class RequestRejected < StandardError
    attr_reader :status, :detail

    def initialize(error, status, detail: nil)
      super(error)
      @status = status
      @detail = detail
    end
  end

  def initialize(configuration)
    @uri = configuration.broker_uri
    @harness_uri = @uri.merge("/v1/harnesses")
    @token = configuration.broker_token
    @socket = configuration.broker_socket
    @http = AgentPlaneShared::HttpClient.new(
      base_url: @uri,
      socket: @socket,
      auth_header: "Bearer #{@token}",
      connect_timeout: 3,
      total_timeout: 25,
      max_response_bytes: MAX_REPLY_BYTES,
      debug_level: 1
    )
  end

  def launch(token, workspace:)
    post_launch(@uri, token, placement_statuses(workspace))
  end

  def lifecycle(action, sandbox_id, token)
    result = post_launch("#{@uri}/#{sandbox_id}/#{action}", token, LIFECYCLE_STATUSES.fetch(action))
    raise Unconfirmed unless result["sandbox_id"] == sandbox_id

    result
  end

  def cancel(sandbox_id, token)
    status, body = submit_launch("#{@uri}/#{sandbox_id}/cancel", token)
    unless status == 200 && body.keys.sort == %w[sandbox_id status] && body["sandbox_id"] == sandbox_id &&
        CANCEL_STATUSES.include?(body["status"])
      raise Unconfirmed
    end

    body
  end

  def show(sandbox_id, workspace:)
    status, body = exchange(:get, "#{@uri}/#{sandbox_id}", idempotent: false)
    raise NotFound.new(body["error"] || "unknown_sandbox") if status == 404
    raise Unconfirmed.new(body["error"], retryable: false, http_status: status) unless status == 200 && body["sandbox_id"] == sandbox_id

    result = sandbox_result(body, placement_statuses(workspace))
    if body.key?("recover_from")
      id = body["recover_from"]
      raise Unconfirmed unless workspace && %w[exited expired].include?(result["status"]) && id.is_a?(String) && OperatorJws::ID.match?(id)
      result["recover_from"] = id
    end
    if result["status"] == "exited"
      exit_code, stdout, stderr = body.values_at("exit_code", "stdout", "stderr")
      raise Unconfirmed unless exit_code.is_a?(Integer) && stdout.is_a?(String) && stderr.is_a?(String)

      result.merge!("exit_code" => exit_code, "stdout" => stdout, "stderr" => stderr)
    end
    result
  end

  def preview(token, revoke_id: nil)
    path = revoke_id ? "/v1/previews/#{revoke_id}/revoke" : "/v1/previews"
    status, result = submit_launch(@uri.merge(path), token)
    raise RequestRejected.new("preview_busy", 503) if status == 503 && result == {"error" => "preview_busy"}
    raise Unconfirmed unless status == 200
    result
  end

  def launch_harness(token)
    harness_result(*submit_launch(@harness_uri, token))
  end

  def show_harness(harness_id, timeout: nil)
    status, body = exchange(:get, "#{@harness_uri}/#{harness_id}", timeout: timeout, idempotent: timeout.nil?)
    raise NotFound.new(body["error"] || "unknown_harness") if status == 404
    harness_result(status, body, expected_id: harness_id)
  end

  def pane_token(harness_id)
    status, body = exchange(:get, "#{@harness_uri}/#{harness_id}")
    result = harness_result(status, body, expected_id: harness_id)
    harness_status = result.fetch("status")
    unless harness_status == "running"
      raise HostedPlacement::Conflict.new("Harness #{harness_id} is #{harness_status}", status: harness_status)
    end
    token = body["pane_token"]
    raise Unconfirmed unless token.is_a?(String) && /\A[A-Za-z0-9_-]{86}\z/.match?(token)
    token
  end

  def suspend_harness(harness_id, token, suspend_workspace: true)
    extra_headers = suspend_workspace ? {"X-Agent-Plane-Suspend-Workspace" => "1"} : {}
    harness_result(*submit_launch("#{@harness_uri}/#{harness_id}/suspend", token, extra_headers: extra_headers),
      expected_id: harness_id, allowed_statuses: HARNESS_SUSPEND_STATUSES)
  end

  def switch_harness_model(harness_id, model_id:)
    status, body = exchange(:post, "#{@harness_uri}/#{harness_id}/model", json: {model_id: model_id})
    return body if status == 200 && body.is_a?(Hash) && body["harness_id"] == harness_id

    if status == 403 || status == 400 || status == 409
      error = body.is_a?(Hash) ? body["error"].to_s : "model_not_allowed"
      raise RequestRejected.new(error.empty? ? "model_not_allowed" : error, status)
    end
    raise Unconfirmed
  end

  def list_catalog_proposals(status: nil)
    path = "/v1/catalog/proposals"
    path = "#{path}?status=#{CGI.escape(status)}" if status.is_a?(String) && !status.empty?
    exchange(:get, @uri.merge(path), max_nesting: 16)
  end

  def show_catalog_proposal(proposal_id)
    exchange(:get, @uri.merge("/v1/catalog/proposals/#{proposal_id}"), max_nesting: 16)
  end

  def approve_catalog_proposal(proposal_id)
    exchange(:post, @uri.merge("/v1/catalog/proposals/#{proposal_id}/approve"), max_nesting: 16, timeout: {connect_timeout: 3, total_request_timeout: 60})
  end

  def reject_catalog_proposal(proposal_id)
    exchange(:post, @uri.merge("/v1/catalog/proposals/#{proposal_id}/reject"), max_nesting: 16)
  end

  def authorize_mcp(mcp_token:, toolkit:, method: nil, tool_name: nil)
    body = {"mcp_token" => mcp_token, "toolkit" => toolkit}
    body["method"] = method if method.present?
    body["tool_name"] = tool_name if tool_name.present?
    exchange(:post, @uri.merge("/v1/mcp/authorize"), json: body, max_nesting: 16)
  end

  def publish_transcript_gist(session_id:, compartment:, filename:, content:, description:, public: false)
    body = {
      "session_id" => session_id,
      "compartment" => compartment,
      "filename" => filename,
      "content" => content,
      "description" => description,
      "public" => public == true
    }
    exchange(
      :post,
      @uri.merge("/v1/transcripts/gist"),
      json: body,
      max_nesting: 16,
      timeout: {connect_timeout: 5, total_request_timeout: 30}
    )
  end

  def demand_workspace(harness_id, proof)
    status, body = submit_launch("#{@harness_uri}/#{harness_id}/workspace", proof, idempotent: true, retry_statuses: [])
    raise RequestRejected.new("unknown_harness", 404) if status == 404 && body["error"] == "unknown_harness"
    if status == 422 && body["error"] == "workspace_startup_failed"
      detail = body["detail"].is_a?(String) ? body["detail"] : nil
      raise RequestRejected.new("workspace_startup_failed", 422, detail: detail)
    end

    operation_id, sandbox_id, resume_from, failure_detail = body.values_at(
      "operation_id", "sandbox_id", "resume_from", "failure_detail"
    )
    allowed_keys = %w[operation_id resume_from sandbox_id status]
    extra_keys = body.keys - allowed_keys - PlacementMetadata::FIELDS
    valid_extra = extra_keys.empty? || (extra_keys == ["failure_detail"] && failure_detail.is_a?(String))
    unless status == 200 && (allowed_keys - body.keys).empty? && valid_extra && OperatorJws.id?(operation_id) &&
        (resume_from.nil? || (OperatorJws.id?(resume_from) && resume_from != sandbox_id))
      raise Unconfirmed
    end

    result = sandbox_result(body, DEMAND_STATUSES).merge("operation_id" => operation_id, "resume_from" => resume_from)
    result["failure_detail"] = failure_detail if failure_detail.is_a?(String) && !failure_detail.empty?
    result
  end

  DISCOVER_CONNECT_TIMEOUT_SECONDS = 2
  DISCOVER_TOTAL_TIMEOUT_SECONDS = 12

  def discover_models(compartment: nil)
    uri = @uri.merge("/v1/models/discover")
    if compartment.is_a?(String) && !compartment.strip.empty?
      uri = URI.parse("#{uri}?compartment=#{CGI.escape(compartment)}")
    end

    status, body = exchange(
      :get,
      uri,
      max_nesting: 6,
      timeout: {connect_timeout: DISCOVER_CONNECT_TIMEOUT_SECONDS, total_request_timeout: DISCOVER_TOTAL_TIMEOUT_SECONDS}
    )
    return nil unless status == 200 && body.is_a?(Hash) && body["models"].is_a?(Array)

    routes = body["routes"].is_a?(Hash) ? body["routes"] : nil
    {"routes" => routes, "models" => body["models"]}
  rescue Unconfirmed
    nil
  end

  def evict_suspended(session_ids)
    status, body = exchange(:post, @uri.merge("/v1/sessions/evict"), json: {session_ids: session_ids})
    raise Unconfirmed unless status == 200 && body.is_a?(Hash) && body["disk_usage_percent"].is_a?(Integer) &&
      (!body.key?("archived_session_id") || session_ids.include?(body["archived_session_id"]))

    body
  end

  def renew_hosted_lease(placement)
    uri = @uri.merge("/v1/sessions/#{placement.session_id}/harnesses/#{placement.harness_id}/renew")
    status, body = exchange(:post, uri, timeout: {connect_timeout: 2, total_request_timeout: 10})
    raise Unconfirmed unless status == 200 && body["harness_id"] == placement.harness_id
  rescue Unconfirmed, RequestRejected
    Rails.logger.warn("Hosted lease renewal unconfirmed for harness #{placement.harness_id}")
  end

  def usage_limits
    uri = @uri.merge("/v1/usage/limits")
    status, body = exchange(:get, uri, max_nesting: 8, timeout: {connect_timeout: 2, total_request_timeout: 15})
    raise Unconfirmed unless status == 200 && body.is_a?(Hash) && body["version"] == 1 && body["accounts"].is_a?(Array)

    body
  end

  def session_inference_calls(session_id:, after_number: nil)
    path = "/v1/sessions/#{CGI.escape(session_id.to_s)}/inference_calls"
    path = "#{path}?after_number=#{after_number.to_i}" if after_number && after_number.to_i.positive?
    uri = @uri.merge(path)
    status, body = exchange(:get, uri, max_nesting: 6, timeout: {connect_timeout: 2, total_request_timeout: 10})
    return nil if status == 404
    raise Unconfirmed unless status == 200 && body.is_a?(Hash) && body["calls"].is_a?(Array)

    body
  end

  def revoke_session(session_id)
    uri = @uri.merge("/v1/sessions/#{CGI.escape(session_id.to_s)}/revoke")
    status, body = exchange(:post, uri, max_nesting: 6, timeout: {connect_timeout: 2, total_request_timeout: 10})
    raise Unconfirmed unless status == 200 && body.is_a?(Hash) && body["status"] == "revoked"

    body
  end

  def revoke_sandbox_identity(sandbox_id)
    uri = @uri.merge("/v1/stand_ins/#{CGI.escape(sandbox_id.to_s)}/revoke")
    status, body = exchange(:post, uri, max_nesting: 6, timeout: {connect_timeout: 2, total_request_timeout: 10})
    raise Unconfirmed unless status == 200 && body.is_a?(Hash)

    body
  end

  def upload_scratch_snapshot(session_id, bundle_bytes, branch: nil)
    uri = @uri.merge("/v1/sessions/#{CGI.escape(session_id.to_s)}/scratch_snapshot")
    extra_headers = {"Content-Type" => "application/octet-stream"}
    extra_headers["X-Agent-Plane-Scratch-Branch"] = branch if branch.is_a?(String) && !branch.strip.empty?
    status, body = exchange(
      :post,
      uri,
      body: bundle_bytes,
      extra_headers: extra_headers,
      timeout: {connect_timeout: 3, total_request_timeout: 30}
    )
    if (400..499).cover?(status)
      error = body["error"].is_a?(String) ? body["error"] : "invalid_scratch_bundle"
      detail = body["detail"].is_a?(String) ? body["detail"] : nil
      raise RequestRejected.new(error, status, detail: detail)
    end
    unless [200, 201].include?(status) && body["session_id"] == session_id &&
        body["ref"].is_a?(String) && HostedLaunch::SCRATCH_REF.match?(body["ref"])
      raise Unconfirmed
    end

    {"session_id" => session_id, "ref" => body["ref"]}
  end

  private

  def harness_result(http_status, body, expected_id: nil, allowed_statuses: HARNESS_STATUSES)
    harness_id, status = body.values_at("harness_id", "status")
    unless http_status == 200 && harness_id.is_a?(String) && OperatorJws::ID.match?(harness_id) &&
        (!expected_id || harness_id == expected_id) && allowed_statuses.include?(status)
      raise Unconfirmed.new(nil, retryable: !http_status.between?(400, 499))
    end

    body.slice("harness_id", "status", "lease_elapsed", *PlacementMetadata::FIELDS)
  end

  def placement_statuses(workspace)
    workspace ? WORKSPACE_STATUSES : COMMAND_STATUSES
  end

  def post_launch(uri, token, allowed_statuses)
    status, body = submit_launch(uri, token)
    raise Unconfirmed unless status == 200

    sandbox_result(body, allowed_statuses)
  end

  def submit_launch(uri, token, extra_headers: {}, idempotent: false, retry_statuses: AgentPlaneShared::HttpClient::RETRYABLE_STATUSES)
    status, body = exchange(:post, uri, json: {launch: token}, extra_headers: extra_headers, idempotent: idempotent, retry_statuses: retry_statuses)
    error = body["error"]
    raise RequestRejected.new(error, status) if POST_ERRORS.fetch(status, []).include?(error)

    [status, body]
  end

  def sandbox_result(body, allowed_statuses)
    sandbox_id, status = body.values_at("sandbox_id", "status")
    raise Unconfirmed unless sandbox_id.is_a?(String) && OperatorJws::ID.match?(sandbox_id) && allowed_statuses.include?(status)

    body.slice("sandbox_id", "status", *PlacementMetadata::FIELDS)
  end

  def exchange(method, uri, max_nesting: 4, timeout: nil, extra_headers: {}, body: nil, json: nil, idempotent: nil, retry_statuses: AgentPlaneShared::HttpClient::RETRYABLE_STATUSES)
    retry_enabled = idempotent.nil? ? (method == :get) : idempotent
    response = if !body.nil?
      @http.raw_request(
        method,
        uri,
        body: body,
        headers: extra_headers,
        idempotent: retry_enabled,
        retry_statuses: retry_statuses,
        timeout: timeout,
        stream: true
      )
    else
      @http.json_request(
        method,
        uri,
        body: json,
        headers: extra_headers,
        idempotent: retry_enabled,
        retry_statuses: retry_statuses,
        timeout: timeout,
        stream: true
      )
    end

    parsed = response.json(allow_comments: false, allow_duplicate_key: false, max_nesting: max_nesting)
    raise Unconfirmed unless parsed.is_a?(Hash)

    parsed.merge!(PlacementMetadata.read(response)) if response.status == 200 && (parsed.key?("sandbox_id") || parsed.key?("harness_id"))
    [response.status, parsed]
  rescue AgentPlaneShared::HttpClient::Error
    raise Unconfirmed
  end
end
