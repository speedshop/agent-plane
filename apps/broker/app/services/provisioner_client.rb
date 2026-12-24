require "cgi"

class ProvisionerClient
  MAX_OUTPUT_BYTES = 4 * 1024 * 1024

  class Unconfirmed < StandardError; end
  class Absent < Unconfirmed; end
  class CapacityExhausted < StandardError; end

  class Rejected < Unconfirmed
    attr_reader :status, :error_code

    def initialize(status, error_code = nil)
      @status = status
      @error_code = error_code
      super("provisioner rejected request (HTTP #{status}: #{error_code || 'rejected'})")
    end
  end

  def initialize(settings)
    @settings = settings
    @nomad = settings.nomad_dispatch
    uri = settings.provisioner_uri
    if uri.scheme == "unix"
      @socket = uri.path
      @endpoint = "http://localhost/v1/sandboxes"
    else
      @socket = nil
      @endpoint = uri.to_s
    end
    @previews = @endpoint.delete_suffix("/sandboxes") + "/previews"
    @harnesses = @endpoint.delete_suffix("/sandboxes") + "/harnesses"
    @token = settings.provisioner_token
    @http = AgentPlaneShared::HttpClient.new(
      socket: @socket,
      auth_header: "Bearer #{@token}",
      connect_timeout: 3,
      total_timeout: 20,
      max_response_bytes: MAX_OUTPUT_BYTES
    )
  end

  def disk_usage_percent
    perform(:get, @endpoint.delete_suffix("/sandboxes") + "/host/disk", nil, 1024)
  end

  def connect_preview(preview, grant)
    perform(:post, @previews, preview, 4096, strict_receipt: true, json: {lease: grant})
  end

  def renew(lease, grant, expires_at)
    path, key, id = if lease.is_a?(HarnessLease)
      [@harnesses, "harness_id", lease.harness_id]
    else
      [@endpoint, "sandbox_id", lease.sandbox_id]
    end
    reply = @http.json_request(:post, "#{path}/#{id}/renew", body: {lease: grant}, max_response_bytes: 4096)
    raise Unconfirmed unless reply.status == 200 &&
      CompactJws.parse_json(reply.to_s) == {key => id, "status" => "running", "expires_at" => expires_at}
  rescue AgentPlaneShared::HttpClient::Error, JSON::ParserError
    raise Unconfirmed
  end

  def start_harness(lease)
    status = start_placement(@harnesses, lease).fetch("status")
    raise Unconfirmed unless %w[starting running].include?(status)

    status
  end

  def suspend_harness(lease, grant)
    perform(:post, "#{@harnesses}/#{lease.harness_id}/suspend", lease, 4096,
      json: lease_payload(lease, grant: grant, operation: "terminate")).fetch("status")
  end

  def inspect_harness(lease)
    perform(:get, "#{@harnesses}/#{lease.harness_id}", lease, 4096).fetch("status")
  end

  def start_sandbox(lease)
    result = start_placement(@endpoint, lease)
    raise Unconfirmed if result["status"] == "archived"
    result
  end

  def lifecycle(lease, action, grant)
    op = (action == "archive") ? "terminate" : action
    result = perform(:post, "#{@endpoint}/#{lease.sandbox_id}/#{action}", lease, 4096,
      json: lease_payload(lease, grant: grant, operation: op))
    status = result.fetch("status")
    allowed = action == "archive" ? %w[archived] : %w[starting running suspended]
    raise Unconfirmed unless allowed.include?(status)
    status
  end

  def cancel_sandbox(lease, grant)
    result = perform(:post, "#{@endpoint}/#{lease.sandbox_id}/cancel", lease, 4096, strict_receipt: true,
      json: lease_payload(lease, grant: grant, operation: "terminate"))
    raise Unconfirmed unless result.keys.sort == %w[sandbox_id status] && %w[running exited].include?(result["status"])
    result.fetch("status")
  end

  def inspect_sandbox(lease)
    result = perform(:get, "#{@endpoint}/#{lease.sandbox_id}", lease, MAX_OUTPUT_BYTES)
    return result.slice("sandbox_id", "status") unless result["status"] == "exited"

    unless result["exit_code"].is_a?(Integer) && result["stdout"].is_a?(String) && result["stderr"].is_a?(String)
      raise Unconfirmed
    end
    result.slice("sandbox_id", "status", "exit_code", "stdout", "stderr", "workspace_ready")
  end

  def revoke_session(session_id)
    url = @endpoint.delete_suffix("/sandboxes") + "/sessions/#{session_id}/revoke"
    reply = @http.json_request(
      :post,
      url,
      body: {session_id: session_id},
      timeout: {connect_timeout: 2, total_request_timeout: 5},
      max_response_bytes: 4096
    )
    reply.success?
  rescue AgentPlaneShared::HttpClient::Error, StandardError
    false
  end

  def upload_scratch_snapshot(session_id, bundle_bytes, branch: nil)
    url = @endpoint.delete_suffix("/sandboxes") + "/sessions/#{CGI.escape(session_id.to_s)}/scratch_snapshot"
    headers = {"Content-Type" => "application/octet-stream"}
    headers["X-Agent-Plane-Scratch-Branch"] = branch if branch.is_a?(String) && !branch.strip.empty?
    reply = @http.raw_request(
      :post,
      url,
      body: bundle_bytes,
      headers: headers,
      timeout: {connect_timeout: 3, total_request_timeout: 30},
      max_response_bytes: 16_384
    )

    unless [200, 201].include?(reply.status)
      error_code = extract_error_code(reply.to_s)
      raise Rejected.new(reply.status, error_code) if (400..499).cover?(reply.status)
      raise Unconfirmed
    end

    result = CompactJws.parse_json(reply.to_s)
    unless result.is_a?(Hash) && result["session_id"] == session_id &&
        result["ref"].is_a?(String) && ScratchSnapshot::REF_PATTERN.match?(result["ref"]) &&
        result["scratch_git_url"].is_a?(String) && !result["scratch_git_url"].empty?
      raise Unconfirmed
    end
    result
  rescue AgentPlaneShared::HttpClient::Error, JSON::ParserError
    raise Unconfirmed, cause: nil
  end

  private

  def start_placement(endpoint, lease)
    url = @nomad ? endpoint.sub(%r{/v1/}, "/v1/nomad/") : endpoint
    op = lease.is_a?(HarnessLease) ? "place_harness" : "create"
    perform(:post, url, lease, 4096, nomad_create: !!@nomad,
      json: lease_payload(lease, grant: lease.signed_lease, operation: op))
  end

  def lease_payload(lease, grant:, operation:)
    payload = {lease: grant}
    envelope = seal_operation_credential_for(lease, operation: operation)
    payload[:sealed_operation_credential] = envelope if envelope
    payload
  end

  def seal_operation_credential_for(lease, operation:)
    return nil unless defined?(EnrolledSurface) && lease.respond_to?(:runtime_id) && lease.runtime_id.present?
    return nil unless SurfaceOperationCredentialService::VALID_OPERATIONS.include?(operation.to_s)

    surface = EnrolledSurface.active.find_by(name: lease.runtime_id)
    return nil unless surface&.sealed_credential

    sandbox_id = if lease.respond_to?(:sandbox_id)
      lease.sandbox_id
    elsif lease.respond_to?(:harness_id)
      lease.harness_id
    end
    SurfaceOperationCredentialService.seal!(
      surface: surface,
      operation: operation,
      operation_id: lease.operation_id,
      sandbox_id: sandbox_id
    )
  rescue SurfaceOperationCredentialService::SealingError
    nil
  end

  def queued_placement(reply, lease, dispatch:)
    id_field, id = case lease
    when SandboxLease then ["sandbox_id", lease.sandbox_id]
    when HarnessLease then ["harness_id", lease.harness_id]
    else raise Unconfirmed
    end
    raise Unconfirmed unless NomadHttp.json(reply) == {id_field => id, "status" => "queued"}

    if dispatch
      @nomad.dispatch(lease, @settings)
    else
      lease.reload
      raise Unconfirmed unless lease.status == "starting" && lease.expires_at > Time.now.to_i &&
        (!lease.is_a?(SandboxLease) || lease.confirmed_at)
    end
    {id_field => id, "status" => "starting"}
  end

  def perform(method, url, lease, limit, strict_receipt: false, nomad_create: false, json: nil)
    nomad_opts = @nomad ? {disable_proxy: true, resolver_class: :native, response_class: NomadHttp::Response} : {}
    reply = @http.json_request(
      method,
      url,
      body: json,
      max_response_bytes: limit,
      **nomad_opts
    )
    if @nomad && reply.status == 202 && (nomad_create || method == :get)
      result = queued_placement(reply, lease, dispatch: nomad_create)
      record_placement(reply, lease)
      return result
    end
    if method == :get && reply.status == 404 &&
        (reply.to_s.empty? || %w[unknown_sandbox unknown_harness runtime_rejected].include?(extract_error_code(reply.to_s)))
      raise Absent
    end
    unless reply.status == 200
      error_code = extract_error_code(reply.to_s)
      Rails.logger.warn("provisioner request failed method=#{method} status=#{reply.status} error=#{error_code || "unknown"}")
      raise CapacityExhausted, "provisioner capacity exhausted" if reply.status == 503 && error_code == "capacity_exhausted"
      raise Rejected.new(reply.status, error_code) if (400..499).cover?(reply.status)
      raise Unconfirmed
    end

    body = reply.to_s
    if strict_receipt
      raise Unconfirmed unless [Encoding::BINARY, Encoding::UTF_8, Encoding::US_ASCII].include?(body.encoding) &&
        body.ascii_only? && !body.match?(%r{[/\\]})
    end
    result = CompactJws.parse_json(body)
    if lease.nil?
      raise Unconfirmed unless result.is_a?(Hash) && result["runtime_id"] == @settings.runtime_id &&
        result["disk_usage_percent"].is_a?(Integer) && result["disk_usage_percent"].between?(0, 100)

      return result.fetch("disk_usage_percent")
    end
    if lease.is_a?(PreviewGrant)
      raise Unconfirmed unless result == {"preview_id" => lease.preview_id, "status" => "connected"}
      return result
    end
    if lease.is_a?(HarnessLease)
      unless result.is_a?(Hash) && result.keys.sort == %w[harness_id status] &&
          result["harness_id"] == lease.harness_id && HarnessLease::TRANSITIONS.key?(result["status"])
        raise Unconfirmed
      end
      record_placement(reply, lease)
      return result
    end
    allowed = lease.workspace_id ? %w[starting running suspended archived exited] : %w[running exited]
    unless result.is_a?(Hash) && result["sandbox_id"] == lease.sandbox_id && allowed.include?(result["status"])
      raise Unconfirmed
    end
    record_placement(reply, lease)
    result
  rescue AgentPlaneShared::HttpClient::Error, JSON::ParserError
    raise Unconfirmed, cause: nil
  end

  def record_placement(reply, lease)
    metadata = PlacementMetadata.read(reply)
    return if metadata.empty? || lease.placement_metadata_json.present?

    lease.update_column(:placement_metadata_json, JSON.generate(metadata))
  end

  def extract_error_code(raw)
    return nil if raw.nil? || raw.empty?

    parsed = CompactJws.parse_json(raw)
    parsed["error"] if parsed.is_a?(Hash) && parsed["error"].is_a?(String)
  rescue JSON::ParserError
    nil
  end
end
