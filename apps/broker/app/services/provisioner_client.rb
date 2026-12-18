require "cgi"
require "httpx"

class ProvisionerClient
  MAX_OUTPUT_BYTES = 4 * 1024 * 1024

  class Unconfirmed < StandardError; end
  class Absent < Unconfirmed; end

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
      @transport = {transport: "unix", addresses: [uri.path]}
      @endpoint = "http://localhost/v1/sandboxes"
    else
      @transport = {}
      @endpoint = uri.to_s
    end
    @previews = @endpoint.delete_suffix("/sandboxes") + "/previews"
    @harnesses = @endpoint.delete_suffix("/sandboxes") + "/harnesses"
    @token = settings.provisioner_token
  end

  def connect_preview(preview, grant)
    perform(:post, @previews, preview, 4096, strict_receipt: true, json: {lease: grant})
  end

  def start_harness(lease)
    status = start_placement(@harnesses, lease).fetch("status")
    raise Unconfirmed unless %w[starting running].include?(status)

    status
  end

  def suspend_harness(lease, grant)
    perform(:post, "#{@harnesses}/#{lease.harness_id}/suspend", lease, 4096, json: {lease: grant}).fetch("status")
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
    result = perform(:post, "#{@endpoint}/#{lease.sandbox_id}/#{action}", lease, 4096, json: {lease: grant})
    status = result.fetch("status")
    allowed = action == "archive" ? %w[archived] : %w[starting running suspended]
    raise Unconfirmed unless allowed.include?(status)
    status
  end

  def cancel_sandbox(lease, grant)
    result = perform(:post, "#{@endpoint}/#{lease.sandbox_id}/cancel", lease, 4096, strict_receipt: true, json: {lease: grant})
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

  def inspect_sandbox_files(lease, payload)
    url = "#{@endpoint}/#{lease.sandbox_id}/inspect"
    headers = {"Authorization" => "Bearer #{@token}"}
    session = HTTPX.with(**@transport, debug_redact: true, http1_class: BoundedHttp1,
      ssl: {alpn_protocols: ["http/1.1"]}, decompress_response_body: false,
      timeout: {connect_timeout: 3, total_request_timeout: 20}, max_response_body_size: MAX_OUTPUT_BYTES,
      headers: {"Accept" => "application/json", "Accept-Encoding" => "identity", "Connection" => "close"})
    reply = session.request(:post, url, headers: headers, json: payload)
    raise Unconfirmed if reply.is_a?(HTTPX::ErrorResponse)

    unless reply.status == 200
      error_code = extract_error_code(reply.to_s)
      raise Rejected.new(reply.status, error_code) if (400..499).cover?(reply.status)
      raise Unconfirmed
    end

    JSON.parse(reply.to_s)
  rescue JSON::ParserError
    raise Unconfirmed
  ensure
    reply&.close
    session&.close
  end

  def revoke_session(session_id)
    url = @endpoint.delete_suffix("/sandboxes") + "/sessions/#{session_id}/revoke"
    headers = {"Authorization" => "Bearer #{@token}"}
    session = HTTPX.with(**@transport, debug_redact: true, http1_class: BoundedHttp1,
      ssl: {alpn_protocols: ["http/1.1"]}, decompress_response_body: false,
      timeout: {connect_timeout: 2, total_request_timeout: 5}, max_response_body_size: 4096,
      headers: {"Accept" => "application/json", "Accept-Encoding" => "identity", "Connection" => "close"})
    reply = session.request(:post, url, headers: headers, json: {session_id: session_id})
    !reply.is_a?(HTTPX::ErrorResponse) && reply.status.between?(200, 299)
  rescue StandardError
    false
  ensure
    reply&.close
    session&.close
  end

  def upload_scratch_snapshot(session_id, bundle_bytes, branch: nil)
    url = @endpoint.delete_suffix("/sandboxes") + "/sessions/#{CGI.escape(session_id.to_s)}/scratch_snapshot"
    headers = {
      "Authorization" => "Bearer #{@token}",
      "Content-Type" => "application/octet-stream"
    }
    headers["X-Agent-Plane-Scratch-Branch"] = branch if branch.is_a?(String) && !branch.strip.empty?
    session = HTTPX.with(**@transport, debug_redact: true, http1_class: BoundedHttp1,
      ssl: {alpn_protocols: ["http/1.1"]}, decompress_response_body: false,
      timeout: {connect_timeout: 3, total_request_timeout: 30}, max_response_body_size: 16_384,
      headers: {"Accept" => "application/json", "Accept-Encoding" => "identity", "Connection" => "close"})
    reply = session.request(:post, url, headers: headers, body: bundle_bytes)
    raise Unconfirmed if reply.is_a?(HTTPX::ErrorResponse)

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
  rescue JSON::ParserError
    raise Unconfirmed, cause: nil
  ensure
    reply&.close
    session&.close
  end

  private

  def start_placement(endpoint, lease)
    url = @nomad ? endpoint.sub(%r{/v1/}, "/v1/nomad/") : endpoint
    perform(:post, url, lease, 4096, nomad_create: !!@nomad, json: {lease: lease.signed_lease})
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

  def perform(method, url, lease, limit, strict_receipt: false, nomad_create: false, **options)
    headers = {"Authorization" => "Bearer #{@token}"}
    session = if @nomad
      NomadHttp.session(limit, **@transport)
    else
      HTTPX.with(**@transport, debug_redact: true, http1_class: BoundedHttp1,
        ssl: {alpn_protocols: ["http/1.1"]}, decompress_response_body: false,
        timeout: {connect_timeout: 3, total_request_timeout: 20}, max_response_body_size: limit,
        headers: {"Accept" => "application/json", "Accept-Encoding" => "identity", "Connection" => "close"})
    end
    reply = session.request(method, url, headers: headers, **options)
    raise Unconfirmed if reply.is_a?(HTTPX::ErrorResponse)
    if @nomad && reply.status == 202 && (nomad_create || method == :get)
      return queued_placement(reply, lease, dispatch: nomad_create)
    end
    if method == :get && reply.status == 404 &&
        (reply.to_s.empty? || %w[unknown_sandbox unknown_harness runtime_rejected].include?(extract_error_code(reply.to_s)))
      raise Absent
    end
    unless reply.status == 200
      error_code = extract_error_code(reply.to_s)
      Rails.logger.warn("provisioner request failed method=#{method} status=#{reply.status} error=#{error_code || "unknown"}")
      raise Rejected.new(reply.status, error_code) if (400..499).cover?(reply.status)
      raise Unconfirmed
    end

    body = reply.to_s
    if strict_receipt
      raise Unconfirmed unless [Encoding::BINARY, Encoding::UTF_8, Encoding::US_ASCII].include?(body.encoding) &&
        body.ascii_only? && !body.match?(%r{[/\\]})
    end
    result = CompactJws.parse_json(body)
    if lease.is_a?(PreviewGrant)
      raise Unconfirmed unless result == {"preview_id" => lease.preview_id, "status" => "connected"}
      return result
    end
    if lease.is_a?(HarnessLease)
      unless result.is_a?(Hash) && result.keys.sort == %w[harness_id status] &&
          result["harness_id"] == lease.harness_id && HarnessLease::TRANSITIONS.key?(result["status"])
        raise Unconfirmed
      end
      return result
    end
    allowed = lease.workspace_id ? %w[starting running suspended archived exited] : %w[running exited]
    unless result.is_a?(Hash) && result["sandbox_id"] == lease.sandbox_id && allowed.include?(result["status"])
      raise Unconfirmed
    end
    result
  rescue JSON::ParserError
    raise Unconfirmed, cause: nil
  ensure
    reply&.close
    session&.close
  end

  def extract_error_code(raw)
    return nil if raw.nil? || raw.empty?

    parsed = CompactJws.parse_json(raw)
    parsed["error"] if parsed.is_a?(Hash) && parsed["error"].is_a?(String)
  rescue JSON::ParserError
    nil
  end
end
