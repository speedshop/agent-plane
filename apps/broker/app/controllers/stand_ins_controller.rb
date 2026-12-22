require "base64"
require "net/http"
require "uri"

class StandInsController < ApplicationController
  MAX_BODY_BYTES = 32_768
  MAX_PROXY_BODY_BYTES = 16 * 1024 * 1024
  CREATE_KEYS = %w[sandbox_id session_id compartment env_var connection_name repository ttl_seconds].freeze
  EGRESS_KEYS = %w[repository stand_in_token host sandbox_attestation identity_check graphql_upstream_scoped].freeze
  ALLOWED_PROXY_METHODS = %w[GET POST PUT PATCH DELETE HEAD OPTIONS].freeze
  GRAPHQL_PATHS = %w[/graphql /api/graphql].freeze
  GRAPHQL_INLINE_REPO_RE = /repository\s*\(\s*owner\s*:\s*"([^"]+)"\s*,\s*name\s*:\s*"([^"]+)"/

  before_action :set_no_store
  before_action :authenticate_dispatcher, only: %i[create revoke]

  def create
    payload = read_json
    return unless payload

    return refuse("invalid_request", 400) unless (payload.keys - CREATE_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless compartment == @settings.compartment

    %w[sandbox_id env_var connection_name].each do |field|
      return refuse("invalid_request", 400) unless payload[field].is_a?(String)
    end
    if payload.key?("session_id") && !payload["session_id"].nil? && !payload["session_id"].is_a?(String)
      return refuse("invalid_request", 400)
    end
    if payload.key?("repository") && !payload["repository"].nil? && !payload["repository"].is_a?(String)
      return refuse("invalid_request", 400)
    end
    if payload.key?("ttl_seconds") && !payload["ttl_seconds"].nil? && !payload["ttl_seconds"].is_a?(Integer)
      return refuse("invalid_request", 400)
    end

    stand_in, raw_token = StandIn.issue!(
      sandbox_id: payload["sandbox_id"],
      session_id: payload["session_id"],
      compartment: compartment,
      env_var: payload["env_var"],
      connection_name: payload["connection_name"],
      repository: payload["repository"],
      ttl_seconds: payload["ttl_seconds"],
      max_ttl_seconds: @settings.max_lease_seconds
    )

    attestation = CompactJws.sign(
      {
        "aud" => "egress",
        "sub" => stand_in.sandbox_id,
        "jti" => SecureRandom.hex(16),
        "iat" => Time.now.to_i,
        "exp" => stand_in.expires_at.to_i
      },
      @settings.lease_key,
      type: "ap-egress+jwt"
    )

    Rails.logger.info(
      "stand_in issued sandbox_id=#{stand_in.sandbox_id} env_var=#{stand_in.env_var} connection=#{stand_in.connection_name} compartment=#{stand_in.compartment}"
    )
    render json: stand_in.to_api_hash.merge("token" => raw_token, "sandbox_attestation" => attestation), status: :created
  rescue Connection::NotFound
    refuse("connection_unavailable", 404)
  rescue StandIn::UnscopedTokenDisallowed
    refuse("unscoped_token_disallowed", 422)
  rescue ActiveRecord::RecordInvalid
    refuse("invalid_stand_in", 422)
  end

  def egress
    candidate = bearer_token
    egress_proxy = egress_service_token?(candidate)

    payload = read_json(allow_empty: true)
    return unless payload

    return refuse("invalid_request", 400) unless (payload.keys - EGRESS_KEYS).empty?
    %w[repository stand_in_token host sandbox_attestation].each do |field|
      if payload.key?(field) && !payload[field].nil? && !payload[field].is_a?(String)
        return refuse("invalid_request", 400)
      end
    end

    if payload.key?("identity_check") && ![true, false, nil].include?(payload["identity_check"])
      return refuse("invalid_request", 400)
    end
    if payload.key?("graphql_upstream_scoped") && ![true, false, nil].include?(payload["graphql_upstream_scoped"])
      return refuse("invalid_request", 400)
    end

    stand_in_candidate = egress_proxy ? (payload["stand_in_token"] || request.headers["X-Stand-In-Token"]) : candidate
    return unless authenticate_stand_in_token(stand_in_candidate)

    if egress_proxy
      attestation = payload["sandbox_attestation"] || request.headers["X-Agent-Plane-Sandbox-Attestation"]
      return unless verify_sandbox_attestation(attestation)
    end

    identity_check = payload["identity_check"] == true && payload["repository"].blank?
    graphql_upstream_scoped =
      egress_proxy &&
      !identity_check &&
      payload["graphql_upstream_scoped"] == true &&
      payload["repository"].blank? &&
      @stand_in.repository.present?

    unless identity_check || @stand_in.repository_allowed?(payload["repository"]) || graphql_upstream_scoped
      return refuse("repository_not_authorized", 403)
    end

    connection = @stand_in.resolve_connection!
    if graphql_upstream_scoped && connection.kind != "github_app"
      return refuse("repository_not_authorized", 403)
    end

    target_repository = @stand_in.repository || payload["repository"]

    response_payload = {
      authorized: true,
      sandbox_id: @stand_in.sandbox_id,
      compartment: @stand_in.compartment,
      env_var: @stand_in.env_var,
      repository: target_repository,
      connection_name: connection.name,
      connection: {
        name: connection.name,
        kind: connection.kind,
        service: connection.service,
        secret_configured: connection.secret_digest.present?
      }
    }

    if egress_proxy
      credential = resolve_egress_credential!(connection, repository: target_repository)
      if graphql_upstream_scoped && !GithubAppMinter.strictly_single_repo_scoped?(credential, @stand_in.repository)
        return refuse("repository_not_authorized", 403)
      end
      response_payload[:credential_configured] = true
      response_payload[:expires_at] = credential[:expires_at]
      response_payload[:repositories] = credential[:repositories] if credential.key?(:repositories)
      response_payload[:permissions] = credential[:permissions] if credential.key?(:permissions)
    end

    AuditLog.record!(
      event_type: "request",
      session_id: @stand_in.session_id,
      actor: @stand_in.sandbox_id,
      capability: "stand_in",
      action: "egress",
      outcome: "allowed",
      details: {
        sandbox_id: @stand_in.sandbox_id,
        compartment: @stand_in.compartment,
        env_var: @stand_in.env_var,
        repository: target_repository,
        connection_name: connection.name,
        service: connection.service
      }
    )

    Rails.logger.info(
      "stand_in egress authorized sandbox_id=#{@stand_in.sandbox_id} env_var=#{@stand_in.env_var} connection=#{connection.name} service=#{connection.service} compartment=#{@stand_in.compartment}"
    )
    render json: response_payload
  rescue Connection::NotFound
    refuse("connection_unavailable", 403)
  rescue GithubAppMinter::MintError => e
    Rails.logger.warn("stand_in egress mint failed sandbox_id=#{@stand_in&.sandbox_id} error=#{e.message}")
    refuse("credential_mint_failed", 502)
  end

  def proxy
    candidate = bearer_token
    unless egress_service_token?(candidate)
      response.headers["WWW-Authenticate"] = "Bearer"
      return refuse("unauthorized", 401)
    end

    stand_in_candidate = request.headers["X-Agent-Plane-Stand-In-Token"].to_s.strip
    return unless authenticate_stand_in_token(stand_in_candidate)

    attestation = request.headers["X-Agent-Plane-Sandbox-Attestation"].to_s.strip
    return unless verify_sandbox_attestation(attestation)

    target_method = request.headers["X-Agent-Plane-Target-Method"].to_s.strip.upcase
    return refuse("invalid_request", 400) unless ALLOWED_PROXY_METHODS.include?(target_method)

    target_url = request.headers["X-Agent-Plane-Target-URL"].to_s.strip
    uri = URI.parse(target_url)
    unless (uri.is_a?(URI::HTTP) || uri.is_a?(URI::HTTPS)) && uri.hostname.present? && !uri.userinfo
      return refuse("invalid_upstream_url", 400)
    end

    raw_body = request.body.read(MAX_PROXY_BODY_BYTES + 1)
    if raw_body && raw_body.bytesize > MAX_PROXY_BODY_BYTES
      return refuse("invalid_request", 413)
    end

    target_repository = request.headers["X-Agent-Plane-Repository"].to_s.strip.presence
    identity_check = request.headers["X-Agent-Plane-Identity-Check"].to_s.strip == "true" && target_repository.blank?
    graphql_upstream_scoped =
      !identity_check &&
      target_repository.blank? &&
      @stand_in.repository.present? &&
      target_method == "POST" &&
      GRAPHQL_PATHS.include?(uri.path) &&
      eligible_upstream_scoped_graphql_body?(raw_body)

    unless identity_check || @stand_in.repository_allowed?(target_repository) || graphql_upstream_scoped
      return refuse("repository_not_authorized", 403)
    end
    effective_repository = @stand_in.repository || target_repository

    connection = @stand_in.resolve_connection!
    if graphql_upstream_scoped && connection.kind != "github_app"
      return refuse("repository_not_authorized", 403)
    end

    credential = resolve_egress_credential!(connection, repository: effective_repository)
    if graphql_upstream_scoped && !GithubAppMinter.strictly_single_repo_scoped?(credential, @stand_in.repository)
      return refuse("repository_not_authorized", 403)
    end
    sealed_auth = credential.fetch(:sealed_authorization)
    auth_mode = request.headers["X-Agent-Plane-Auth-Mode"].to_s.strip.downcase

    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = uri.scheme == "https"
    http.open_timeout = 10
    http.read_timeout = 30

    req_class = Net::HTTP.const_get(target_method.capitalize)
    upstream_req = req_class.new(uri.request_uri)
    %w[Content-Type Accept User-Agent Git-Protocol If-None-Match If-Modified-Since].each do |header|
      val = request.headers[header]
      upstream_req[header] = val if val.present?
    end

    raw_secret_for_redaction = nil
    sealed_auth.expose do |raw_auth|
      token_part = raw_auth.sub(/\ABearer\s+/i, "").strip
      raw_secret_for_redaction = token_part if token_part.bytesize >= 8
      upstream_req["Authorization"] = if auth_mode == "basic"
        "Basic #{Base64.strict_encode64("x-access-token:#{token_part}")}"
      else
        raw_auth
      end
    end
    upstream_req.body = raw_body if raw_body && !raw_body.empty?

    upstream_resp = http.request(upstream_req)
    resp_body = upstream_resp.body.to_s
    if raw_secret_for_redaction.present? && resp_body.include?(raw_secret_for_redaction)
      resp_body = resp_body.gsub(raw_secret_for_redaction, "[REDACTED]")
    end

    AuditLog.record!(
      event_type: "request",
      session_id: @stand_in.session_id,
      actor: @stand_in.sandbox_id,
      capability: "stand_in",
      action: "egress_proxy",
      outcome: "allowed",
      details: {
        sandbox_id: @stand_in.sandbox_id,
        compartment: @stand_in.compartment,
        env_var: @stand_in.env_var,
        repository: effective_repository,
        connection_name: connection.name,
        service: connection.service,
        method: target_method,
        host: uri.host,
        status: upstream_resp.code.to_i
      }.compact
    )

    Rails.logger.info(
      "stand_in egress proxied sandbox_id=#{@stand_in.sandbox_id} env_var=#{@stand_in.env_var} connection=#{connection.name} status=#{upstream_resp.code}"
    )

    response.headers["Cache-Control"] = "no-store"
    %w[Location ETag Last-Modified WWW-Authenticate X-RateLimit-Remaining].each do |header|
      val = upstream_resp[header]
      response.headers[header] = val if val.present?
    end
    content_type = upstream_resp["content-type"].presence || "application/octet-stream"
    render body: resp_body, status: upstream_resp.code.to_i, content_type: content_type
  rescue Connection::NotFound
    refuse("connection_unavailable", 403)
  rescue GithubAppMinter::MintError => e
    Rails.logger.warn("stand_in egress proxy mint failed sandbox_id=#{@stand_in&.sandbox_id} error=#{e.message}")
    refuse("credential_mint_failed", 502)
  rescue URI::InvalidURIError, SocketError, SystemCallError, IOError, Timeout::Error, OpenSSL::SSL::SSLError => e
    Rails.logger.warn("stand_in egress proxy upstream error: #{e.class}")
    refuse("upstream_unavailable", 502)
  end

  def revoke
    return refuse("invalid_request", 400) unless request.query_string.empty?

    sandbox_id = request.path_parameters.fetch(:sandbox_id)
    revoked_count = StandIn.revoke_sandbox!(sandbox_id: sandbox_id, compartment: @settings.compartment)

    Rails.logger.info("stand_ins revoked sandbox_id=#{sandbox_id} compartment=#{@settings.compartment} count=#{revoked_count}")
    render json: {
      sandbox_id: sandbox_id,
      compartment: @settings.compartment,
      status: "revoked",
      revoked_count: revoked_count
    }
  end

  private

  def egress_service_token?(candidate)
    return false unless candidate.is_a?(String) && !candidate.empty?

    if candidate.start_with?(ServiceIdentity::TOKEN_PREFIX)
      svc = ServiceIdentity.authenticate(candidate)
      return svc&.active? && svc.service_kind == "egress-gateway" && svc.allows_audience?("broker")
    end
    return true if @settings.egress_token && ActiveSupport::SecurityUtils.secure_compare(@settings.egress_token, candidate)
    ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)
  end

  def authenticate_stand_in_token(candidate)
    stand_in = StandIn.authenticate(candidate)
    unless stand_in && @settings.authorized_compartment?(stand_in.compartment)
      response.headers["WWW-Authenticate"] = "Bearer"
      refuse("unauthorized", 401)
      return false
    end

    if stand_in.revoked?
      response.headers["WWW-Authenticate"] = "Bearer"
      refuse("stand_in_revoked", 401)
      return false
    end

    if stand_in.expired?
      response.headers["WWW-Authenticate"] = "Bearer"
      refuse("stand_in_expired", 401)
      return false
    end

    if (lease = owning_sandbox_lease(stand_in)) && (!SandboxLease::ACTIVE.include?(lease.status) || lease.expires_at <= Time.now.to_i)
      StandIn.revoke_sandbox!(sandbox_id: stand_in.sandbox_id, compartment: stand_in.compartment)
      response.headers["WWW-Authenticate"] = "Bearer"
      refuse("stand_in_revoked", 401)
      return false
    end

    @stand_in = stand_in
    true
  end

  def owning_sandbox_lease(stand_in)
    return nil unless ActiveRecord::Base.connection.data_source_exists?("sandbox_leases")

    SandboxLease.find_by(sandbox_id: stand_in.sandbox_id, compartment: stand_in.compartment)
  end

  def verify_sandbox_attestation(raw)
    if raw.blank?
      refuse("sandbox_identity_required", 403)
      return false
    end

    claims = CompactJws.verify(raw, @settings.lease_key, type: "ap-egress+jwt", allow_comments: false)
    now = Time.now.to_i
    unless claims.is_a?(Hash) &&
        claims["aud"] == "egress" &&
        claims["sub"].is_a?(String) && !claims["sub"].empty? &&
        claims["iat"].is_a?(Integer) && claims["exp"].is_a?(Integer) &&
        claims["exp"] > now
      refuse("sandbox_identity_invalid", 403)
      return false
    end

    unless ActiveSupport::SecurityUtils.secure_compare(claims["sub"], @stand_in.sandbox_id)
      refuse("sandbox_identity_mismatch", 403)
      return false
    end

    true
  rescue CompactJws::Invalid
    refuse("sandbox_identity_invalid", 403)
    false
  end

  def resolve_egress_credential!(connection, repository:)
    if connection.kind == "github_app"
      minted = GithubAppMinter.mint!(connection, repository: repository)
      @stand_in.record_minted_token!(
        token: minted.fetch(:token),
        expires_at: minted[:expires_at],
        api_base_url: minted.fetch(:api_base_url)
      )
      {
        sealed_authorization: SealedSecret.new("Bearer #{minted.fetch(:token)}"),
        expires_at: minted[:expires_at],
        repositories: minted[:repositories],
        granted_repositories: minted[:granted_repositories],
        repository_selection: minted[:repository_selection],
        permissions: minted[:permissions]
      }
    else
      raw_secret = connection.secret
      raise Connection::NotFound, "connection secret missing" if raw_secret.blank?

      {
        sealed_authorization: SealedSecret.new("Bearer #{raw_secret}"),
        expires_at: @stand_in.expires_at.utc.iso8601
      }
    end
  end

  def eligible_upstream_scoped_graphql_body?(raw_body)
    return false unless raw_body.is_a?(String) && !raw_body.empty?

    parsed = JSON.parse(raw_body)
    return false unless parsed.is_a?(Hash)

    query = parsed["query"]
    return false unless query.is_a?(String) && !query.strip.empty?

    lower_query = query.downcase
    return false if %w[search( search\ ( organization( organization\ (].any? { |tok| lower_query.include?(tok) }

    explicit_repos = extract_explicit_graphql_repositories(query, parsed["variables"])
    explicit_repos.all? { |repo| @stand_in.repository_allowed?(repo) }
  rescue JSON::ParserError
    false
  end

  def extract_explicit_graphql_repositories(query, variables)
    repos = []
    if variables.is_a?(Hash)
      owner = variables["owner"]
      repo_name = variables["repo"].presence || variables["name"]
      if owner.is_a?(String) && !owner.strip.empty? && repo_name.is_a?(String) && !repo_name.strip.empty?
        repos << "#{owner}/#{repo_name}"
      end
      variables.each do |k, v|
        next unless k.is_a?(String) && k.start_with?("repo_") && k.end_with?("_owner") && v.is_a?(String) && !v.strip.empty?

        name_key = "#{k.delete_suffix("_owner")}_name"
        indexed_name = variables[name_key]
        repos << "#{v}/#{indexed_name}" if indexed_name.is_a?(String) && !indexed_name.strip.empty?
      end
    end

    query.scan(GRAPHQL_INLINE_REPO_RE) do |owner, repo_name|
      repos << "#{owner}/#{repo_name}"
    end
    repos
  end
end
