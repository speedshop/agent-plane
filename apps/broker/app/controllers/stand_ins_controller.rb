# frozen_string_literal: true

class StandInsController < ApplicationController
  MAX_PROXY_BODY_BYTES = 16 * 1024 * 1024
  ALLOWED_PROXY_METHODS = BrokerUpstreamClient::ALLOWED_METHODS

  before_action :set_no_store
  before_action :authenticate_dispatcher, only: %i[revoke]

  def proxy
    candidate = bearer_token
    unless egress_service_token?(candidate)
      if candidate && @settings.dispatcher_token && ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)
        Rails.logger.warn("stand_in egress proxy rejected dispatcher_token; egress service identity required")
      end
      response.headers["WWW-Authenticate"] = "Bearer"
      return refuse("unauthorized", 401)
    end

    stand_in_candidate = request.headers["X-Agent-Plane-Stand-In-Token"].to_s.strip
    return unless authenticate_stand_in_token(stand_in_candidate)

    attestation = request.headers["X-Agent-Plane-Sandbox-Attestation"].to_s.strip
    return unless verify_sandbox_attestation(attestation)

    target_method = request.headers["X-Agent-Plane-Target-Method"].to_s.strip.upcase
    return refuse("invalid_request", 400) unless ALLOWED_PROXY_METHODS.include?(target_method)

    legacy_target_url = request.headers["X-Agent-Plane-Target-URL"].to_s.strip
    target_endpoint = request.headers["X-Agent-Plane-Target-Endpoint"].to_s.strip.downcase
    target_path = request.headers["X-Agent-Plane-Target-Path"].to_s

    if legacy_target_url.present? && (target_endpoint.present? || target_path.present?)
      return refuse("target_url_not_supported", 400)
    end
    if legacy_target_url.empty? && (target_endpoint.empty? || target_path.empty?)
      return refuse("invalid_request", 400)
    end

    raw_body = request.body.read(MAX_PROXY_BODY_BYTES + 1)
    if raw_body && raw_body.bytesize > MAX_PROXY_BODY_BYTES
      return refuse("invalid_request", 413)
    end

    effective_repository = @stand_in.repository
    connection = @stand_in.resolve_connection!
    if legacy_target_url.present?
      target_endpoint, target_path = connection.match_pinned_endpoint_url(legacy_target_url)
      Rails.logger.warn(
        "stand_in egress proxy received legacy X-Agent-Plane-Target-URL; upgrade egress-gateway " \
        "connection=#{connection.name} endpoint=#{target_endpoint}"
      )
    end
    origin = connection.resolve_endpoint_origin(target_endpoint)
    credential = resolve_egress_credential!(connection)
    sealed_auth = credential.fetch(:sealed_authorization)
    auth_mode = request.headers["X-Agent-Plane-Auth-Mode"].to_s.strip.downcase

    forward_headers = {}
    %w[Content-Type Accept User-Agent Git-Protocol If-None-Match If-Modified-Since].each do |header|
      val = request.headers[header]
      forward_headers[header] = val if val.present?
    end

    upstream_resp = BrokerUpstreamClient.request(
      origin: origin,
      path: target_path,
      method: target_method,
      headers: forward_headers,
      body: raw_body,
      sealed_authorization: sealed_auth,
      auth_mode: auth_mode,
      allow_private_ips: connection.allow_private_ips?,
      allow_loopback: @settings.allow_loopback_upstreams?,
      open_timeout: 10,
      read_timeout: 30
    )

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
        endpoint: target_endpoint,
        method: target_method,
        host: upstream_resp.host,
        status: upstream_resp.status
      }.compact
    )

    Rails.logger.info(
      "stand_in egress proxied sandbox_id=#{@stand_in.sandbox_id} env_var=#{@stand_in.env_var} connection=#{connection.name} endpoint=#{target_endpoint} status=#{upstream_resp.status}"
    )

    response.headers["Cache-Control"] = "no-store"
    %w[Location ETag Last-Modified WWW-Authenticate X-RateLimit-Remaining].each do |header|
      val = upstream_resp.headers[header.downcase]
      response.headers[header] = val if val.present?
    end
    content_type = upstream_resp.headers["content-type"].presence || "application/octet-stream"
    render body: upstream_resp.body, status: upstream_resp.status, content_type: content_type
  rescue Connection::NotFound
    refuse("connection_unavailable", 403)
  rescue Connection::EndpointNotAllowed
    refuse("endpoint_not_allowed", 403)
  rescue BrokerUpstreamClient::BlockedTargetError => e
    Rails.logger.warn("stand_in egress proxy blocked target sandbox_id=#{@stand_in&.sandbox_id} reason=#{e.message}")
    refuse("upstream_not_allowed", 403)
  rescue GithubAppMinter::MintError => e
    Rails.logger.warn("stand_in egress proxy mint failed sandbox_id=#{@stand_in&.sandbox_id} error=#{e.message}")
    refuse("credential_mint_failed", 502)
  rescue BrokerUpstreamClient::UpstreamError => e
    Rails.logger.warn("stand_in egress proxy upstream error: #{e.message}")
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

    false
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

  def resolve_egress_credential!(connection)
    if connection.kind == "github_app"
      effective_repos = @stand_in.effective_repositories
      if (cached_token = @stand_in.reusable_minted_token)
        return {
          sealed_authorization: SealedSecret.new("Bearer #{cached_token}"),
          expires_at: @stand_in.minted_token_expires_at&.utc&.iso8601,
          repositories: GithubAppMinter.resolve_repository_names(repositories: effective_repos),
          permissions: GithubAppMinter.new(connection).effective_permissions(@stand_in.permissions)
        }
      end

      minted = GithubAppMinter.mint!(
        connection,
        repositories: effective_repos,
        permissions: @stand_in.permissions
      )
      @stand_in.record_minted_token!(
        token: minted.fetch(:token),
        expires_at: minted[:expires_at],
        api_base_url: minted.fetch(:api_base_url)
      )
      {
        sealed_authorization: SealedSecret.new("Bearer #{minted.fetch(:token)}"),
        expires_at: minted[:expires_at],
        repositories: minted[:repositories],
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
end
