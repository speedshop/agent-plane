class StandInsController < ActionController::API
  MAX_BODY_BYTES = 32_768
  CREATE_KEYS = %w[sandbox_id session_id compartment env_var connection_name repository ttl_seconds].freeze
  EGRESS_KEYS = %w[repository stand_in_token host sandbox_attestation identity_check].freeze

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

    stand_in_candidate = egress_proxy ? (payload["stand_in_token"] || request.headers["X-Stand-In-Token"]) : candidate
    return unless authenticate_stand_in_token(stand_in_candidate)

    if egress_proxy
      attestation = payload["sandbox_attestation"] || request.headers["X-Agent-Plane-Sandbox-Attestation"]
      return unless verify_sandbox_attestation(attestation)
    end

    identity_check = payload["identity_check"] == true && payload["repository"].blank?
    unless identity_check || @stand_in.repository_allowed?(payload["repository"])
      return refuse("repository_not_authorized", 403)
    end

    connection = @stand_in.resolve_connection!
    target_repository = payload["repository"] || @stand_in.repository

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
      response_payload[:authorization] = credential.fetch(:authorization)
      response_payload[:expires_at] = credential[:expires_at]
      response_payload[:repositories] = credential[:repositories] if credential.key?(:repositories)
      response_payload[:permissions] = credential[:permissions] if credential.key?(:permissions)
    end

    AuditLog.record!(
      event_type: "request",
      session_id: nil,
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

  def set_no_store
    response.headers["Cache-Control"] = "no-store"
    @settings = BrokerSettings.current
  end

  def authenticate_dispatcher
    candidate = bearer_token
    return if candidate && ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def egress_service_token?(candidate)
    return false unless candidate.is_a?(String) && !candidate.empty?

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
        authorization: "Bearer #{minted.fetch(:token)}",
        expires_at: minted[:expires_at],
        repositories: minted[:repositories],
        permissions: minted[:permissions]
      }
    else
      raw_secret = connection.secret
      raise Connection::NotFound, "connection secret missing" if raw_secret.blank?

      {
        authorization: "Bearer #{raw_secret}",
        expires_at: @stand_in.expires_at.utc.iso8601
      }
    end
  end

  def bearer_token
    /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
  end

  def read_json(allow_empty: false)
    unless request.query_string.empty?
      refuse("invalid_request", 400)
      return nil
    end

    body = request.body.read(MAX_BODY_BYTES + 1)
    if allow_empty && (body.nil? || body.empty?)
      return {}
    end

    unless request.media_type == "application/json"
      refuse("invalid_request", 400)
      return nil
    end

    if body.nil? || body.bytesize > MAX_BODY_BYTES
      refuse("invalid_request", 400)
      return nil
    end

    data = JSON.parse(body, allow_duplicate_key: false, max_nesting: 16)
    unless data.is_a?(Hash)
      refuse("invalid_request", 400)
      return nil
    end
    data
  rescue JSON::ParserError
    refuse("invalid_request", 400)
    nil
  end

  def refuse(error, status)
    Rails.logger.info("stand_in request refused error=#{error}")
    render json: {error: error}, status: status
  end
end
