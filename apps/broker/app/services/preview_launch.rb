class PreviewLaunch
  SCOPE = %w[project compartment repository policy_revision].freeze
  REVOKE = (SCOPE + %w[aud sub session_id iat exp]).sort.freeze
  CREATE = (REVOKE + %w[jti port audience lease_seconds]).sort.freeze

  attr_reader :digest

  def initialize(token, settings, revoke: false)
    type = revoke ? "ap-preview-revoke+jwt" : "ap-preview-request+jwt"
    @claims = CompactJws.verify(token, settings.operator_key, type: type)
    unless @claims.is_a?(Hash) && @claims.keys.sort == (revoke ? REVOKE : CREATE) &&
        @claims["aud"] == settings.broker_id && scope_authorized?(settings) &&
        valid_id?(@claims["session_id"]) && valid_id?(@claims["sub"])
      raise LaunchAuthorization::Invalid
    end
    return if revoke
    @digest = Digest::SHA256.hexdigest(token)
    unless valid_id?(preview_id) && @claims["audience"] == "operator" &&
        port.is_a?(Integer) && port.between?(1024, 65535) && duration.is_a?(Integer) && duration.between?(1, settings.max_lease_seconds)
      raise LaunchAuthorization::Invalid
    end
  rescue CompactJws::Invalid
    raise LaunchAuthorization::Invalid
  end

  def preview_id = @claims.fetch("jti")
  def port = @claims.fetch("port")
  def duration = @claims.fetch("lease_seconds")

  def authorize!(settings, now)
    issued, expiry = @claims.values_at("iat", "exp")
    unless settings.preview_token && issued.is_a?(Integer) && expiry.is_a?(Integer) &&
        issued <= now && now < expiry && expiry - issued <= 60
      raise LaunchAuthorization::Invalid
    end
  end

  def workspace!(settings)
    sandbox = SandboxLease.authorized(settings).find_by(sandbox_id: @claims["sub"], session_id: @claims["session_id"])
    raise LaunchAuthorization::Invalid unless sandbox&.workspace_id && sandbox.placed_on?(settings)
    sandbox
  end

  def revoke!(settings, id)
    PreviewGrant.transaction do
      PreviewGrant.with_connection(&:materialize_transactions)
      authorize!(settings, Time.now.to_i)
      grant = PreviewGrant.find_by(preview_id: id)
      unless id == @claims["sub"] && grant && grant.workspace!(settings).session_id == @claims["session_id"]
        raise LaunchAuthorization::Invalid
      end
      grant.update!(revoked_at: Time.now) unless grant.revoked_at
      Rails.logger.info("preview revoked session_id=#{@claims["session_id"]} preview_id=#{id}")
    end
  end

  private

  def scope_authorized?(settings)
    if settings.catalog
      settings.catalog.current_revision?(@claims["policy_revision"]) &&
        %w[project compartment repository].all? { |key| @claims[key].is_a?(String) && !@claims[key].strip.empty? }
    else
      @claims.values_at(*SCOPE) == SCOPE.map { |key| settings.public_send(key) }
    end
  end

  def valid_id?(value)
    value.is_a?(String) && LaunchAuthorization::OPERATION_ID.match?(value)
  end
end
