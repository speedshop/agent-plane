class SandboxCancellation
  TYPE = "ap-cancel+jwt".freeze
  SCOPE = %w[project compartment repository policy_revision].freeze
  CLAIMS = (SCOPE + %w[aud sub iat exp]).sort.freeze
  STATUSES = %w[running exited].freeze

  def initialize(settings)
    @settings = settings
  end

  def call(token, lease)
    claims = CompactJws.verify(token, @settings.operator_key, type: TYPE, allow_comments: false)
    now = Time.now.to_i
    bindings_valid = if @settings.catalog
      (claims["policy_revision"] == lease.policy_revision ||
        @settings.catalog.current_revision?(claims["policy_revision"])) &&
        %w[project compartment repository].all? { |k| claims[k].is_a?(String) && !claims[k].strip.empty? }
    else
      claims.slice(*SCOPE) == lease.attributes.slice(*SCOPE)
    end
    unless claims.is_a?(Hash) && claims.keys.sort == CLAIMS &&
        claims["aud"] == @settings.broker_id && claims["sub"] == lease.sandbox_id &&
        bindings_valid &&
        (lease.parent_session_id.present? || (lease.session_id.nil? && lease.workspace_id.nil? && !lease.snapshot_build?))
      raise LaunchAuthorization::Invalid
    end
    issued, expiry = claims.values_at("iat", "exp")
    unless issued.is_a?(Integer) && expiry.is_a?(Integer) && issued <= now && now < expiry && expiry - issued <= 60
      raise LaunchAuthorization::Invalid
    end

    raise SandboxLaunch::OperationConflict unless lease.confirmed_at
    if %w[exited cancelled].include?(lease.status)
      revoke_stand_ins!(lease)
      return lease
    end
    cancelable = lease.status == "running" || (@settings.nomad_dispatch && lease.status == "starting")
    raise SandboxLaunch::OperationConflict unless cancelable && lease.expires_at > now

    grant = CompactJws.sign({"aud" => lease.runtime_id, "sub" => lease.sandbox_id, "iat" => now, "exp" => expiry},
      @settings.lease_key, type: TYPE)
    lease.confirm!(ProvisionerClient.new(@settings).cancel_sandbox(lease, grant))
    raise ProvisionerClient::Unconfirmed unless STATUSES.include?(lease.status)
    revoke_stand_ins!(lease)
    lease
  rescue CompactJws::Invalid
    raise LaunchAuthorization::Invalid
  end

  private

  def revoke_stand_ins!(lease)
    now = Time.current
    if ActiveRecord::Base.connection.data_source_exists?("stand_ins")
      StandIn.revoke_sandbox!(sandbox_id: lease.sandbox_id, compartment: lease.compartment)
    end
    CapabilityGrantService.revoke_sandbox!(sandbox_id: lease.sandbox_id, compartment: lease.compartment, at: now)
    if ActiveRecord::Base.connection.data_source_exists?("identity_tokens")
      IdentityToken.where(identity_type: "sandbox", identity_id: lease.sandbox_id, compartment: lease.compartment, revoked_at: nil)
        .update_all(revoked_at: now, updated_at: now)
    end
    if ActiveRecord::Base.connection.data_source_exists?("dynamic_secrets")
      DynamicSecret.where(sandbox_id: lease.sandbox_id, compartment: lease.compartment, status: "active")
        .update_all(status: "revoked", revoked_at: now, cleanup_status: "deleted", updated_at: now)
    end
  end
end
