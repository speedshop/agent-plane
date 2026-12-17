class WorkspaceOperation
  CLAIMS = %w[aud compartment exp iat policy_revision project repository session_id sub].freeze

  def initialize(settings)
    @settings = settings
  end

  def call(token, lease, action)
    raise LaunchAuthorization::Invalid unless %w[suspend archive].include?(action) && lease.session_id

    type = "ap-#{action}+jwt"
    claims = CompactJws.verify(token, @settings.operator_key, type: type)
    now = Time.now.to_i
    bindings_valid = if @settings.catalog
      claims["session_id"] == lease.session_id &&
        (claims["policy_revision"] == lease.policy_revision ||
          @settings.catalog.current_revision?(claims["policy_revision"])) &&
        %w[project compartment repository].all? { |k| claims[k].is_a?(String) && !claims[k].strip.empty? }
    else
      claims.slice("session_id", "project", "compartment", "policy_revision", "repository") ==
        lease.attributes.slice("session_id", "project", "compartment", "policy_revision", "repository")
    end
    unless claims.is_a?(Hash) && claims.keys.sort == CLAIMS &&
        claims["aud"] == @settings.broker_id && claims["sub"] == lease.sandbox_id &&
        bindings_valid
      raise LaunchAuthorization::Invalid
    end
    issued, expiry = claims.values_at("iat", "exp")
    unless issued.is_a?(Integer) && expiry.is_a?(Integer) && issued <= now && now < expiry && expiry - issued <= 60
      raise LaunchAuthorization::Invalid
    end

    if action == "archive"
      return lease if lease.status == "archived"
      lease.reconcile_successor!(@settings)
      reserve_archive!(lease)
    else
      return lease if lease.status == "suspended"
      raise SandboxLaunch::OperationConflict unless %w[starting running].include?(lease.status) && lease.expires_at > now
    end

    grant = CompactJws.sign({"aud" => @settings.runtime_id, "sub" => lease.sandbox_id, "iat" => now, "exp" => expiry},
      @settings.lease_key, type: type)
    status = ProvisionerClient.new(@settings).lifecycle(lease, action, grant)
    lease.confirm!(status)
    raise ProvisionerClient::Unconfirmed if lease.status == "archiving"
    lease
  rescue CompactJws::Invalid
    raise LaunchAuthorization::Invalid
  end

  private

  def reserve_archive!(lease)
    SandboxLease.transaction do
      target = SandboxLease.where(operation_id: lease.operation_id)
      count = target.where(status: %w[suspended archiving])
        .or(target.where(status: "exited", workspace_ready: true))
        .update_all(status: "archiving", updated_at: Time.now)
      raise SandboxLaunch::OperationConflict if count != 1 || lease.successor?
    end
  end
end
