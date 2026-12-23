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

    perform(lease, action, now, expiry)
  rescue CompactJws::Invalid
    raise LaunchAuthorization::Invalid
  end

  def evict(session_ids)
    return if ENV["DISK_HIGH_WATER_PERCENT"] == "0"

    usage = ProvisionerClient.new(@settings).disk_usage_percent
    under_pressure = usage >= LifecycleThresholds.resolve.fetch(:disk_high_water_percent)

    candidates = SandboxLease.authorized(@settings).where(
      runtime_id: @settings.runtime_id, provisioner_url: @settings.provisioner_uri.to_s,
      session_id: session_ids, status: %w[suspended archiving]
    ).where.not(workspace_id: nil).pluck(:session_id)
    (session_ids & candidates).each do |session_id|
      lease = SandboxLease.current_workspace(session_id)
      next unless lease&.placed_on?(@settings) && %w[suspended archiving].include?(lease.status)

      policy = PinnedSessionPolicy.find_by(session_id: session_id)
      template = @settings.catalog&.templates&.[](policy.template_name) if policy
      surface = PlacementMetadata.for_record(lease)["surface_lifecycle"]
      threshold = LifecycleThresholds.resolve(template: template, surface: surface).fetch(:disk_high_water_percent)
      next if usage < threshold

      under_pressure = true
      now = Time.now.to_i
      perform(lease, "archive", now, now + 60, pressure: true)
      return {disk_usage_percent: usage, archived_session_id: session_id}
    rescue SandboxLaunch::OperationConflict
      next
    end
    {disk_usage_percent: usage}.tap { |result| result[:under_pressure] = true if under_pressure }
  end

  private

  def perform(lease, action, now, expiry, pressure: false)
    if action == "archive"
      return lease if lease.status == "archived"
      lease.reconcile_successor!(@settings)
      reserve_archive!(lease, pressure: pressure)
    else
      return lease if lease.status == "suspended"
      raise SandboxLaunch::OperationConflict unless %w[starting running].include?(lease.status) && lease.expires_at > now
    end

    grant = CompactJws.sign({"aud" => lease.runtime_id, "sub" => lease.sandbox_id, "iat" => now, "exp" => expiry},
      @settings.lease_key, type: "ap-#{action}+jwt")
    status = ProvisionerClient.new(@settings).lifecycle(lease, action, grant)
    lease.confirm!(status)
    raise ProvisionerClient::Unconfirmed if lease.status == "archiving"
    lease
  end

  def reserve_archive!(lease, pressure:)
    SandboxLease.transaction do
      target = SandboxLease.where(operation_id: lease.operation_id)
      eligible = target.where(status: %w[suspended archiving])
      eligible = eligible.or(target.where(status: "exited", workspace_ready: true)) unless pressure
      count = eligible.update_all(status: "archiving", updated_at: Time.now)
      if pressure && HarnessLease.where(session_id: lease.session_id, status: HarnessLease::ACTIVE).exists?
        raise SandboxLaunch::OperationConflict
      end
      raise SandboxLaunch::OperationConflict if count != 1 || lease.successor?
    end
  end
end
