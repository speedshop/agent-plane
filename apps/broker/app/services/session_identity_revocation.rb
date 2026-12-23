class SessionIdentityRevocation
  def self.revoke!(session_id:, settings: nil, compartment: nil, stop_harnesses: false, include_workspaces: true, notify_provisioner: :if_children)
    new(settings: settings).revoke!(
      session_id: session_id,
      compartment: compartment,
      stop_harnesses: stop_harnesses,
      include_workspaces: include_workspaces,
      notify_provisioner: notify_provisioner
    )
  end

  def initialize(settings: nil)
    @settings = settings
  end

  def revoke!(session_id:, compartment: nil, stop_harnesses: false, include_workspaces: true, notify_provisioner: :if_children)
    return empty_result(session_id) if session_id.blank?

    now = Time.current
    revoked_identity_tokens = revoke_identity_tokens!(session_id, compartment: compartment, now: now)
    revoked_grants = revoke_capability_grants!(session_id, compartment: compartment, now: now)
    revoked_mcp_tokens = revoke_mcp_tokens!(session_id, compartment: compartment, now: now)
    revoked_stand_ins = revoke_stand_ins!(session_id, compartment: compartment)
    revoked_dynamic_secrets = revoke_dynamic_secrets!(session_id, compartment: compartment)
    revoked_scratch_snapshots = ScratchSnapshot.revoke_session!(session_id)
    cancelled_sandbox_ids = cancel_sandboxes!(session_id, compartment: compartment, include_workspaces: include_workspaces, now: now)
    stopped_harness_ids = stop_harnesses ? stop_harnesses!(session_id, compartment: compartment, now: now) : []

    should_notify = case notify_provisioner
    when true then true
    when :if_children then cancelled_sandbox_ids.any? || revoked_scratch_snapshots > 0
    else false
    end

    if should_notify && @settings
      ProvisionerClient.new(@settings).revoke_session(session_id)
    end

    Rails.logger.info(
      "session_identity revoked session_id=#{session_id} identity_tokens=#{revoked_identity_tokens} " \
      "grants=#{revoked_grants} mcp_tokens=#{revoked_mcp_tokens} " \
      "stand_ins=#{revoked_stand_ins} dynamic_secrets=#{revoked_dynamic_secrets} " \
      "cancelled_sandboxes=#{cancelled_sandbox_ids.size} " \
      "stopped_harnesses=#{stopped_harness_ids.size}"
    )

    {
      session_id: session_id,
      max_propagation_seconds: IdentityToken::MAX_TTL_SECONDS,
      revoked_identity_tokens: revoked_identity_tokens,
      revoked_grants: revoked_grants,
      revoked_mcp_tokens: revoked_mcp_tokens,
      revoked_stand_ins: revoked_stand_ins,
      revoked_dynamic_secrets: revoked_dynamic_secrets,
      cancelled_sandbox_ids: cancelled_sandbox_ids,
      stopped_harness_ids: stopped_harness_ids
    }
  end

  private

  def revoke_identity_tokens!(session_id, compartment:, now:)
    return 0 unless ActiveRecord::Base.connection.data_source_exists?("identity_tokens")

    scope = IdentityToken.where(revoked_at: nil)
      .where("session_id = :sid OR (identity_type = 'session' AND identity_id = :sid)", sid: session_id)
    scope = scope.where(compartment: compartment) if compartment.present?
    scope.update_all(revoked_at: now, updated_at: now)
  end

  def revoke_capability_grants!(session_id, compartment:, now:)
    CapabilityGrantService.revoke_session!(session_id: session_id, compartment: compartment, at: now)
  end

  def revoke_mcp_tokens!(session_id, compartment:, now:)
    return 0 unless ActiveRecord::Base.connection.data_source_exists?("mcp_tokens")

    scope = McpToken.where(session_id: session_id, revoked_at: nil)
    scope = scope.where(compartment: compartment) if compartment.present?
    scope.update_all(revoked_at: now, updated_at: now)
  end

  def revoke_stand_ins!(session_id, compartment:)
    return 0 unless ActiveRecord::Base.connection.data_source_exists?("stand_ins")

    StandIn.revoke_session!(session_id, compartment: compartment)
  end

  def revoke_dynamic_secrets!(session_id, compartment:)
    return 0 unless ActiveRecord::Base.connection.data_source_exists?("dynamic_secrets")

    DynamicSecret.revoke_session!(session_id, compartment: compartment)
  end

  def cancel_sandboxes!(session_id, compartment:, include_workspaces:, now:)
    return [] unless ActiveRecord::Base.connection.data_source_exists?("sandbox_leases")

    scope = SandboxLease.where(status: SandboxLease::ACTIVE)
    scope = if include_workspaces
      scope.where("parent_session_id = :sid OR session_id = :sid", sid: session_id)
    else
      scope.where(parent_session_id: session_id)
    end
    scope = scope.where(compartment: compartment) if compartment.present?

    leases = scope.to_a
    return [] if leases.empty?

    sandbox_ids = leases.map(&:sandbox_id)
    now_i = now.to_i
    if @settings
      client = ProvisionerClient.new(@settings)
      leases.each do |lease|
        next unless lease.placed_on?(@settings)
        next unless lease.session_id.present? || lease.workspace_id.present?

        grant = CompactJws.sign(
          {"aud" => lease.runtime_id, "sub" => lease.sandbox_id, "iat" => now_i, "exp" => now_i + 60},
          @settings.lease_key,
          type: "ap-suspend+jwt"
        )
        observed = client.lifecycle(lease, "suspend", grant)
        lease.confirm!(observed) if observed == "suspended" && lease.workspace_id.present? && lease.session_id == session_id
      rescue ProvisionerClient::Unconfirmed, ProvisionerClient::Rejected => error
        Rails.logger.warn("session_identity stop_sandbox skipped session_id=#{session_id} sandbox_id=#{lease.sandbox_id} error=#{error.class}")
      end
    end

    SandboxLease.where(sandbox_id: sandbox_ids, status: SandboxLease::ACTIVE)
      .update_all(status: "cancelled", signed_lease: nil, updated_at: now)
    sandbox_ids
  end

  def stop_harnesses!(session_id, compartment:, now:)
    return [] unless ActiveRecord::Base.connection.data_source_exists?("harness_leases")

    scope = HarnessLease.where(session_id: session_id, status: HarnessLease::ACTIVE)
    scope = scope.where(compartment: compartment) if compartment.present?

    leases = scope.to_a
    return [] if leases.empty?

    return [] unless @settings

    harness_ids = []
    now_i = now.to_i
    client = ProvisionerClient.new(@settings)
    leases.each do |lease|
      next unless HarnessLease.authorized(@settings).exists?(id: lease.id)

      grant = CompactJws.sign(
        {"aud" => lease.runtime_id, "sub" => lease.harness_id, "iat" => now_i, "exp" => now_i + 60},
        @settings.lease_key,
        type: "ap-harness-suspend+jwt"
      )
      harness_ids << lease.harness_id if client.suspend_harness(lease, grant) == "suspended"
    rescue ProvisionerClient::Unconfirmed, ProvisionerClient::Rejected => error
      Rails.logger.warn("session_identity stop_harness skipped session_id=#{session_id} harness_id=#{lease.harness_id} error=#{error.class}")
    end

    HarnessLease.where(harness_id: harness_ids, status: HarnessLease::ACTIVE)
      .update_all(status: "suspended", signed_lease: nil, updated_at: now)
    harness_ids
  end

  def empty_result(session_id)
    {
      session_id: session_id,
      max_propagation_seconds: IdentityToken::MAX_TTL_SECONDS,
      revoked_identity_tokens: 0,
      revoked_grants: 0,
      revoked_mcp_tokens: 0,
      revoked_stand_ins: 0,
      revoked_dynamic_secrets: 0,
      cancelled_sandbox_ids: [],
      stopped_harness_ids: []
    }
  end
end
