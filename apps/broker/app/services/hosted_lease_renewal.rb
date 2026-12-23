class HostedLeaseRenewal
  def initialize(settings)
    @settings = settings
    @client = ProvisionerClient.new(settings)
  end

  def call(harness)
    return unless harness.lease_seconds && harness.expires_at > Time.now.to_i

    renew(harness, harness.harness_id, harness.lease_seconds, McpToken)
    return unless harness.workspace_seconds && harness.reload.status == "running"

    workspace = SandboxLease.current_workspace(harness.session_id)
    return unless workspace&.workspace_id && workspace.bound_harness_id == harness.harness_id &&
      workspace.compartment == harness.compartment && workspace.status == "running"

    renew(workspace, workspace.sandbox_id, harness.workspace_seconds, StandIn)
  end

  private

  def renew(lease, id, duration, credentials)
    now = Time.now.to_i
    return unless duration.between?(300, @settings.max_lease_seconds) && lease.runtime_id == @settings.runtime_id
    return unless lease.expires_at > now && lease.expires_at <= now + duration - 30

    expiry = now + duration
    claims = {"aud" => lease.runtime_id, "sub" => id, "jti" => lease.operation_id, "iat" => now, "exp" => expiry}
    if lease.is_a?(SandboxLease)
      claims["egress_attestation"] = lease.sign_egress_attestation(@settings, now, expiry: expiry)
    end
    grant = CompactJws.sign(claims, @settings.lease_key, type: "ap-renew+jwt")
    @client.renew(lease, grant, expiry)

    lease.class.transaction do
      active = lease.class.where(operation_id: lease.operation_id, status: "running", expires_at: lease.expires_at)
      next unless active.update_all(expires_at: expiry) == 1

      deadline = Time.at(expiry)
      credentials.active.where(renewal_operation_id: lease.operation_id, session_id: lease.session_id, compartment: lease.compartment)
        .where("expires_at < ?", deadline).update_all(expires_at: deadline)
    end
  end
end
