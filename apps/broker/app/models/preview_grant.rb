class PreviewGrant < ActiveRecord::Base
  MAX_PER_SANDBOX = 8

  def self.reserve!(settings, launch)
    transaction do
      with_connection(&:materialize_transactions)
      now = Time.now.to_i
      raise LaunchAuthorization::Invalid unless settings.preview_token
      sandbox = launch.workspace!(settings)
      existing = find_by(preview_id: launch.preview_id)
      if existing
        raise SandboxLaunch::OperationConflict unless existing.launch_digest == launch.digest
        next existing
      end

      launch.authorize!(settings, now)
      active = where(sandbox_id: sandbox.sandbox_id, revoked_at: nil).where("expires_at > ?", now)
      raise SandboxLaunch::CapacityExhausted if active.count >= MAX_PER_SANDBOX
      grant = new(preview_id: launch.preview_id, sandbox_id: sandbox.sandbox_id, launch_digest: launch.digest,
        gateway_digest: settings.preview_identity, port: launch.port,
        issued_at: now, expires_at: [now + launch.duration, sandbox.expires_at].min)
      grant.lease_digest = Digest::SHA256.hexdigest(grant.lease(settings, sandbox))
      grant.save!
      grant
    end
  end

  def self.pulse!(settings, token)
    transaction do
      with_connection(&:materialize_transactions)
      grant = find_by(lease_digest: Digest::SHA256.hexdigest(token))
      raise LaunchAuthorization::Invalid unless grant
      sandbox = grant.workspace!(settings)
      grant.active!(settings, sandbox)
      now = Time.now.to_i
      raise LaunchAuthorization::Invalid if now >= grant.expires_at
      Rails.logger.info("preview pulse session_id=#{sandbox.session_id} preview_id=#{grant.preview_id}")
      CompactJws.sign({aud: sandbox.runtime_id, sub: grant.preview_id, lease_sha256: grant.lease_digest,
        iat: now, exp: [now + 15, grant.expires_at].min}, settings.lease_key, type: "ap-preview-pulse+jwt")
    rescue LaunchAuthorization::Invalid, SandboxLaunch::OperationConflict
      if grant
        session = SandboxLease.where(sandbox_id: grant.sandbox_id).pick(:session_id)
        Rails.logger.warn("preview pulse refused session_id=#{session} preview_id=#{grant.preview_id}")
      end
      raise
    end
  end

  def workspace!(settings)
    sandbox = SandboxLease.authorized(settings).find_by(sandbox_id: sandbox_id)
    raise LaunchAuthorization::Invalid unless sandbox&.workspace_id && sandbox.placed_on?(settings)
    sandbox
  end

  def active!(settings, sandbox)
    unless !revoked_at && sandbox.status == "running" && expires_at <= sandbox.expires_at && !sandbox.successor? &&
        Time.now.to_i.between?(issued_at, expires_at - 1) && gateway_digest == settings.preview_identity
      raise SandboxLaunch::OperationConflict
    end
  end

  def lease(settings, sandbox)
    active!(settings, sandbox)
    CompactJws.sign({aud: sandbox.runtime_id, jti: preview_id, sub: sandbox_id, session_id: sandbox.session_id,
      project: sandbox.project, compartment: sandbox.compartment, port: port, audience: "operator",
      iat: issued_at, exp: expires_at}, settings.lease_key, type: "ap-preview+jwt")
  end

  def connect!(settings)
    sandbox = workspace!(settings)
    token = lease(settings, sandbox)
    raise LaunchAuthorization::Invalid unless Digest::SHA256.hexdigest(token) == lease_digest
    Rails.logger.info("preview authorized session_id=#{sandbox.session_id} preview_id=#{preview_id} port=#{port}")
    ProvisionerClient.new(settings).connect_preview(self, token)
    self.class.uncached do
      reload
      active!(settings, workspace!(settings))
    end
  end
end
