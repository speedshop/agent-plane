class SandboxLease < ActiveRecord::Base
  ACTIVE = %w[reserved starting running].freeze
  MAX_SCRIPT_BYTES = 65_536
  MAX_FAILURE_DETAIL_BYTES = 2048
  scope :active_at, ->(now) { where("expires_at > ?", now) }

  def active?
    ACTIVE.include?(status)
  end

  def self.authorized(settings)
    if settings.catalog
      revisions = settings.catalog.accepted_revisions
      if ActiveRecord::Base.connection.data_source_exists?("pinned_session_policies")
        pinned_revisions = PinnedSessionPolicy.distinct.pluck(:policy_revision)
        revisions = (revisions + pinned_revisions).uniq
      end
      where(policy_revision: revisions)
    else
      where(project: settings.project, compartment: settings.compartment,
        policy_revision: settings.policy_revision, repository: settings.repository)
    end
  end

  def sign!(settings, now, command, workspace_binding: nil, network: nil, setup_script: nil, resume_script: nil, scratch_git_url: nil, git_ref: nil, surfaces: nil, tier: nil)
    if workspace_binding
      setup_script = workspace_binding.setup_script
      resume_script = workspace_binding.resume_script
      self.setup_digest = workspace_binding.setup_digest
    end
    claims = {"aud" => runtime_id, "jti" => operation_id, "sub" => sandbox_id, "iat" => now, "exp" => expires_at,
      "repository" => repository, "cpus" => cpus, "memory_mib" => memory_mib}
    claims["network"] = SandboxNetworkPolicy.validate!(network) unless network.nil?
    claims["setup_script"] = validate_script!(setup_script, "setup_script") unless setup_script.nil?
    claims["resume_script"] = validate_script!(resume_script, "resume_script") unless resume_script.nil?
    surface_list = Array(surfaces).map(&:to_s).reject(&:empty?).uniq
    claims["surfaces"] = surface_list if surface_list.any?
    claims["tier"] = tier.to_s if tier.present?
    if workspace_id
      token = settings.workspace_token(session_id, sandbox_id, bound_harness_id)
      workspace_claims = {"session_id" => session_id, "resume_from" => resume_from, "id" => workspace_id,
        "project" => project, "compartment" => compartment, "token_sha256" => Digest::SHA256.hexdigest(token)}
      workspace_claims["scratch_git_url"] = scratch_git_url if scratch_git_url.present?
      workspace_claims["git_ref"] = git_ref if git_ref.present?
      git = GitIdentity.for_workspace(lease: self, author: workspace_binding&.git_author)
      if (stand_in_token = issue_git_stand_in(settings, now, workspace_binding))
        git ||= {}
        git["stand_in_token"] = stand_in_token
        claims["egress_attestation"] = sign_egress_attestation(settings, now)
      end
      workspace_claims["git"] = git if git
      claims["workspace"] = workspace_claims
    else
      claims["command"] = command if command
      claims["scratch_git_url"] = scratch_git_url if scratch_git_url.present?
      claims["git_ref"] = git_ref if git_ref.present?
      claims["snapshot"] = {"project" => project, "compartment" => compartment, "build" => snapshot_build?}
      if (stand_in_token = issue_git_stand_in(settings, now, workspace_binding))
        claims["git"] = {"stand_in_token" => stand_in_token}
        claims["egress_attestation"] = sign_egress_attestation(settings, now)
      end
    end
    self.signed_lease = CompactJws.sign(claims, settings.lease_key)
    save!
    self
  end

  def self.current_workspace(session)
    history = where(session_id: session)
    retained = history.where(absent_at: nil).where("status <> 'exited' OR workspace_ready IS NOT FALSE")
    retained.where.not(sandbox_id: retained.where.not(resume_from: nil).select(:resume_from)).sole
  rescue ActiveRecord::RecordNotFound
    nil
  end

  def self.consecutive_startup_failures(session, setup_digest:)
    leases = where(session_id: session, setup_digest: setup_digest)
      .where.not(workspace_id: nil)
      .order(Arel.sql("created_at DESC, rowid DESC"))
      .to_a
    failed = []
    leases.each do |lease|
      break unless lease.status == "exited" && lease.workspace_ready == false
      failed << lease
    end
    failed
  end

  def placed_on?(settings)
    return false unless provisioner_url == settings.provisioner_uri.to_s
    return true if runtime_id == settings.runtime_id

    ActiveRecord::Base.connection.data_source_exists?("enrolled_surfaces") &&
      EnrolledSurface.active.exists?(name: runtime_id)
  rescue ActiveRecord::StatementInvalid, ActiveRecord::NoDatabaseError
    false
  end

  def self.expire_due!(now = Time.now.to_i)
    where(status: ACTIVE).where("expires_at <= ?", now)
      .update_all(status: "expired", signed_lease: nil, updated_at: Time.now)
  end

  def successor?
    SandboxLease.where(resume_from: sandbox_id, absent_at: nil)
      .where("status <> 'exited' OR workspace_ready IS NOT FALSE").exists?
  end

  def reconcile_successor!(settings)
    SandboxLease.expire_due!
    successor = SandboxLease.where(resume_from: sandbox_id, status: "expired", absent_at: nil).first
    return unless successor
    raise ProvisionerClient::Unconfirmed unless successor.placed_on?(settings)

    successor.inspect_placement!(settings)
  end

  def inspect_placement!(settings)
    queried_at = Time.now.to_i
    result = ProvisionerClient.new(settings).inspect_sandbox(self)
    confirm!(result.fetch("status"), workspace_ready: result["workspace_ready"], failure_detail: result["stderr"])
    result
  rescue ProvisionerClient::Absent
    raise ProvisionerClient::Unconfirmed unless workspace_id && expires_at <= queried_at && !confirmed_at
    SandboxLease.where(operation_id: operation_id, confirmed_at: nil, status: %w[reserved expired])
      .update_all(status: "expired", signed_lease: nil, absent_at: Time.now, updated_at: Time.now)
    reload
    raise ProvisionerClient::Unconfirmed unless absent_at
    revoke_credentials!
    {"sandbox_id" => sandbox_id, "status" => "expired"}
  end

  def confirm!(observed, workspace_ready: nil, failure_detail: nil)
    eligible = case observed
    when "starting" then %w[reserved]
    when "running" then %w[reserved starting]
    when "suspended" then ACTIVE + (workspace_id && session_id ? %w[expired cancelled] : %w[expired])
    when "exited" then ACTIVE + %w[expired exited]
    when "archived" then %w[archiving]
    else raise ProvisionerClient::Unconfirmed
    end
    SandboxLease.transaction do
      SandboxLease.expire_due!
      SandboxLease.where(operation_id: operation_id, confirmed_at: nil)
        .update_all(confirmed_at: Time.now, absent_at: nil, updated_at: Time.now)
      candidates = SandboxLease.where(operation_id: operation_id, status: eligible)
      changes = {status: observed, signed_lease: nil, updated_at: Time.now}
      if workspace_id && observed == "exited"
        raise ProvisionerClient::Unconfirmed unless [true, false].include?(workspace_ready)
        candidates = candidates.where(workspace_ready: [nil, workspace_ready])
        changes[:workspace_ready] = workspace_ready
        if workspace_ready == false && failure_detail.is_a?(String)
          cleaned = failure_detail.strip
          unless cleaned.empty?
            changes[:failure_detail] = cleaned.byteslice(0, MAX_FAILURE_DETAIL_BYTES).scrub
          end
        end
      end
      candidates.update_all(changes)
      reload
    end
    revoke_credentials! unless ACTIVE.include?(status)
    self
  end

  def revoke_credentials!
    if ActiveRecord::Base.connection.data_source_exists?("stand_ins")
      StandIn.revoke_sandbox!(sandbox_id: sandbox_id, compartment: compartment)
    end
    if ActiveRecord::Base.connection.data_source_exists?("dynamic_secrets")
      DynamicSecret.revoke_sandbox!(sandbox_id: sandbox_id, compartment: compartment)
    end
  end

  def sign_egress_attestation(settings, now, expiry: expires_at)
    CompactJws.sign(
      {"aud" => "egress", "sub" => sandbox_id, "jti" => operation_id, "iat" => now, "exp" => expiry},
      settings.lease_key,
      type: "ap-egress+jwt"
    )
  end

  private

  def validate_script!(value, name)
    unless value.is_a?(String) && value.valid_encoding? &&
        (value.encoding == Encoding::UTF_8 || value.ascii_only?) &&
        !value.strip.empty? && value.bytesize <= MAX_SCRIPT_BYTES && !value.include?("\0")
      raise ArgumentError, "Invalid #{name}"
    end

    value.encode(Encoding::UTF_8)
  end

  def issue_git_stand_in(settings, now, workspace_binding)
    gh_grant = workspace_binding&.grants&.dig("env", "GH_TOKEN")
    connection_name = gh_grant.is_a?(Hash) ? gh_grant["connection"] : nil
    return nil unless connection_name.is_a?(String) && !connection_name.strip.empty?

    permissions = gh_grant["permissions"]
    repositories = gh_grant["repositories"].nil? ? (repository.present? ? [repository] : nil) : gh_grant["repositories"]

    ttl = [[expires_at - now, StandIn::MIN_TTL_SECONDS].max, settings.max_lease_seconds].min
    _stand_in, raw_token = StandIn.issue!(
      sandbox_id: sandbox_id,
      compartment: compartment,
      env_var: "GH_TOKEN",
      connection_name: connection_name,
      repository: repository,
      repositories: repositories,
      permissions: permissions,
      session_id: workspace_id ? session_id : nil,
      renewal_operation_id: workspace_id ? operation_id : nil,
      ttl_seconds: ttl,
      max_ttl_seconds: settings.max_lease_seconds
    )
    raw_token
  rescue Connection::NotFound, StandIn::UnscopedTokenDisallowed, ActiveRecord::RecordInvalid
    nil
  end
end
