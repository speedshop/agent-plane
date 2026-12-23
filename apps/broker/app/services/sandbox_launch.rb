require "securerandom"

class SandboxLaunch
  class CapacityExhausted < StandardError; end
  class OperationConflict < StandardError; end

  def self.profile_for(template, fallback: NomadDispatch::SANDBOX_PROFILE)
    cpus, memory = fallback
    cpus = template&.sandbox_cpus || cpus
    memory = template&.sandbox_memory_mib || memory
    [cpus.clamp(BrokerSettings::CPU_RANGE), memory.clamp(BrokerSettings::MEMORY_RANGE)]
  end

  def self.validate_bounds!(settings, cpus, memory)
    raise LaunchAuthorization::Invalid if cpus > settings.max_cpus || memory > settings.max_memory_mib
  end

  def initialize(settings)
    @settings = settings
  end

  def call(token)
    launch = LaunchAuthorization.new(token, @settings)
    unless SandboxLease.exists?(operation_id: launch.operation_id)
      launch.authorize!(@settings, Time.now.to_i)
      if launch.resume_from
        prior = find_prior_workspace(launch)
        raise LaunchAuthorization::Invalid unless prior&.placed_on?(@settings)
        prior.reconcile_successor!(@settings)
        pending = bound_harness(launch, Time.now.to_i, prior: prior)
        if pending && %w[reserved starting].include?(pending.status)
          pending.confirm!(ProvisionerClient.new(@settings).inspect_harness(pending))
        end
      end
    end
    start(reserve(launch))
  end

  def start(lease)
    return lease unless lease.status == "reserved"

    raise ProvisionerClient::Unconfirmed unless lease.placed_on?(@settings)
    if lease.expires_at <= Time.now.to_i
      SandboxLease.expire_due!
      return lease.reload
    end

    result = ProvisionerClient.new(@settings).start_sandbox(lease)
    lease.confirm!(result.fetch("status"), workspace_ready: result["workspace_ready"], failure_detail: result["stderr"])
  end

  private

  def find_prior_workspace(launch, require_resources: false)
    scope = SandboxLease.authorized(@settings).where(
      session_id: launch.session_id,
      sandbox_id: launch.resume_from
    )
    unless @settings.catalog
      scope = scope.where(
        project: launch.project,
        compartment: launch.compartment,
        repository: launch.repository
      )
      scope = scope.where(cpus: launch.cpus, memory_mib: launch.memory_mib) if require_resources
    end
    scope.first
  end

  def bound_harness(launch, now, prior: nil)
    HarnessLease.authorized(@settings).where(
      session_id: launch.session_id,
      project: prior&.project || launch.project,
      compartment: prior&.compartment || launch.compartment,
      repository: prior&.repository || launch.repository,
      status: HarnessLease::ACTIVE
    ).where("sandbox_id IS NOT NULL OR workspace_seconds IS NOT NULL").sole
  rescue ActiveRecord::RecordNotFound
    nil
  end

  def workspace_for(launch, sandbox_id)
    return [nil, nil] unless launch.session_id
    unless launch.resume_from
      raise OperationConflict if SandboxLease.exists?(session_id: launch.session_id)
      raise OperationConflict if HarnessLease.where(session_id: launch.session_id).where.not(workspace_seconds: nil).exists?
      return [sandbox_id, nil]
    end

    prior = find_prior_workspace(launch, require_resources: true)
    raise LaunchAuthorization::Invalid unless prior&.placed_on?(@settings)
    recoverable = prior.status == "suspended" || (prior.status == "exited" && prior.workspace_ready)
    raise OperationConflict unless recoverable && !prior.successor?

    [prior.workspace_id, prior]
  end

  def reserve(launch)
    SandboxLease.transaction do
      now = Time.now.to_i
      SandboxLease.expire_due!(now)
      existing = SandboxLease.find_by(operation_id: launch.operation_id)
      if existing
        raise OperationConflict unless existing.launch_digest == launch.digest
        raise LaunchAuthorization::Invalid unless SandboxLease.authorized(@settings).exists?(operation_id: existing.operation_id)
        next existing
      end

      launch.authorize!(@settings, now)

      if launch.session_id.present? && ActiveRecord::Base.connection.data_source_exists?("pinned_session_policies")
        PinnedSessionPolicy.pin!(
          session_id: launch.session_id,
          compartment: launch.compartment,
          project: launch.project,
          repository: launch.repository,
          policy_revision: launch.resolved&.policy_revision || launch.policy_revision,
          template_name: launch.resolved&.template&.name || launch.template,
          resolved_grants: launch.resolved&.template&.grants || {}
        )
      end

      sandbox_id = SecureRandom.hex(16)
      workspace_id, prior = workspace_for(launch, sandbox_id)
      effective_project = prior&.project || launch.project
      effective_compartment = prior&.compartment || launch.compartment
      effective_repository = prior&.repository || launch.repository
      effective_cpus = prior&.cpus || launch.cpus
      effective_memory_mib = prior&.memory_mib || launch.memory_mib
      template = sandbox_template(launch)
      if !prior && template
        effective_cpus, effective_memory_mib = self.class.profile_for(template, fallback: [launch.cpus, launch.memory_mib])
      end
      self.class.validate_bounds!(@settings, effective_cpus, effective_memory_mib)
      if launch.resume_from
        harness = bound_harness(launch, now, prior: prior)
        raise OperationConflict if harness && harness.status != "running"
        bound_harness_id = harness&.harness_id
      end
      net_policy = launch.pinned_policy ? launch.pinned_policy.sandbox_network_policy : template&.sandbox_network_policy
      surface_auth = if !prior && (template || EnrolledSurface.active.for_compartment(effective_compartment).exists?)
        SurfacePlacementAuthorizer.authorize(
          settings: @settings,
          compartment: effective_compartment,
          project: effective_project,
          repository: effective_repository,
          template: template,
          workload: "sandbox",
          cpus: effective_cpus,
          memory_mib: effective_memory_mib,
          network: net_policy
        )
      end
      selected_runtime_id = prior&.runtime_id || surface_auth&.fetch(:runtime_id) || @settings.runtime_id
      SandboxLease.new(
        bound_harness_id: bound_harness_id,
        session_id: launch.session_id, workspace_id: workspace_id, resume_from: launch.resume_from,
        snapshot_build: launch.snapshot_build?,
        operation_id: launch.operation_id, sandbox_id: sandbox_id, launch_digest: launch.digest,
        project: effective_project, compartment: effective_compartment, policy_revision: launch.policy_revision,
        repository: effective_repository, runtime_id: selected_runtime_id, provisioner_url: @settings.provisioner_uri.to_s,
        cpus: effective_cpus, memory_mib: effective_memory_mib, status: "reserved", expires_at: now + launch.lease_seconds
      ).sign!(
        @settings,
        now,
        launch.command,
        network: net_policy,
        setup_script: resolve_project_script(launch, :setup_script),
        resume_script: resolve_project_script(launch, :resume_script),
        surfaces: surface_auth&.[](:include_in_lease) ? surface_auth[:surfaces] : nil,
        tier: surface_auth&.[](:include_in_lease) ? surface_auth[:tier] : nil
      )
    end
  end

  def resolve_project_script(launch, field)
    return launch.resolved.public_send(field) if launch.resolved
    return nil unless launch.pinned_policy

    @settings.catalog&.projects&.[](launch.project)&.public_send(field)
  end

  def sandbox_template(launch)
    resolved = launch.resolved
    return nil unless resolved

    if launch.snapshot_build? && launch.template.nil? && resolved.snapshot_template
      @settings.catalog&.templates&.[](resolved.snapshot_template) || resolved.template
    else
      resolved.template
    end
  end
end
