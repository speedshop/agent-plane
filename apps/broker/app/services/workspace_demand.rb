class WorkspaceDemand
  PROOF = /\Av1\.(\d{1,12})\.(new|[0-9a-f]{32})\.([0-9a-f]{64})\z/
  MAX_CONSECUTIVE_STARTUP_FAILURES = 2

  class StartupFailed < StandardError
    attr_reader :detail

    def initialize(detail)
      @detail = detail.presence || "workspace failed to start"
      super(@detail)
    end
  end

  def self.mint_proof(settings, harness, after: "new", issued: Time.now.to_i)
    message = ["ap-workspace-demand-v1", harness.harness_id, after, issued].join("\n")
    signature = OpenSSL::HMAC.hexdigest("SHA256", harness.token(settings, "demand"), message)
    "v1.#{issued}.#{after}.#{signature}"
  end

  def self.ensure_running!(settings, harness, wait_timeout: 90, poll_interval: 0.5)
    current = SandboxLease.current_workspace(harness.session_id)
    now = Time.now.to_i
    if current && current.status == "running" && current.expires_at > now && !current.absent_at
      if current.bound_harness_id.blank? || current.bound_harness_id == harness.harness_id
        return current
      end
      current.inspect_placement!(settings)
      if current.status == "running" && current.expires_at > Time.now.to_i && !current.absent_at
        return current
      end
    end

    after = current&.sandbox_id || "new"
    proof = mint_proof(settings, harness, after: after, issued: Time.now.to_i)
    lease = request_via_dispatcher(settings, harness, proof) || new(settings, harness, proof).call

    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + wait_timeout
    while lease.status == "starting" && Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      sleep(poll_interval)
      lease.inspect_placement!(settings)
    end
    if lease.status == "exited" && lease.workspace_ready == false
      raise StartupFailed, lease.failure_detail.presence || "workspace failed to start"
    end
    lease
  end

  def self.request_via_dispatcher(settings, harness, proof)
    base_url = ENV["BROKER_DISPATCHER_URL"].to_s.strip
    uri = if !base_url.empty?
      URI.join("#{base_url.chomp("/")}/", "v1/harnesses/#{harness.harness_id}/workspace")
    elsif settings.respond_to?(:dispatcher_uri) && settings.dispatcher_uri && %w[http https].include?(settings.dispatcher_uri.scheme)
      settings.dispatcher_uri.merge("/v1/harnesses/#{harness.harness_id}/workspace")
    end
    return nil unless uri && %w[http https].include?(uri.scheme)

    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = uri.scheme == "https"
    http.open_timeout = 5
    http.read_timeout = 30

    req = Net::HTTP::Post.new(uri.request_uri)
    req["Content-Type"] = "application/json"
    req["Accept"] = "application/json"
    req["Authorization"] = "Bearer #{proof}"
    req.body = "{}"

    resp = http.request(req)
    return nil unless resp.code.to_i.between?(200, 299)

    SandboxLease.uncached { SandboxLease.current_workspace(harness.session_id) }
  rescue StandardError => e
    Rails.logger.warn("WorkspaceDemand dispatcher sync skipped harness_id=#{harness.harness_id} error=#{e.class}: #{e.message}")
    nil
  end

  def initialize(settings, harness, proof)
    @settings = settings
    @harness = harness
    match = PROOF.match(proof)
    raise LaunchAuthorization::Invalid unless match
    @digest = Digest::SHA256.hexdigest(proof)
    @issued, @after, signature = match.captures
    message = ["ap-workspace-demand-v1", harness.harness_id, @after, @issued].join("\n")
    expected = OpenSSL::HMAC.hexdigest("SHA256", harness.token(settings, "demand"), message)
    raise LaunchAuthorization::Invalid unless ActiveSupport::SecurityUtils.secure_compare(signature, expected)
  end

  def call
    reconcile_candidate = SandboxLease.transaction do
      now = Time.now.to_i
      authorize!(now)
      SandboxLease.expire_due!(now)
      next nil if WorkspaceReceipt.where("expires_at >= ?", now).exists?(proof_digest: @digest)

      current = SandboxLease.current_workspace(@harness.session_id)
      next nil unless current && @after == current.sandbox_id && current.status == "running" && !current.absent_at

      check_scope!(current)
      current
    end
    reconcile_candidate&.inspect_placement!(@settings)

    lease = SandboxLease.transaction do
      SandboxLease.with_connection(&:materialize_transactions)
      now = Time.now.to_i
      authorize!(now)
      SandboxLease.expire_due!(now)
      selected = WorkspaceReceipt.resolve(@digest, @issued.to_i) { select_workspace(now) }
      check_scope!(selected)
      selected
    end
    if lease.status == "reserved"
      begin
        SandboxLaunch.new(@settings).start(lease)
      rescue ProvisionerClient::Rejected => error
        lease.reload
        return lease if lease.confirmed_at && %w[starting running].include?(lease.status) && lease.expires_at > Time.now.to_i
        raise StartupFailed, "provisioner rejected workspace placement (HTTP #{error.status}: #{error.error_code || "rejected"})"
      rescue ProvisionerClient::Unconfirmed
        lease.reload
        raise unless lease.confirmed_at && %w[starting running].include?(lease.status) && lease.expires_at > Time.now.to_i
        lease
      end
    elsif (%w[starting expired].include?(lease.status) ||
        (lease.status == "running" && lease.bound_harness_id.present? && lease.bound_harness_id != @harness.harness_id)) && !lease.absent_at
      lease.inspect_placement!(@settings)
      lease
    else
      lease
    end
  end

  private

  def select_workspace(now)
    current = SandboxLease.current_workspace(@harness.session_id)
    unless current
      raise SandboxLaunch::OperationConflict unless @after == "new"
      check_startup_breaker!
      return reserve(nil, now)
    end

    check_scope!(current)
    return current unless @after == current.sandbox_id
    return current unless current.status == "suspended" || (current.status == "exited" && current.workspace_ready)
    reserve(current, now)
  end

  def check_startup_breaker!
    failures = SandboxLease.consecutive_startup_failures(
      @harness.session_id,
      policy_revision: effective_policy_revision
    )
    return if failures.size < MAX_CONSECUTIVE_STARTUP_FAILURES

    detail = failures.first&.failure_detail.presence || "workspace failed to start after #{failures.size} attempts"
    raise StartupFailed, detail
  end

  def effective_policy_revision
    @settings.catalog&.resolved_revision || @harness.policy_revision
  end

  def check_scope!(lease)
    unless lease.session_id == @harness.session_id && lease.placed_on?(@settings) &&
        SandboxLease.authorized(@settings).exists?(lease.id)
      raise LaunchAuthorization::Invalid
    end
    raise SandboxLaunch::OperationConflict if %w[archiving archived].include?(lease.status)
  end

  def authorize!(now)
    @harness.reload
    model_allowed = if @settings.catalog
      @settings.host_key && HarnessLaunch::MODEL_ID.match?(@harness.model_id.to_s)
    else
      @settings.models[@harness.harness] == @harness.model_id
    end
    unless @harness.status == "running" && @issued.to_i.between?(now - 25, now + 2) &&
        @harness.workspace_seconds&.between?(1, @settings.max_lease_seconds) &&
        HarnessLease.authorized(@settings).exists?(@harness.id) && model_allowed
      raise LaunchAuthorization::Invalid
    end
  end

  def reserve(prior, now)
    resolved = resolve_project
    cpus, memory = SandboxLaunch.profile_for(resolved&.template)
    SandboxLaunch.validate_bounds!(@settings, cpus, memory)
    id = SecureRandom.hex(16)
    net_policy = resolved&.template&.sandbox_network_policy
    surface_auth = if resolved&.template || EnrolledSurface.active.for_compartment(@harness.compartment).exists?
      SurfacePlacementAuthorizer.authorize(
        settings: @settings,
        compartment: @harness.compartment,
        project: @harness.project,
        repository: @harness.repository,
        template: resolved&.template,
        workload: "sandbox",
        cpus: cpus,
        memory_mib: memory,
        network: net_policy
      )
    end
    lease = SandboxLease.new(@harness.attributes.slice("project", "compartment", "repository",
      "runtime_id", "provisioner_url", "session_id"))
    if surface_auth && surface_auth[:surfaces].any?
      lease.runtime_id = surface_auth[:runtime_id]
    end
    lease.assign_attributes(bound_harness_id: @harness.harness_id, workspace_id: prior&.workspace_id || id,
      policy_revision: effective_policy_revision,
      resume_from: prior&.sandbox_id, sandbox_id: id, operation_id: SecureRandom.hex(16),
      launch_digest: @digest,
      cpus: cpus, memory_mib: memory, status: "reserved", expires_at: now + @harness.workspace_seconds)
    scratch = if prior.nil? && @harness.git_ref.present? && ActiveRecord::Base.connection.data_source_exists?("scratch_snapshots")
      ScratchSnapshot.find_by(session_id: @harness.session_id, git_ref: @harness.git_ref)
    end
    lease.sign!(
      @settings,
      now,
      nil,
      network: net_policy,
      setup_script: resolved&.setup_script,
      resume_script: resolved&.resume_script,
      scratch_git_url: scratch&.scratch_git_url,
      git_ref: scratch&.git_ref,
      surfaces: surface_auth&.[](:include_in_lease) ? surface_auth[:surfaces] : nil,
      tier: surface_auth&.[](:include_in_lease) ? surface_auth[:tier] : nil
    )
  end

  def resolve_project
    catalog = @settings.catalog
    return nil unless catalog

    template_name = @harness.template.presence
    begin
      catalog.resolve_project(
        project: @harness.project,
        repository: @harness.repository,
        visibility: "private",
        template: template_name
      )
    rescue TemplateCatalog::UnmatchedRepository
      catalog.resolve_project(
        project: @harness.project,
        repository: @harness.repository,
        visibility: "public",
        template: template_name
      )
    rescue TemplateCatalog::Error
      nil
    end
  end
end
