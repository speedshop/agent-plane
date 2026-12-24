class HarnessLaunch
  INTERFACES = HarnessProfile::INTERFACES
  MODEL_ID = %r{\A[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,199}\z}
  CLAIMS = %w[aud compartment exp harness iat interface jti lease_seconds model_id policy_revision project repository resume_from sandbox_id session_id].freeze
  ON_DEMAND = (CLAIMS + %w[workspace_seconds]).sort.freeze
  OPTIONAL_CLAIMS = %w[git_ref handoff template thinking_level].freeze
  SUSPEND = %w[aud compartment exp iat policy_revision project repository session_id sub].freeze
  CPU = HarnessProfile::CPUS
  MEMORY = HarnessProfile::MEMORY_MIB

  def initialize(settings)
    @settings = settings
    @client = ProvisionerClient.new(settings)
  end

  def call(token)
    claims, resolved, pinned, selection = verify(token, "ap-host+jwt", [CLAIMS, ON_DEMAND], 300, allow_template: true, return_resolved: true)
    harness, interface, model = claims.values_at("harness", "interface", "model_id")
    seconds = claims["lease_seconds"]
    model_allowed = if @settings.catalog
      @settings.host_key && model.is_a?(String) && MODEL_ID.match?(model)
    else
      model && @settings.models[harness] == model
    end
    unless INTERFACES[harness]&.include?(interface) && model_allowed &&
        id?(claims["jti"]) && %w[resume_from sandbox_id].all? { |key| claims[key].nil? || id?(claims[key]) } &&
        seconds.is_a?(Integer) && seconds.between?(1, @settings.max_lease_seconds)
      raise LaunchAuthorization::Invalid
    end

    if claims.key?("workspace_seconds")
      duration = claims["workspace_seconds"]
      unless claims["sandbox_id"].nil? && duration.is_a?(Integer) && duration.between?(1, @settings.max_lease_seconds)
        raise LaunchAuthorization::Invalid
      end
    end

    if claims["resume_from"].present?
      refresh_previous_harness!(claims.fetch("session_id"), claims["resume_from"])
    end

    lease = reserve(claims, Digest::SHA256.hexdigest(token), resolved:, pinned:, selection:)
    return lease unless lease.status == "reserved"

    if lease.expires_at <= Time.now.to_i
      HarnessLease.expire_due!
      return lease.reload
    end
    lease.confirm!(@client.start_harness(lease))
  end

  def suspend(lease, token, suspend_workspace: false)
    claims = verify(token, "ap-host-suspend+jwt", [SUSPEND], 60)
    now = Time.now.to_i
    revision_ok = claims["policy_revision"] == lease.policy_revision ||
      (@settings.catalog && @settings.catalog.current_revision?(claims["policy_revision"]))
    unless claims["sub"] == lease.harness_id && claims["session_id"] == lease.session_id &&
        claims.values_at("project", "compartment", "repository") ==
          [lease.project, lease.compartment, lease.repository] &&
        revision_ok && claims["iat"] <= now && now < claims["exp"]
      raise LaunchAuthorization::Invalid
    end
    return lease if HarnessLease::TERMINAL.include?(lease.status)

    count = HarnessLease.where(id: lease.id, status: %w[starting running stopping])
      .update_all(status: "stopping", updated_at: Time.now)
    raise SandboxLaunch::OperationConflict unless count == 1

    grant = CompactJws.sign({"aud" => lease.runtime_id, "sub" => lease.harness_id, "iat" => now, "exp" => claims["exp"]},
      @settings.lease_key, type: "ap-harness-suspend+jwt")
    confirmed = lease.confirm!(@client.suspend_harness(lease, grant))
    suspend_session_workspace(lease, now) if suspend_workspace
    SessionIdentityRevocation.revoke!(
      session_id: lease.session_id,
      settings: @settings,
      compartment: lease.compartment,
      stop_harnesses: false,
      include_workspaces: false,
      notify_provisioner: :if_children
    )
    confirmed
  end

  private

  def suspend_session_workspace(lease, now)
    workspace = SandboxLease.current_workspace(lease.session_id)
    return unless workspace && %w[starting running].include?(workspace.status) && workspace.expires_at > now

    ws_grant = CompactJws.sign(
      {"aud" => workspace.runtime_id, "sub" => workspace.sandbox_id, "iat" => now, "exp" => [now + 60, workspace.expires_at].min},
      @settings.lease_key,
      type: "ap-suspend+jwt"
    )
    status = @client.lifecycle(workspace, "suspend", ws_grant)
    workspace.confirm!(status)
    if %w[starting running].include?(workspace.status)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5.0
      while %w[starting running].include?(workspace.status) && Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
        sleep 0.4
        workspace.inspect_placement!(@settings)
      end
    end
  rescue ProvisionerClient::Unconfirmed, ProvisionerClient::Rejected => error
    Rails.logger.warn("harness suspend workspace cleanup skipped session_id=#{lease.session_id} sandbox_id=#{workspace&.sandbox_id} error=#{error.class}")
  end

  def id?(value)
    value.is_a?(String) && LaunchAuthorization::OPERATION_ID.match?(value)
  end

  def verify(token, type, keys, window, allow_template: false, return_resolved: false)
    claims = CompactJws.verify(token, @settings.operator_key, type: type)
    claim_keys = if claims.is_a?(Hash)
      (allow_template ? (claims.keys - OPTIONAL_CLAIMS) : claims.keys).sort
    end
    unless claims.is_a?(Hash) && keys.include?(claim_keys) && id?(claims["session_id"]) &&
        (!claims.key?("template") || (allow_template && claims["template"].is_a?(String) && !claims["template"].strip.empty?)) &&
        (!claims.key?("thinking_level") || (allow_template && claims["thinking_level"].is_a?(String) && !claims["thinking_level"].strip.empty?)) &&
        (!claims.key?("git_ref") || (allow_template && claims["git_ref"].is_a?(String) && ScratchSnapshot::REF_PATTERN.match?(claims["git_ref"]))) &&
        (!claims.key?("handoff") || (allow_template && (claims["handoff"] == true || claims["handoff"] == false) && (!claims["handoff"] || claims["resume_from"].present?))) &&
        claims["aud"] == @settings.broker_id &&
        claims["iat"].is_a?(Integer) && claims["exp"].is_a?(Integer) && (1..window).cover?(claims["exp"] - claims["iat"])
      raise LaunchAuthorization::Invalid
    end
    pinned = find_pinned_policy(claims["session_id"])
    if pinned && (claims["resume_from"].present? || type == "ap-host-suspend+jwt")
      unless claims.values_at("project", "compartment", "repository", "policy_revision") ==
          [pinned.project, pinned.compartment, pinned.repository, pinned.policy_revision] &&
          (claims["template"].nil? || claims["template"] == pinned.template_name)
        raise LaunchAuthorization::Invalid
      end
      if claims["handoff"] == true && type == "ap-host+jwt"
        selection = nil
        resolved = @settings.authorize_catalog_binding!(
          project: pinned.project,
          compartment: pinned.compartment,
          policy_revision: pinned.policy_revision,
          repository: pinned.repository,
          template: pinned.template_name,
          harness: claims["harness"],
          model_id: claims["model_id"]
        ) do |catalog, binding, inputs|
          if return_resolved
            selection = HarnessModelSelection.resolve(@settings, catalog, binding, claims, inputs)
          end
        end
        return return_resolved ? [claims, resolved, pinned, selection] : claims
      end
      return return_resolved ? [claims, nil, pinned] : claims
    end

    selection = nil
    resolved = @settings.authorize_catalog_binding!(
      project: claims["project"],
      compartment: claims["compartment"],
      policy_revision: claims["policy_revision"],
      repository: claims["repository"],
      template: claims["template"],
      harness: claims["harness"],
      model_id: claims["model_id"]
    ) do |catalog, binding, inputs|
      if return_resolved
        selection = HarnessModelSelection.resolve(@settings, catalog, binding, claims, inputs)
      end
    end
    return_resolved ? [claims, resolved, nil, selection] : claims
  rescue CompactJws::Invalid
    raise LaunchAuthorization::Invalid
  end

  def find_pinned_policy(session_id)
    return nil unless session_id.is_a?(String) && ActiveRecord::Base.connection.data_source_exists?("pinned_session_policies")

    PinnedSessionPolicy.find_by(session_id: session_id)
  end

  def reserve(claims, digest, resolved:, pinned:, selection:)
    template = resolved&.template
    if template.nil? && @settings.catalog
      template_name = pinned&.template_name || claims["template"]
      template = @settings.catalog.templates[template_name] if template_name.present?
    end

    # EXTERNAL: Resolve harness context (skills/AGENTS.md, which may perform git/HTTP I/O)
    # before opening the SQLite write transaction so outbound I/O never holds
    # the database write lock.
    context = unless HarnessLease.exists?(operation_id: claims.fetch("jti"))
      HarnessContextResolver.resolve(
        settings: @settings,
        template: template,
        compartment: claims["compartment"],
        project: claims["project"],
        repository: claims["repository"]
      )
    end

    HarnessLease.transaction do
      now = Time.now.to_i
      HarnessLease.expire_due!(now)
      existing = HarnessLease.find_by(operation_id: claims.fetch("jti"))
      if existing
        raise SandboxLaunch::OperationConflict unless existing.launch_digest == digest
        raise LaunchAuthorization::Invalid unless HarnessLease.authorized(@settings).exists?(id: existing.id)
        next existing
      end

      raise LaunchAuthorization::Invalid unless claims["iat"] <= now && now < claims["exp"]
      if claims["git_ref"].present?
        unless ActiveRecord::Base.connection.data_source_exists?("scratch_snapshots") &&
            ScratchSnapshot.exists?(session_id: claims.fetch("session_id"), git_ref: claims["git_ref"])
          raise LaunchAuthorization::Invalid
        end
      end
      previous = check_session!(claims, now, pinned: pinned)
      surface_auth = if template || (ActiveRecord::Base.connection.data_source_exists?("enrolled_surfaces") &&
          EnrolledSurface.active.for_compartment(claims["compartment"]).exists?)
        SurfacePlacementAuthorizer.authorize(
          settings: @settings,
          compartment: claims["compartment"],
          project: claims["project"],
          repository: claims["repository"],
          template: template,
          workload: "harness",
          cpus: CPU,
          memory_mib: MEMORY
        )
      end
      selected_runtime_id = (surface_auth && surface_auth[:surfaces].any?) ? surface_auth[:runtime_id] : @settings.runtime_id
      lease = HarnessLease.new(claims.slice("project", "compartment", "repository", "policy_revision", "template",
        "harness", "interface", "session_id", "model_id", "sandbox_id", "workspace_seconds", "lease_seconds", "git_ref"))
      lease.template = pinned&.template_name || template&.name || claims["template"]
      lease.assign_attributes(operation_id: claims.fetch("jti"), harness_id: SecureRandom.hex(16),
        launch_digest: digest, runtime_id: selected_runtime_id, provisioner_url: @settings.provisioner_uri.to_s,
        status: "reserved", cpus: CPU, memory_mib: MEMORY, expires_at: now + claims.fetch("lease_seconds"))
      if ActiveRecord::Base.connection.data_source_exists?("pinned_session_policies")
        pinned ||= PinnedSessionPolicy.pin!(
          session_id: lease.session_id,
          compartment: lease.compartment,
          project: lease.project,
          repository: lease.repository,
          policy_revision: resolved&.policy_revision || lease.policy_revision,
          template_name: resolved&.template&.name || lease.template,
          resolved: resolved,
          resolved_grants: resolved&.template&.grants || {}
        )
      end
      lease.model_selection = selection || previous&.model_selection
      route_key = InferenceCall::ROUTES[lease.harness]
      lease.inference_digest = nil
      base_request_limit = resolved ? resolved.template.request_limit : previous&.request_limit
      base_token_budget = resolved ? resolved.template.token_budget : previous&.token_budget
      base_spend_budget = resolved ? resolved.template.spend_budget_usd_micros : previous&.spend_budget_usd_micros
      effective_request_limit = [base_request_limit, @settings.request_limit].compact.min
      lease.request_limit = effective_request_limit if route_key && @settings.catalog && effective_request_limit
      lease.token_budget = [base_token_budget, @settings.token_budget].compact.min
      lease.spend_budget_usd_micros = [base_spend_budget, @settings.spend_budget_usd_micros].compact.min
      payload = lease.attributes.slice("session_id", "project", "compartment", "harness", "interface", "model_id",
        "sandbox_id", "cpus", "memory_mib").merge("aud" => lease.runtime_id, "sub" => lease.harness_id,
          "jti" => lease.operation_id, "iat" => now, "exp" => lease.expires_at,
          "sealed" => lease.sealed_tokens(@settings, template: template, pinned_policy: pinned, context: context, thinking_level: claims["thinking_level"]))
      lease.signed_lease = CompactJws.sign(payload, @settings.lease_key, type: "ap-harness+jwt")
      lease.save!
      lease
    end
  end

  def refresh_previous_harness!(session_id, resume_from)
    previous = HarnessLease.find_by(session_id: session_id, harness_id: resume_from)
    return unless previous && previous.status == "stopping"

    observed = @client.inspect_harness(previous)
    previous.confirm!(observed)
  rescue ProvisionerClient::Unconfirmed
    nil
  end

  def check_session!(claims, now, pinned: nil)
    session = claims.fetch("session_id")
    previous = HarnessLease.where(session_id: session).order(:id).last
    if previous
      previous_authorized = if pinned
        HarnessLease.authorized(@settings).exists?(id: previous.id) &&
          previous.provisioner_url == @settings.provisioner_uri.to_s &&
          previous.policy_revision == pinned.policy_revision
      else
        HarnessLease.authorized(@settings).exists?(id: previous.id)
      end
      handoff = claims["handoff"] == true
      harness_and_model_ok = handoff ||
        (previous.harness == claims["harness"] && previous.model_id == claims["model_id"])
      unless previous_authorized &&
          [previous.project, previous.compartment, previous.repository] == claims.values_at("project", "compartment", "repository") &&
          harness_and_model_ok &&
          previous.sandbox_id.nil? == claims["sandbox_id"].nil? &&
          previous.workspace_seconds == claims["workspace_seconds"]
        raise LaunchAuthorization::Invalid
      end
      route_key = InferenceCall::ROUTES[previous.harness]
      inference_enabled = route_key && @settings.catalog && @settings.request_limit
      unless previous.inference_digest.blank? && (!inference_enabled || previous.request_limit.present? && previous.request_limit <= @settings.request_limit)
        raise LaunchAuthorization::Invalid
      end
      unless previous.harness_id == claims["resume_from"] &&
          %w[suspended exited expired].include?(previous.status)
        raise SandboxLaunch::OperationConflict
      end
    elsif claims["resume_from"] || (claims["workspace_seconds"] && SandboxLease.exists?(session_id: session))
      raise LaunchAuthorization::Invalid
    end
    return previous unless claims["sandbox_id"]

    sandbox = SandboxLease.authorized(@settings).find_by(
      session_id: session,
      sandbox_id: claims["sandbox_id"],
      project: claims["project"],
      compartment: claims["compartment"],
      repository: claims["repository"]
    )
    raise LaunchAuthorization::Invalid unless sandbox&.placed_on?(@settings)
    raise SandboxLaunch::OperationConflict unless sandbox.status == "running" && sandbox.expires_at > now
    previous
  end
end
