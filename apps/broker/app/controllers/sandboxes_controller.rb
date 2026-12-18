class SandboxesController < PlacementsController
  CHILD_KEYS = %w[
    session_id sandbox_id parent_harness_id compartment project repository
    name command ref supersede_key features cpus memory_mib priority artifacts lease_seconds
    sandbox_grants
  ].freeze
  DEFAULT_MAX_CONCURRENT = 4

  skip_before_action :authenticate_dispatcher, only: :create_child
  skip_before_action :load_launch, only: %i[create_child inspect]
  before_action :authenticate_provisioner_or_dispatcher, only: :create_child
  before_action :load_sandbox, except: %i[create create_child]

  def create
    lease = SandboxLaunch.new(BrokerSettings.current).call(@launch)
    report(lease, "launch")
  end

  def create_child
    payload = read_child_json
    return unless payload

    return refuse("invalid_request", 400) unless (payload.keys - CHILD_KEYS).empty?

    session_id = payload["session_id"]
    unless session_id.is_a?(String) && McpToken::SESSION_ID_FORMAT.match?(session_id)
      return refuse("invalid_request", 400)
    end
    @audit_session_id = session_id

    settings = BrokerSettings.current
    compartment = payload["compartment"].presence || settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless settings.authorized_compartment?(compartment)

    now = Time.now.to_i
    pinned = ActiveRecord::Base.connection.data_source_exists?("pinned_session_policies") ?
      PinnedSessionPolicy.find_by(session_id: session_id) : nil
    sandbox_token = McpToken.active.find_by(session_id: session_id, compartment: compartment, toolkit: McpToken::SANDBOX_TOOLKIT)
    session_active = sandbox_token.present? ||
      McpToken.active.where(session_id: session_id, compartment: compartment).exists? ||
      HarnessLease.where(session_id: session_id, compartment: compartment, status: HarnessLease::ACTIVE)
        .where("expires_at > ?", now).exists?

    return refuse("session_not_authorized", 403) unless session_active

    assigned_sandbox_grants = nil
    if pinned
      begin
        assigned_sandbox_grants = pinned.narrow_sandbox_grants(payload["sandbox_grants"])
      rescue PinnedSessionPolicy::GrantEscalation
        return refuse("sandbox_grant_escalation", 403)
      end
    elsif payload.key?("sandbox_grants") && !payload["sandbox_grants"].nil? && !payload["sandbox_grants"].is_a?(Hash)
      return refuse("invalid_request", 400)
    end

    grant = sandbox_token&.sandbox_grant || {}
    pinned_sb = pinned&.sandbox_grants&.dig("sandbox", "granted") || {}
    max_concurrent = [grant["max_concurrent"], pinned_sb["max_concurrent"], DEFAULT_MAX_CONCURRENT].compact.map(&:to_i).min
    max_cpus = [grant["max_cpus"], pinned_sb["max_cpus"], pinned_sb["cpu"], BrokerSettings::CPU_RANGE.max].compact.map(&:to_i).min
    max_memory_mib = [grant["max_memory_mib"], pinned_sb["max_memory_mib"], BrokerSettings::MEMORY_RANGE.max].compact.map(&:to_i).min

    cpus = payload["cpus"].nil? ? 1 : payload["cpus"]
    memory_mib = payload["memory_mib"].nil? ? 512 : payload["memory_mib"]
    unless cpus.is_a?(Integer) && memory_mib.is_a?(Integer)
      return refuse("invalid_request", 400)
    end
    unless cpus.between?(BrokerSettings::CPU_RANGE.min, max_cpus) &&
        memory_mib.between?(BrokerSettings::MEMORY_RANGE.min, max_memory_mib)
      return refuse("resource_bounds_exceeded", 403)
    end

    lease_seconds = payload["lease_seconds"].nil? ? settings.max_lease_seconds : payload["lease_seconds"]
    unless lease_seconds.is_a?(Integer) && lease_seconds.between?(1, settings.max_lease_seconds)
      return refuse("invalid_request", 400)
    end

    sandbox_id = payload["sandbox_id"].presence || SecureRandom.hex(16)
    unless sandbox_id.is_a?(String) && StandIn::SANDBOX_ID_FORMAT.match?(sandbox_id)
      return refuse("invalid_request", 400)
    end

    supersede_key = payload["supersede_key"].presence
    superseded_sandbox_ids = []
    lease = nil
    concurrency_exceeded = false

    SandboxLease.transaction do
      SandboxLease.expire_due!(now)

      if supersede_key
        existing = SandboxLease.where(
          parent_session_id: session_id,
          supersede_key: supersede_key,
          status: SandboxLease::ACTIVE
        ).to_a

        existing.each do |old_lease|
          superseded_sandbox_ids << old_lease.sandbox_id
          StandIn.revoke_sandbox!(sandbox_id: old_lease.sandbox_id, compartment: old_lease.compartment)
        end

        if superseded_sandbox_ids.any?
          SandboxLease.where(sandbox_id: superseded_sandbox_ids, status: SandboxLease::ACTIVE)
            .update_all(status: "cancelled", signed_lease: nil, updated_at: Time.current)
        end
      end

      active_count = SandboxLease.where(parent_session_id: session_id, status: SandboxLease::ACTIVE)
        .where("expires_at > ?", now).count
      if active_count >= max_concurrent
        concurrency_exceeded = true
        next
      end

      operation_id = SecureRandom.hex(16)
      lease = SandboxLease.create!(
        operation_id: operation_id,
        sandbox_id: sandbox_id,
        launch_digest: Digest::SHA256.hexdigest("child:#{session_id}:#{sandbox_id}:#{operation_id}"),
        project: payload["project"].presence || grant["project"].presence || settings.project,
        compartment: compartment,
        policy_revision: pinned ? pinned.policy_revision : settings.policy_revision,
        repository: payload["repository"].presence || grant["repository"].presence || settings.repository,
        runtime_id: settings.runtime_id,
        provisioner_url: settings.provisioner_uri.to_s,
        status: "running",
        cpus: cpus,
        memory_mib: memory_mib,
        expires_at: now + lease_seconds,
        confirmed_at: Time.current,
        parent_session_id: session_id,
        parent_harness_id: payload["parent_harness_id"].presence,
        supersede_key: supersede_key,
        name: payload["name"].presence,
        features_json: payload["features"].nil? ? nil : JSON.generate(Array(payload["features"])),
        priority: payload["priority"].presence,
        artifacts_globs_json: payload["artifacts"].nil? ? nil : JSON.generate(Array(payload["artifacts"]))
      )
    end

    return refuse("max_concurrent_exceeded", 409) if concurrency_exceeded

    Rails.logger.info(
      "sandbox child created sandbox_id=#{lease.sandbox_id} parent_session_id=#{lease.parent_session_id} " \
      "superseded=#{superseded_sandbox_ids.size}"
    )
    AuditLog.record!(
      event_type: "launch",
      session_id: lease.parent_session_id,
      actor: "dispatcher",
      capability: "sandbox",
      action: "create_child",
      outcome: "allowed",
      details: {
        sandbox_id: lease.sandbox_id,
        policy_revision: lease.policy_revision,
        cpus: lease.cpus,
        memory_mib: lease.memory_mib,
        superseded_sandbox_ids: superseded_sandbox_ids
      }
    )
    response_body = {
      sandbox_id: lease.sandbox_id,
      parent_session_id: lease.parent_session_id,
      status: lease.status,
      superseded_sandbox_ids: superseded_sandbox_ids
    }
    if pinned
      response_body[:policy_revision] = lease.policy_revision
      response_body[:sandbox_grants] = assigned_sandbox_grants if assigned_sandbox_grants
    end
    render json: response_body, status: :created
  rescue ActiveRecord::RecordNotUnique
    refuse("operation_conflict", 409)
  end

  def lifecycle
    operation = request.path_parameters.fetch(:operation)
    lease = WorkspaceOperation.new(BrokerSettings.current).call(@launch, @lease, operation)
    report(lease, operation)
  end

  def cancel
    lease = SandboxCancellation.new(BrokerSettings.current).call(@launch, @lease)
    report(lease, "cancel")
  end

  def inspect
    return refuse("invalid_request", 400) unless request.query_string.empty?

    raw = request.body.read(4097)
    return refuse("invalid_request", 400) if raw.nil? || raw.empty? || raw.bytesize > 4096

    parsed = JSON.parse(raw)
    unless parsed.is_a?(Hash) && %w[tree read git_status git_diff].include?(parsed["action"]) &&
        (parsed.keys - %w[action path]).empty? &&
        (!parsed.key?("path") || parsed["path"].nil? || parsed["path"].is_a?(String))
      return refuse("invalid_request", 400)
    end

    result = ProvisionerClient.new(BrokerSettings.current).inspect_sandbox_files(@lease, parsed.compact)
    render json: result
  rescue JSON::ParserError
    refuse("invalid_request", 400)
  rescue ProvisionerClient::Rejected => error
    refuse(error.error_code || "sandbox_inspect_rejected", error.status)
  end

  def show
    result = @lease.inspect_placement!(BrokerSettings.current)
    result.delete("workspace_ready")
    if @lease.status == "expired"
      result = {"sandbox_id" => @lease.sandbox_id, "status" => "expired"}
      result["recover_from"] = @lease.resume_from if @lease.absent_at && @lease.resume_from
      render json: result
    elsif result["status"] == "suspended" && @lease.status == "archiving"
      render json: result
    else
      raise ProvisionerClient::Unconfirmed unless result["status"] == @lease.status
      if @lease.status == "exited" && @lease.workspace_ready == false && @lease.resume_from
        result["recover_from"] = @lease.resume_from
      end
      render json: result
    end
  end

  private

  def report(lease, operation)
    Rails.logger.info("sandbox #{operation} operation_id=#{lease.operation_id} session_id=#{lease.session_id} status=#{lease.status}")
    AuditLog.record!(
      event_type: operation == "launch" ? "launch" : "request",
      session_id: lease.session_id || lease.parent_session_id,
      actor: "dispatcher",
      capability: "sandbox",
      action: operation,
      outcome: "allowed",
      details: {
        sandbox_id: lease.sandbox_id,
        operation_id: lease.operation_id,
        policy_revision: lease.policy_revision,
        status: lease.status
      }
    )
    raise ProvisionerClient::Unconfirmed if lease.status == "archiving"
    render json: {sandbox_id: lease.sandbox_id, status: lease.status}
  end

  def load_sandbox
    settings = BrokerSettings.current
    @lease = SandboxLease.authorized(settings).find_by(sandbox_id: request.path_parameters.fetch(:id))
    return refuse("unknown_sandbox", 404) unless @lease
    raise ProvisionerClient::Unconfirmed unless @lease.placed_on?(settings)
  end

  def authenticate_provisioner_or_dispatcher
    response.headers["Cache-Control"] = "no-store"
    settings = BrokerSettings.current
    candidate = /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
    authorized = candidate && (
      ActiveSupport::SecurityUtils.secure_compare(settings.provisioner_token, candidate) ||
      ActiveSupport::SecurityUtils.secure_compare(settings.dispatcher_token, candidate)
    )
    return if authorized

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def read_child_json
    unless request.media_type == "application/json" && request.query_string.empty?
      refuse("invalid_request", 400)
      return nil
    end

    body = request.body.read(32_769)
    if body.nil? || body.bytesize > 32_768
      refuse("invalid_request", 400)
      return nil
    end

    data = JSON.parse(body, allow_duplicate_key: false, max_nesting: 16)
    unless data.is_a?(Hash)
      refuse("invalid_request", 400)
      return nil
    end
    data
  rescue JSON::ParserError
    refuse("invalid_request", 400)
    nil
  end

end
