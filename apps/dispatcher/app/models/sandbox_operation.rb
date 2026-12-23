class SandboxOperation < ActiveRecord::Base
  PLACEMENT_BINDINGS = %w[compartment policy_revision project repository].freeze
  RECONCILABLE_STATUSES = %w[starting running].freeze
  STALE_RUNNING_RECONCILE_AFTER = 30.seconds
  WORKSPACE_STATUS_ADVANCES = {
    "starting" => %w[running expired suspended archived exited],
    "running" => %w[expired suspended archived exited],
    "expired" => %w[suspended archived exited],
    "suspended" => %w[archived],
    "exited" => %w[archived]
  }.freeze

  scope :confirmed, -> { where.not(sandbox_id: nil) }
  scope :workspaces, -> { where.not(session_id: nil) }
  scope :open_identities, -> { where(identity_state: "open") }

  def self.record_demand!(result, bindings)
    identity = {broker_id: bindings.fetch("broker_id"), operation_id: result.fetch("operation_id")}
    candidates = where(identity).limit(2).to_a
    raise BrokerClient::Unconfirmed if candidates.size > 1

    lineage = bindings.merge("resume_from" => result.fetch("resume_from"))
    registry = {
      "repositories_json" => bindings["repository"] ? JSON.generate([bindings["repository"]]) : nil,
      "started_by_type" => "session",
      "started_by_id" => bindings.fetch("session_id")
    }
    operation = candidates.first || create!(lineage.merge(registry, identity, launch_digest: "workspace_demand"))
    unless operation.matches_workspace_demand?(lineage, result.fetch("sandbox_id"))
      raise BrokerClient::Unconfirmed.new("workspace_lineage_mismatch", retryable: false)
    end

    snapshot = operation.record_result!(result)
    raise HostedPlacement::Conflict unless BrokerClient::DEMAND_STATUSES.include?(snapshot.fetch("status"))

    payload = snapshot.slice("sandbox_id", "status")
    payload["failure_detail"] = result["failure_detail"] if result["failure_detail"].present?
    payload
  end

  def matches_workspace_demand?(lineage, returned_id)
    return false if snapshot_build?
    return true if slice(*lineage.keys) == lineage
    return false unless sandbox_id == returned_id && resume_from == lineage.fetch("resume_from")

    scope = lineage.except("policy_revision", "resume_from")
    return false unless slice(*scope.keys) == scope && resume_from.present?

    ancestors = self.class.confirmed.where(scope).where(snapshot_build: false)
      .select(:id, :sandbox_id, :resume_from, :policy_revision, :role, :launch_digest).index_by(&:sandbox_id)
    current = self
    until current.policy_revision == lineage.fetch("policy_revision")
      return false unless current.role == "primary" && current.launch_digest.match?(/\A[0-9a-f]{64}\z/)

      parent = ancestors[current.resume_from]
      return false unless parent && parent.id < current.id

      current = parent
    end
    true
  end

  def record_result!(result)
    with_lock do
      returned_id, returned_status = result.values_at("sandbox_id", "status")
      raise BrokerClient::Unconfirmed if sandbox_id && sandbox_id != returned_id

      metadata = result.slice(*PlacementMetadata::FIELDS)
      if metadata.present?
        self.placement_metadata_json = JSON.generate(metadata)
        self.compute_surface = metadata["compute_surface"] if metadata["compute_surface"]
        self.sandbox_runtime = metadata["sandbox_runtime"] if metadata["sandbox_runtime"]
      end
      self.sandbox_id = returned_id
      self.status = returned_status if status_advances?(returned_status)
      self.output ||= result.slice("exit_code", "stdout", "stderr") if result.key?("exit_code")
      save!
      snapshot
    end
  rescue ActiveRecord::RecordNotUnique
    raise BrokerClient::Unconfirmed
  end

  def workspace?
    !session_id.nil?
  end

  def reconcilable?(now: Time.current, force_running: false)
    return false if sandbox_id.blank?
    return false unless RECONCILABLE_STATUSES.include?(status)

    force_running || updated_at.nil? || updated_at <= now - STALE_RUNNING_RECONCILE_AFTER
  end

  def self.reconcile_active!(records, broker:, force_running: false)
    return records unless broker

    now = Time.current
    Array(records).each do |record|
      next unless record.reconcilable?(now: now, force_running: force_running)

      begin
        record.record_result!(broker.show(record.sandbox_id, workspace: record.workspace?))
      rescue BrokerClient::NotFound
        record.record_result!("sandbox_id" => record.sandbox_id, "status" => "expired")
      rescue BrokerClient::Unconfirmed => error
        if error.http_status == 502 && record.orphaned_expired_workspace?
          record.record_result!("sandbox_id" => record.sandbox_id, "status" => "expired")
        else
          Rails.logger.warn("Skipped sandbox status reconciliation for sandbox=#{record.sandbox_id}: #{error.message}")
          break if error.retryable
        end
      rescue BrokerClient::RequestRejected => error
        Rails.logger.warn("Skipped sandbox status reconciliation for sandbox=#{record.sandbox_id}: #{error.message}")
      end
    end
    records
  end

  def orphaned_expired_workspace?
    return false unless workspace? && session_id.present?

    latest = HostedPlacement.confirmed
      .where(owner: owner, broker_id: broker_id, session_id: session_id)
      .order(:id).last
    return true if latest.nil?

    latest.archived? || latest.ended? || HostedPlacement::TERMINAL_STATUSES.include?(latest.status)
  end

  def repositories
    if repositories_json.present?
      parsed = JSON.parse(repositories_json)
      return parsed if parsed.is_a?(Array)
    end
    repository.present? ? [repository] : []
  rescue JSON::ParserError
    repository.present? ? [repository] : []
  end

  def sandbox_metadata
    result = {
      "sandbox_id" => sandbox_id,
      "status" => status,
      "project" => project,
      "compartment" => compartment,
      "repositories" => repositories,
      "sandbox_runtime" => sandbox_runtime.presence || "firecracker",
      "compute_surface" => compute_surface.presence || "nomad",
      "started_by_type" => started_by_type.presence || (workspace? ? "session" : "operator"),
      "started_by_id" => started_by_id.presence || (workspace? ? session_id : owner),
      "started_by_client" => started_by_client
    }
    workspace? ? result.merge("session_id" => session_id, "resume_from" => resume_from) : result
  end

  def sandbox_grants
    return [] if sandbox_grants_json.blank?

    parsed = JSON.parse(sandbox_grants_json)
    parsed.is_a?(Array) ? parsed : []
  rescue JSON::ParserError
    []
  end

  def identity_open?
    identity_state == "open"
  end

  def identity_closed?
    identity_state == "closed" || identity_closed_at.present?
  end

  def identity_metadata
    sandbox_metadata.merge(
      "role" => role.presence || (workspace? ? "primary" : "standalone"),
      "identity_state" => identity_state.presence || (identity_closed_at.present? ? "closed" : "open"),
      "identity_closed_at" => identity_closed_at&.utc&.iso8601(6),
      "sandbox_grants" => sandbox_grants
    )
  end

  def snapshot
    result = sandbox_metadata
    status == "exited" && output ? result.merge(output) : result
  end

  private

  def status_advances?(returned_status)
    return true unless status
    return WORKSPACE_STATUS_ADVANCES.fetch(status, []).include?(returned_status) if workspace?

    statuses = BrokerClient::COMMAND_STATUSES
    current_index = statuses.index(status)
    !current_index || statuses.index(returned_status) > current_index
  end
end
