class SandboxOperation < ActiveRecord::Base
  PLACEMENT_BINDINGS = %w[compartment policy_revision project repository].freeze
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
    unless operation.slice(*lineage.keys) == lineage && !operation.snapshot_build?
      raise BrokerClient::Unconfirmed
    end

    snapshot = operation.record_result!(result)
    raise HostedPlacement::Conflict unless BrokerClient::DEMAND_STATUSES.include?(snapshot.fetch("status"))

    payload = snapshot.slice("sandbox_id", "status")
    payload["failure_detail"] = result["failure_detail"] if result["failure_detail"].present?
    payload
  end

  def record_result!(result)
    with_lock do
      returned_id, returned_status = result.values_at("sandbox_id", "status")
      raise BrokerClient::Unconfirmed if sandbox_id && sandbox_id != returned_id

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
