class HostedPlacement < ActiveRecord::Base
  SCOPE_FIELDS = %w[owner broker_id project compartment policy_revision repository].freeze
  METADATA_FIELDS = %w[session_id harness_id status harness interface model_id sandbox_id resume_from].freeze
  ARCHIVED = "archived".freeze
  TERMINAL_STATUSES = %w[suspended exited expired].freeze
  TRANSITIONAL_STATUSES = %w[starting stopping].freeze
  RECONCILABLE_STATUSES = %w[starting running stopping].freeze
  STALE_RUNNING_RECONCILE_AFTER = 30.seconds
  STATUS_ADVANCES = {
    "starting" => %w[running stopping archived] + TERMINAL_STATUSES,
    "running" => %w[stopping archived] + TERMINAL_STATUSES,
    "stopping" => %w[archived] + TERMINAL_STATUSES,
    "suspended" => %w[archived],
    "exited" => %w[archived],
    "expired" => %w[archived]
  }.freeze

  class Conflict < StandardError
    attr_reader :status

    def initialize(message = nil, status: nil)
      super(message)
      @status = status
    end
  end

  class ResumeLaunchRequired < Conflict; end

  scope :confirmed, -> { where.not(harness_id: nil) }

  def self.reserve!(launch, bindings, registry: {}, allow_harness_change: false)
    attributes = launch.placement
    session = where(broker_id: bindings.fetch("broker_id"), session_id: attributes.fetch("session_id"))

    transaction do
      existing = find_by(broker_id: bindings.fetch("broker_id"), operation_id: launch.operation_id)
      first = session.order(:id).first
      raise OperatorJws::Invalid if [existing, first].compact.any? { |record| record.slice(*SCOPE_FIELDS) != bindings }
      raise Conflict if existing && existing.launch_digest != launch.digest
      raise OperatorJws::Invalid unless existing || launch.fresh?

      previous = session.confirmed.order(:id).last
      if existing&.harness_id
        raise Conflict unless existing == previous
      elsif previous
        if previous.template_name.present? && attributes["template_name"].present? && previous.template_name != attributes["template_name"]
          raise OperatorJws::Invalid
        end
        harness_and_model_ok = allow_harness_change ||
          (previous.harness == attributes["harness"] && previous.model_id == attributes["model_id"])
        unless harness_and_model_ok &&
            previous.sandbox_id.nil? == attributes["sandbox_id"].nil? && previous.workspace_seconds == attributes["workspace_seconds"]
          raise OperatorJws::Invalid
        end
        raise Conflict unless previous.harness_id == attributes["resume_from"] && TERMINAL_STATUSES.include?(previous.status)
      elsif attributes["resume_from"]
        raise OperatorJws::Invalid
      end

      if attributes["sandbox_id"] && !SandboxOperation.confirmed.exists?(bindings.merge(attributes.slice("sandbox_id", "session_id")))
        raise OperatorJws::Invalid
      end
      inherited = previous ? previous.registry_attributes : {}
      existing || create!(bindings.merge(inherited, registry, attributes, operation_id: launch.operation_id, launch_digest: launch.digest, status: "starting"))
    end
  end

  def suspend!(broker, launch_token)
    previous_status = with_lock do
      raise Conflict unless latest_confirmed == self
      return if TERMINAL_STATUSES.include?(status) || archived? || ended?

      prior = status
      update!(status: "stopping")
      prior
    end

    record_result!(broker.suspend_harness(harness_id, launch_token))
  rescue BrokerClient::Unconfirmed, BrokerClient::RequestRejected
    self.class.where(id: id, status: "stopping", updated_at: updated_at)
      .update_all(status: previous_status, updated_at: Time.current)
    raise
  end

  def record_result!(result)
    with_lock do
      latest = latest_confirmed
      raise Conflict unless harness_id ? latest == self : latest&.harness_id == resume_from

      returned_id, returned_status = result.values_at("harness_id", "status")
      raise BrokerClient::Unconfirmed if harness_id && harness_id != returned_id

      if result["compute_surface"]
        self.harness_host = result["compute_surface"]
        self.placement_metadata_json = JSON.generate(result.slice(*PlacementMetadata::FIELDS))
      end
      if sandbox_id
        operation = SandboxOperation.find_by(broker_id: broker_id, sandbox_id: sandbox_id)
        self.sandbox_runtime = operation.sandbox_runtime if operation&.sandbox_runtime.present?
        self.compute_surface = operation.compute_surface if operation&.compute_surface.present?
      end
      self.harness_id = returned_id
      self.status = returned_status if STATUS_ADVANCES.fetch(status, []).include?(returned_status)
      self.harness_state = nil if harness_state == "failed"
      save!
      metadata
    end
  rescue ActiveRecord::RecordNotUnique
    raise BrokerClient::Unconfirmed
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

  def registry_attributes
    slice("repositories_json", "harness_host", "sandbox_runtime", "compute_surface",
      "started_by_type", "started_by_id", "started_by_client", "template_name", "sandbox_permissions_json")
  end

  def archived?
    status == ARCHIVED
  end

  def transitional?
    TRANSITIONAL_STATUSES.include?(status) && !archived? && !ended? && harness_id.present?
  end

  def reconcilable?(now: Time.current, force_running: false)
    return false if archived? || ended? || harness_id.blank?
    return true if TRANSITIONAL_STATUSES.include?(status)
    return false unless status == "running"

    force_running || updated_at.nil? || updated_at <= now - STALE_RUNNING_RECONCILE_AFTER
  end

  def self.reconcile_transitional!(records, broker:, force_running: false)
    return records unless broker

    now = Time.current
    Array(records).each do |record|
      next unless record.reconcilable?(now: now, force_running: force_running)

      begin
        record.record_result!(broker.show_harness(record.harness_id))
      rescue BrokerClient::NotFound
        record.record_result!("harness_id" => record.harness_id, "status" => "expired")
      rescue BrokerClient::Unconfirmed => error
        Rails.logger.warn("Skipped status reconciliation for session=#{record.session_id} harness=#{record.harness_id}: #{error.message}")
        break if error.retryable
      rescue BrokerClient::RequestRejected, Conflict => error
        Rails.logger.warn("Skipped status reconciliation for session=#{record.session_id} harness=#{record.harness_id}: #{error.message}")
      end
    end
    records
  end

  def ended?
    ended_at.present? || harness_state == "ended"
  end

  validate :ended_placement_status_invariant

  def sandbox_suspended?
    sandbox_state == "suspended"
  end

  def harness_suspended?
    status == "suspended" || harness_state == "suspended"
  end

  def touch_activity!(sandbox: false, harness: false, now: Time.current)
    attrs = {}
    attrs[:last_sandbox_activity_at] = now if sandbox
    attrs[:last_harness_activity_at] = now if harness
    update!(attrs) unless attrs.empty?
    self
  end

  def attach_client!(now: Time.current)
    with_lock do
      raise Conflict unless latest_confirmed == self
      raise Conflict if archived? || ended?

      update!(
        attached_clients_count: attached_clients_count.to_i + 1,
        last_harness_activity_at: now
      )
      self
    end
  end

  def detach_client!(now: Time.current)
    with_lock do
      raise Conflict unless latest_confirmed == self

      next_count = [attached_clients_count.to_i - 1, 0].max
      update!(
        attached_clients_count: next_count,
        last_harness_activity_at: now
      )
      self
    end
  end

  def metadata(usage_record: :lookup, state_record: :lookup, pending_access_requests: :lookup, active_sandbox_id: :lookup)
    usage = if usage_record == :lookup
      SessionUsage.find_by(owner: owner, broker_id: broker_id, session_id: session_id)
    else
      usage_record
    end
    latest_state = if state_record == :lookup
      SessionState.where(owner: owner, broker_id: broker_id, session_id: session_id).order(:id).last
    else
      state_record
    end

    host = harness_host.presence || "hosted"
    starter_type = started_by_type.presence || (forked_from_session_id ? "session" : "operator")
    starter_id = started_by_id.presence || (forked_from_session_id || owner)
    usage_hash = {
      "input_tokens" => usage ? usage.input_tokens : 0,
      "output_tokens" => usage ? usage.output_tokens : 0,
      "cache_read_tokens" => usage ? usage.cache_read_tokens : 0,
      "total_tokens" => usage ? usage.total_tokens : 0,
      "request_count" => usage ? usage.request_count : 0,
      "cost_usd_micros" => usage ? usage.cost_usd_micros : 0,
      "cost_usd" => usage ? usage.cost_usd : 0.0
    }

    result = slice(*METADATA_FIELDS).merge(
      "project" => project,
      "compartment" => compartment,
      "repositories" => repositories,
      "harness_host" => host,
      "harness_surface" => host,
      "sandbox_runtime" => sandbox_runtime.presence || "firecracker",
      "compute_surface" => compute_surface.presence || "nomad",
      "started_by_type" => starter_type,
      "started_by_id" => starter_id,
      "started_by_client" => started_by_client,
      "usage" => usage_hash,
      "cost_usd" => usage_hash["cost_usd"]
    )
    if template_name.present? || repositories.length > 1
      result["repository"] = repository
      result["template"] = template_name if template_name.present?
      result["policy_revision"] = policy_revision
    end
    result["state"] = latest_state.state if latest_state
    if pending_access_requests != :lookup
      pending_reqs = Array(pending_access_requests)
      unless pending_reqs.empty?
        result["pending_access_requests"] = pending_reqs.map(&:as_api_json)
        result["approval_url"] = pending_reqs.last.approval_url
      end
    elsif ActiveRecord::Base.connection.data_source_exists?("session_access_requests")
      pending_reqs = SessionAccessRequest.where(
        owner: owner,
        broker_id: broker_id,
        session_id: session_id,
        status: "pending"
      ).order(:id).to_a
      unless pending_reqs.empty?
        result["pending_access_requests"] = pending_reqs.map(&:as_api_json)
        result["approval_url"] = pending_reqs.last.approval_url
      end
    end
    result["workspace_seconds"] = workspace_seconds unless workspace_seconds.nil?
    result["forked_from_session_id"] = forked_from_session_id unless forked_from_session_id.nil?
    result["handed_off_from_harness"] = handed_off_from_harness unless handed_off_from_harness.nil?
    result["sandbox_endpoint_id"] = sandbox_endpoint_id unless sandbox_endpoint_id.nil?
    result["archived_at"] = archived_at.iso8601 unless archived_at.nil?
    result["archive_reason"] = archive_reason unless archive_reason.nil?
    result["sandbox_state"] = sandbox_state unless sandbox_state.nil?
    result["harness_state"] = harness_state unless harness_state.nil?
    result["attached_clients_count"] = attached_clients_count if attached_clients_count.to_i > 0
    result["ended_at"] = ended_at.iso8601 unless ended_at.nil?
    result["end_reason"] = end_reason unless end_reason.nil?
    result["ended_by"] = ended_by unless ended_by.nil?
    result["status"] = "exited" if ended? && !archived?
    if result["sandbox_id"].nil? && !archived?
      resolved_sandbox_id = if active_sandbox_id != :lookup
        active_sandbox_id
      else
        effective_sandbox_id
      end
      result["sandbox_id"] = resolved_sandbox_id if resolved_sandbox_id.present?
    end
    result
  end

  def effective_sandbox_id
    return sandbox_id if sandbox_id.present?
    return nil if archived? || !ActiveRecord::Base.connection.data_source_exists?("sandbox_operations")

    SandboxOperation.confirmed
      .where(owner: owner, broker_id: broker_id, session_id: session_id)
      .where.not(status: "archived")
      .order(:id)
      .last
      &.sandbox_id
  end

  def workspace_demand_allowed?(bindings)
    harness_id && status == "running" && sandbox_id.nil? && workspace_seconds&.between?(1, 3600) &&
      slice(*SCOPE_FIELDS) == bindings && latest_confirmed == self
  end

  def record_workspace_demand!(result, bindings)
    with_lock do
      raise Conflict unless workspace_demand_allowed?(bindings)

      payload = SandboxOperation.record_demand!(result, bindings.merge("session_id" => session_id))
      if result["compute_surface"]
        update!(result.slice("compute_surface", "sandbox_runtime").merge(
          placement_metadata_json: JSON.generate(result.slice(*PlacementMetadata::FIELDS))
        ))
      end
      payload
    end
  end

  def archive!(reason: "explicit")
    with_lock do
      raise Conflict unless latest_confirmed == self
      return self if archived?

      now = Time.current
      update!(
        status: ARCHIVED,
        harness_state: ARCHIVED,
        sandbox_state: sandbox_id.present? ? "released" : sandbox_state,
        archived_at: now,
        archive_reason: reason.to_s,
        identity_closed_at: identity_closed_at || now,
        sandbox_identity_closed_at: sandbox_id.present? ? (sandbox_identity_closed_at || now) : sandbox_identity_closed_at,
        sandbox_id: nil,
        sandbox_endpoint_id: nil
      )
      self
    end
  end

  def resume_from_archive!(bindings)
    with_lock do
      raise Conflict unless latest_confirmed == self
      raise Conflict unless archived?

      fresh_sandbox_id = SecureRandom.hex(16)
      fresh_endpoint_id = "sbx-ep-#{SecureRandom.hex(8)}"

      self.class.create!(
        bindings.merge(
          registry_attributes,
          "session_id" => session_id,
          "harness" => harness,
          "interface" => interface,
          "model_id" => model_id,
          "sandbox_id" => fresh_sandbox_id,
          "sandbox_endpoint_id" => fresh_endpoint_id,
          "workspace_seconds" => workspace_seconds,
          "resume_from" => harness_id,
          "operation_id" => SecureRandom.hex(16),
          "launch_digest" => "resume-archive:#{launch_digest}:#{SecureRandom.hex(8)}",
          "harness_id" => SecureRandom.hex(16),
          "status" => "running",
          "archived_at" => nil,
          "archive_reason" => nil
        )
      )
    end
  end

  def resume_for_invocation!(_bindings = nil, attached_clients: nil)
    with_lock do
      raise Conflict unless latest_confirmed == self
      raise Conflict if status == "stopping" || ended? || archived?
      if TERMINAL_STATUSES.include?(status) || harness_suspended?
        raise ResumeLaunchRequired, "A signed resume_launch token is required to wake a suspended session"
      end

      self
    end
  end

  def close_for_handoff!(identity_closed_at: nil)
    with_lock do
      raise Conflict unless latest_confirmed == self
      raise Conflict if status == "stopping" || ended? || archived?

      now = Time.current
      close_attrs = {identity_closed_at: identity_closed_at || now, harness_state: "exited"}
      close_attrs[:status] = "exited" unless TERMINAL_STATUSES.include?(status)
      update!(close_attrs)
    end
  end

  def handoff!(target_harness:, model_id: nil, identity_closed_at: nil)
    with_lock do
      raise Conflict unless latest_confirmed == self
      raise Conflict if status == "stopping" || ended? || archived?

      now = Time.current
      previous_harness = harness
      previous_harness_id = harness_id
      close_attrs = {identity_closed_at: identity_closed_at || now, harness_state: "exited"}
      close_attrs[:status] = "exited" unless TERMINAL_STATUSES.include?(status)
      update!(close_attrs)

      self.class.create!(
        slice(*SCOPE_FIELDS).merge(
          registry_attributes,
          "session_id" => session_id,
          "harness" => target_harness,
          "handed_off_from_harness" => previous_harness,
          "interface" => interface,
          "model_id" => model_id || self.model_id,
          "sandbox_id" => sandbox_id,
          "sandbox_endpoint_id" => sandbox_endpoint_id,
          "sandbox_state" => sandbox_state,
          "sandbox_suspended_at" => sandbox_suspended_at,
          "sandbox_identity_closed_at" => sandbox_identity_closed_at,
          "last_sandbox_activity_at" => last_sandbox_activity_at,
          "harness_state" => "running",
          "last_harness_activity_at" => now,
          "attached_clients_count" => attached_clients_count.to_i,
          "workspace_seconds" => workspace_seconds,
          "resume_from" => previous_harness_id,
          "operation_id" => SecureRandom.hex(16),
          "launch_digest" => "handoff:#{previous_harness_id}:#{target_harness}:#{SecureRandom.hex(8)}",
          "harness_id" => SecureRandom.hex(16),
          "status" => "running"
        )
      )
    end
  end

  def fork_session!(harness: nil, model_id: nil)
    transaction do
      self.class.create!(
        slice(*SCOPE_FIELDS).merge(
          registry_attributes,
          "session_id" => SecureRandom.hex(16),
          "harness" => harness || self.harness,
          "forked_from_session_id" => session_id,
          "started_by_type" => "session",
          "started_by_id" => session_id,
          "interface" => interface,
          "model_id" => model_id || self.model_id,
          "sandbox_id" => nil,
          "sandbox_endpoint_id" => nil,
          "workspace_seconds" => workspace_seconds,
          "resume_from" => nil,
          "operation_id" => SecureRandom.hex(16),
          "launch_digest" => "fork:#{session_id}:#{SecureRandom.hex(8)}",
          "harness_id" => SecureRandom.hex(16),
          "status" => "running"
        )
      )
    end
  end

  private

  def ended_placement_status_invariant
    return unless ended? && !%w[exited archived].include?(status)

    errors.add(:status, "cannot be #{status.inspect} once placement has ended")
  end

  def latest_confirmed
    self.class.confirmed.where(broker_id: broker_id, session_id: session_id).order(:id).last
  end
end
