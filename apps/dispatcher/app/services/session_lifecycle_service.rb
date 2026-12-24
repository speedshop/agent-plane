# frozen_string_literal: true

require "httpx"
require "json"
require "securerandom"
require "uri"

class SessionLifecycleService
  class Error < StandardError; end
  class CrossSessionDiskError < Error; end
  class ClientAttachedError < Error; end
  class ActiveInvocationError < Error; end
  class GrantEscalationError < Error; end

  ALLOWED_ENDED_BY = %w[client session].freeze
  STALE_STARTING_SECONDS = 300

  class << self
    def rollback_startup!(placement:, broker:, reason: "startup_failed")
      now = Time.current
      tracked_ids = SandboxOperation.where(
        broker_id: placement.broker_id,
        session_id: placement.session_id
      ).pluck(:sandbox_id)
      sandbox_ids = ([placement.sandbox_id] + tracked_ids).compact.uniq

      close_session_identity_best_effort!(broker, placement.session_id)

      sandbox_ids.each do |sid|
        close_sandbox_identity_best_effort!(broker, sid)
        notify_provisioner_post!("/v1/managed_sandboxes/#{sid}/archive", {"reason" => reason})
      end

      unless sandbox_ids.empty?
        SandboxOperation.where(
          broker_id: placement.broker_id,
          session_id: placement.session_id,
          sandbox_id: sandbox_ids
        ).update_all(
          status: "archived",
          identity_state: "closed",
          identity_closed_at: now,
          updated_at: now
        )
      end

      notify_provisioner_post!("/v1/sessions/#{placement.session_id}/revoke", {"reason" => reason})

      update_attrs = {
        identity_closed_at: now,
        harness_state: "failed",
        updated_at: now
      }
      unless sandbox_ids.empty?
        update_attrs[:sandbox_identity_closed_at] = now
        update_attrs[:sandbox_state] = "released"
      end
      placement.update_columns(update_attrs) if placement.persisted?

      {
        "session_id" => placement.session_id,
        "rolled_back" => true,
        "released_sandbox_id" => placement.sandbox_id,
        "released_sandbox_ids" => sandbox_ids,
        "reason" => reason
      }
    end

    def recover_sandbox!(
      placement:,
      broker:,
      reason: "sandbox_lost",
      interrupted_command: nil,
      needs_workspace: true,
      preserved_disk_session_id: nil,
      snapshot_id: nil,
      require_broker_confirmation: false
    )
      raise HostedPlacement::Conflict, "Session is ended or archived" if placement.ended? || placement.archived?

      if preserved_disk_session_id.present? && preserved_disk_session_id.to_s != placement.session_id
        raise CrossSessionDiskError, "Preserved disk belongs to a different session"
      end

      now = Time.current
      old_sandbox_id = placement.sandbox_id
      old_endpoint_id = placement.sandbox_endpoint_id

      closure_confirmed = false
      if old_sandbox_id.present?
        closure_confirmed = close_sandbox_identity!(
          broker,
          old_sandbox_id,
          require_confirmation: require_broker_confirmation
        )
      end

      failed_invocation_ids = fail_active_invocations!(placement, reason: reason, now: now)

      SessionEvent.append!(
        placement: placement,
        event_type: "error",
        payload: {
          "code" => "sandbox_lost",
          "reason" => reason,
          "previous_sandbox_id" => old_sandbox_id,
          "interrupted_command" => interrupted_command,
          "failed_invocation_ids" => failed_invocation_ids,
          "retried" => false,
          "notify_caller" => true
        }.compact
      )

      summary = if interrupted_command.present?
        "Sandbox #{old_sandbox_id} lost (#{reason}); interrupted command failed without retry: #{interrupted_command}"
      else
        "Sandbox #{old_sandbox_id} lost (#{reason}); active commands marked failed without retry"
      end
      SessionTranscript.append!(
        placement: placement,
        role: "event",
        content: summary,
        harness: placement.harness
      )

      if old_sandbox_id.present?
        SandboxOperation.where(
          broker_id: placement.broker_id,
          session_id: placement.session_id,
          sandbox_id: old_sandbox_id
        ).update_all(status: "exited", updated_at: now)
      end

      if needs_workspace
        recovery_source = if preserved_disk_session_id.present?
          "preserved_disk"
        else
          "newest_snapshot"
        end
        effective_snapshot = (recovery_source == "newest_snapshot") ? (snapshot_id.presence || "project-newest-snapshot") : nil

        new_sandbox_id = SecureRandom.hex(16)
        new_endpoint_id = "sbx-ep-#{SecureRandom.hex(8)}"

        SandboxOperation.create!(
          owner: placement.owner,
          broker_id: placement.broker_id,
          operation_id: SecureRandom.hex(16),
          launch_digest: "recover:#{old_sandbox_id || "none"}:#{SecureRandom.hex(8)}",
          project: placement.project,
          compartment: placement.compartment,
          policy_revision: placement.policy_revision,
          repository: placement.repository,
          repositories_json: placement.repositories_json,
          sandbox_runtime: placement.sandbox_runtime,
          compute_surface: placement.compute_surface,
          started_by_type: "session",
          started_by_id: placement.session_id,
          session_id: placement.session_id,
          resume_from: old_sandbox_id,
          sandbox_id: new_sandbox_id,
          status: "running"
        )

        placement.update!(
          sandbox_id: new_sandbox_id,
          sandbox_endpoint_id: new_endpoint_id,
          sandbox_state: "running",
          sandbox_suspended_at: nil,
          sandbox_identity_closed_at: nil,
          last_sandbox_activity_at: now
        )

        SessionEvent.append!(
          placement: placement,
          event_type: "state_change",
          payload: {
            "state" => "sandbox_recovered",
            "previous_sandbox_id" => old_sandbox_id,
            "previous_sandbox_endpoint_id" => old_endpoint_id,
            "sandbox_id" => new_sandbox_id,
            "sandbox_endpoint_id" => new_endpoint_id,
            "harness_id" => placement.harness_id,
            "harness_kept_running" => true,
            "recovery_source" => recovery_source,
            "snapshot_id" => effective_snapshot
          }.compact
        )

        {
          "session_id" => placement.session_id,
          "harness_id" => placement.harness_id,
          "harness_status" => placement.status,
          "harness_kept_running" => true,
          "previous_sandbox_id" => old_sandbox_id,
          "sandbox_id" => new_sandbox_id,
          "sandbox_endpoint_id" => new_endpoint_id,
          "sandbox_state" => "running",
          "closure_confirmed" => closure_confirmed,
          "recovery_source" => recovery_source,
          "snapshot_id" => effective_snapshot,
          "interrupted_command" => interrupted_command,
          "failed_invocation_ids" => failed_invocation_ids,
          "retried" => false,
          "caller_notified" => true
        }
      else
        placement.update!(
          sandbox_id: nil,
          sandbox_endpoint_id: nil,
          sandbox_state: "released",
          sandbox_identity_closed_at: now
        )

        {
          "session_id" => placement.session_id,
          "harness_id" => placement.harness_id,
          "harness_status" => placement.status,
          "harness_kept_running" => true,
          "previous_sandbox_id" => old_sandbox_id,
          "sandbox_id" => nil,
          "sandbox_endpoint_id" => nil,
          "sandbox_state" => "released",
          "closure_confirmed" => closure_confirmed,
          "interrupted_command" => interrupted_command,
          "failed_invocation_ids" => failed_invocation_ids,
          "retried" => false,
          "caller_notified" => true
        }
      end
    end

    def recover_or_handoff_harness!(
      placement:,
      broker:,
      target_harness:,
      model_id: nil,
      mode: :handoff,
      reason: nil,
      require_broker_confirmation: true,
      launch: nil,
      launch_token: nil,
      bindings: nil
    )
      raise HostedPlacement::Conflict, "Session is ended or archived" if placement.ended? || placement.archived?

      now = Time.current
      previous_harness = placement.harness
      previous_harness_id = placement.harness_id

      closure_confirmed = close_session_identity!(
        broker,
        placement.session_id,
        require_confirmation: require_broker_confirmation
      )

      replaced = if launch && launch_token && bindings
        placement.close_for_handoff!(identity_closed_at: now)

        replacement = HostedPlacement.reserve!(
          launch,
          bindings,
          registry: {
            "handed_off_from_harness" => previous_harness,
            "sandbox_endpoint_id" => placement.sandbox_endpoint_id,
            "sandbox_state" => placement.sandbox_state,
            "sandbox_suspended_at" => placement.sandbox_suspended_at,
            "sandbox_identity_closed_at" => placement.sandbox_identity_closed_at,
            "last_sandbox_activity_at" => placement.last_sandbox_activity_at,
            "harness_state" => "running",
            "last_harness_activity_at" => now,
            "attached_clients_count" => placement.attached_clients_count.to_i
          },
          allow_harness_change: true
        )
        replacement.record_result!(broker.launch_harness(launch_token))
        replacement.reload
      else
        placement.handoff!(
          target_harness: target_harness,
          model_id: model_id,
          identity_closed_at: now
        )
      end

      transcript_message = if mode == :recover
        "Recovered hosted harness #{previous_harness} -> #{target_harness} (#{reason || "harness_lost"})"
      else
        "Handed off session from #{previous_harness} to #{target_harness}"
      end

      SessionTranscript.append!(
        placement: replaced,
        role: "system",
        content: transcript_message,
        harness: target_harness
      )

      event_state = (mode == :recover) ? "harness_recovered" : "handed_off"
      SessionEvent.append!(
        placement: replaced,
        event_type: "state_change",
        payload: {
          "state" => event_state,
          "from_harness" => previous_harness,
          "to_harness" => target_harness,
          "previous_harness_id" => previous_harness_id,
          "harness_id" => replaced.harness_id,
          "sandbox_endpoint_id" => replaced.sandbox_endpoint_id,
          "closure_confirmed" => closure_confirmed,
          "reason" => reason
        }.compact
      )

      transcript_count = SessionTranscript.where(
        session_id: replaced.session_id,
        owner: replaced.owner,
        broker_id: replaced.broker_id
      ).count

      {
        "placement" => replaced,
        "response" => {
          "session_id" => replaced.session_id,
          "harness" => replaced.harness,
          "previous_harness" => previous_harness,
          "previous_harness_id" => previous_harness_id,
          "harness_id" => replaced.harness_id,
          "model_id" => replaced.model_id,
          "status" => replaced.status,
          "sandbox_id" => replaced.effective_sandbox_id,
          "sandbox_endpoint_id" => replaced.sandbox_endpoint_id,
          "closure_confirmed" => closure_confirmed,
          "transcript_entries" => transcript_count
        }
      }
    end

    def suspend_sandbox!(placement:, broker:, reason: "idle_threshold", now: Time.current, require_broker_confirmation: false)
      raise HostedPlacement::Conflict, "No sandbox attached to session" if placement.sandbox_id.blank?
      raise HostedPlacement::Conflict, "Session is ended or archived" if placement.ended? || placement.archived?
      return placement if placement.sandbox_suspended?

      if active_invocations?(placement)
        raise ActiveInvocationError, "Cannot suspend sandbox while an invocation is active"
      end

      close_sandbox_identity!(
        broker,
        placement.sandbox_id,
        require_confirmation: require_broker_confirmation
      )
      notify_provisioner_post!("/v1/managed_sandboxes/#{placement.sandbox_id}/suspend", {"reason" => reason})

      placement.update!(
        sandbox_state: "suspended",
        sandbox_suspended_at: now,
        sandbox_identity_closed_at: now,
        sandbox_endpoint_id: nil
      )

      SandboxOperation.where(
        broker_id: placement.broker_id,
        session_id: placement.session_id,
        sandbox_id: placement.sandbox_id
      ).update_all(status: "suspended", identity_state: "closed", identity_closed_at: now, updated_at: now)

      SessionEvent.append!(
        placement: placement,
        event_type: "state_change",
        payload: {
          "state" => "sandbox_suspended",
          "reason" => reason,
          "sandbox_id" => placement.sandbox_id,
          "harness_status" => placement.status,
          "attached_clients_count" => placement.attached_clients_count
        }
      )

      placement
    end

    def wake_sandbox!(placement:, reason: "activity", now: Time.current, broker: nil, require_broker_confirmation: false)
      raise HostedPlacement::Conflict, "No sandbox attached to session" if placement.sandbox_id.blank?
      raise HostedPlacement::Conflict, "Session is ended or archived" if placement.ended? || placement.archived?
      return placement unless placement.sandbox_suspended?

      if require_broker_confirmation || placement.sandbox_identity_closed_at.nil?
        raise BrokerClient::Unconfirmed unless broker

        close_sandbox_identity!(broker, placement.sandbox_id, require_confirmation: true)
        placement.update_columns(sandbox_identity_closed_at: now, updated_at: now)
      end

      prov_reply = notify_provisioner_post!("/v1/managed_sandboxes/#{placement.sandbox_id}/wake", {"reason" => reason})
      fresh_endpoint = (prov_reply.is_a?(Hash) && prov_reply["endpoint_url"].present?) ? prov_reply["endpoint_url"] : "sbx-ep-#{SecureRandom.hex(8)}"

      placement.update!(
        sandbox_state: "running",
        sandbox_suspended_at: nil,
        sandbox_identity_closed_at: nil,
        sandbox_endpoint_id: fresh_endpoint,
        last_sandbox_activity_at: now
      )

      SandboxOperation.where(
        broker_id: placement.broker_id,
        session_id: placement.session_id,
        sandbox_id: placement.sandbox_id
      ).update_all(status: "running", identity_state: "open", identity_closed_at: nil, updated_at: now)

      SessionEvent.append!(
        placement: placement,
        event_type: "state_change",
        payload: {
          "state" => "sandbox_woken",
          "reason" => reason,
          "sandbox_id" => placement.sandbox_id,
          "sandbox_endpoint_id" => fresh_endpoint,
          "resume_script_triggered" => true
        }
      )

      placement
    end

    def suspend_harness!(placement:, broker:, reason: "idle_threshold", now: Time.current, require_broker_confirmation: false)
      raise HostedPlacement::Conflict, "Session is ended or archived" if placement.ended? || placement.archived?
      return placement if placement.harness_suspended?

      if placement.attached_clients_count.to_i > 0
        raise ClientAttachedError, "Cannot suspend hosted harness while a client pane is attached"
      end
      if active_invocations?(placement)
        raise ActiveInvocationError, "Cannot suspend hosted harness while an invocation is active"
      end

      close_session_identity!(
        broker,
        placement.session_id,
        require_confirmation: require_broker_confirmation
      )

      placement.update!(
        status: "suspended",
        harness_state: "suspended",
        harness_suspended_at: now,
        identity_closed_at: now
      )

      SessionEvent.append!(
        placement: placement,
        event_type: "state_change",
        payload: {
          "state" => "harness_suspended",
          "reason" => reason,
          "harness_id" => placement.harness_id,
          "conversation_state_preserved" => true
        }
      )

      placement
    end

    def wake_harness!(
      placement:,
      trigger: "attach",
      attach: false,
      now: Time.current,
      broker: nil,
      require_broker_confirmation: false,
      resume_launch: nil,
      configuration: nil,
      bindings: nil
    )
      raise HostedPlacement::Conflict, "Session is ended or archived" if placement.ended? || placement.archived?

      if placement.harness_suspended?
        if require_broker_confirmation || placement.identity_closed_at.nil?
          raise BrokerClient::Unconfirmed unless broker

          close_session_identity!(broker, placement.session_id, require_confirmation: true)
          placement.update_columns(identity_closed_at: now, updated_at: now)
        end

        previous_harness_id = placement.harness_id
        transcript_count = SessionTranscript.where(
          session_id: placement.session_id,
          owner: placement.owner,
          broker_id: placement.broker_id
        ).count

        if resume_launch.is_a?(String) && !resume_launch.empty? && configuration && broker
          launch = HostedLaunch.new(resume_launch, configuration)
          scope_bindings = (bindings || placement.slice(*HostedPlacement::SCOPE_FIELDS)).merge(launch.scope_bindings)
          resumed = HostedPlacement.reserve!(launch, scope_bindings)
          begin
            resumed.record_result!(broker.launch_harness(resume_launch))
          rescue BrokerClient::Unconfirmed, BrokerClient::RequestRejected, HostedPlacement::Conflict
            resumed.destroy if resumed.persisted? && resumed.harness_id.blank?
            raise
          end
          resumed.update!(
            harness_state: "running",
            last_harness_activity_at: now,
            attached_clients_count: attach ? placement.attached_clients_count.to_i + 1 : placement.attached_clients_count.to_i,
            sandbox_id: resumed.sandbox_id || placement.sandbox_id,
            sandbox_endpoint_id: resumed.sandbox_endpoint_id || placement.sandbox_endpoint_id,
            sandbox_state: placement.sandbox_state,
            sandbox_suspended_at: placement.sandbox_suspended_at,
            sandbox_identity_closed_at: placement.sandbox_identity_closed_at,
            last_sandbox_activity_at: placement.last_sandbox_activity_at
          )
        else
          resumed = placement.resume_for_invocation!(
            placement.slice(*HostedPlacement::SCOPE_FIELDS),
            attached_clients: attach ? placement.attached_clients_count.to_i + 1 : placement.attached_clients_count.to_i
          )
        end

        SessionEvent.append!(
          placement: resumed,
          event_type: "state_change",
          payload: {
            "state" => "harness_woken",
            "trigger" => trigger,
            "resumed_from" => previous_harness_id,
            "harness_id" => resumed.harness_id,
            "transcript_entries" => transcript_count,
            "attached_clients_count" => resumed.attached_clients_count
          }
        )

        {
          "placement" => resumed,
          "woken" => true,
          "resumed_from" => previous_harness_id,
          "transcript_entries" => transcript_count
        }
      else
        placement.attach_client!(now: now) if attach
        {
          "placement" => placement,
          "woken" => false,
          "resumed_from" => nil,
          "transcript_entries" => SessionTranscript.where(
            session_id: placement.session_id,
            owner: placement.owner,
            broker_id: placement.broker_id
          ).count
        }
      end
    end

    def sweep_idle!(scope:, broker:, configuration:, now: Time.current, require_broker_confirmation: false)
      suspended_sandboxes = []
      suspended_harnesses = []

      latest_ids = scope.group(:session_id).pluck(Arel.sql("MAX(id)"))
      placements = scope.where(id: latest_ids).to_a
      stopping_placements = placements.select { |p| p.status == "stopping" && p.transitional? }
      HostedPlacement.reconcile_transitional!(stopping_placements, broker: broker)

      stale_cutoff = now - STALE_STARTING_SECONDS.seconds
      HostedPlacement.where(broker_id: configuration.broker_id, status: "starting", harness_id: nil)
        .where("COALESCE(updated_at, created_at) <= ?", stale_cutoff)
        .update_all(status: "failed", harness_state: "failed", updated_at: now)
      active_keys = if placements.empty?
        Set.new
      else
        SessionInvocation.where(
          session_id: placements.map(&:session_id).uniq,
          status: SessionInvocation::ACTIVE_STATUSES
        ).pluck(:owner, :broker_id, :session_id).to_set
      end
      placements.each do |placement|
        next if placement.ended? || placement.archived?
        active = active_keys.include?([placement.owner, placement.broker_id, placement.session_id])
        thresholds = resolve_thresholds(placement, configuration)
        last_hrn = placement.last_harness_activity_at || placement.updated_at || placement.created_at
        recent_input = placement.attached_clients_count.to_i > 0 && last_hrn && last_hrn > now - thresholds[:harness_idle_suspend_seconds].seconds
        if (active || recent_input) && placement.status == "running" && placement.harness_id.present?
          broker.renew_hosted_lease(placement)
        end
        next if active

        if placement.sandbox_id.present? && !placement.sandbox_suspended? && placement.sandbox_state != "released"
          last_sbx = placement.last_sandbox_activity_at || placement.updated_at || placement.created_at
          if last_sbx && last_sbx <= now - thresholds[:sandbox_idle_suspend_seconds].seconds
            suspend_sandbox!(
              placement: placement,
              broker: broker,
              reason: "sandbox_idle_threshold_exceeded",
              now: now,
              require_broker_confirmation: require_broker_confirmation
            )
            suspended_sandboxes << placement.session_id
          end
        end

        if %w[starting running].include?(placement.status) && placement.attached_clients_count.to_i == 0
          if last_hrn && last_hrn <= now - thresholds[:harness_idle_suspend_seconds].seconds
            suspend_harness!(
              placement: placement,
              broker: broker,
              reason: "harness_idle_threshold_exceeded",
              now: now,
              require_broker_confirmation: require_broker_confirmation
            )
            suspended_harnesses << placement.session_id
          end
        end
      end

      result = {
        "suspended_sandboxes" => suspended_sandboxes,
        "suspended_harnesses" => suspended_harnesses
      }
      if ENV["DISPATCHER_DISK_PRESSURE_SWEEP"] == "1"
        result.merge!(evict_suspended!(placements, active_keys, broker))
      end
      result
    end

    def evict_suspended!(placements, active_keys, broker)
      candidates = placements.select do |p|
        p.harness_suspended? && !p.ended? && !p.archived? && p.attached_clients_count.to_i.zero? &&
          !active_keys.include?([p.owner, p.broker_id, p.session_id])
      end.sort_by { |p| p.last_sandbox_activity_at || p.last_harness_activity_at || p.updated_at }
      candidates = candidates.index_by(&:session_id)
      return broker.evict_suspended([]) if candidates.empty?

      result = nil
      candidates.keys.each_slice(512) do |ids|
        result = broker.evict_suspended(ids)
        break if result["archived_session_id"] || !result["under_pressure"]
      end
      if (session_id = result["archived_session_id"])
        placement = candidates.fetch(session_id)
        placement.archive!(reason: "disk_pressure_lru")
        SessionEvent.append!(placement: placement, event_type: "state_change", payload: {"state" => "archived", "reason" => "disk_pressure_lru"})
      end
      result
    end

    def end_session!(
      placement:,
      broker:,
      ended_by: "client",
      reason: "session_ended",
      transcript_entries: nil,
      require_broker_confirmation: false
    )
      actor = ALLOWED_ENDED_BY.include?(ended_by.to_s) ? ended_by.to_s : "client"
      now = Time.current

      if transcript_entries.is_a?(Array)
        transcript_entries.each do |entry|
          next unless entry.is_a?(Hash) && entry["content"].present?

          role = SessionTranscript::ROLES.include?(entry["role"]) ? entry["role"] : "event"
          SessionTranscript.append!(
            placement: placement,
            role: role,
            content: entry["content"],
            harness: entry["harness"] || placement.harness
          )
        end
      end

      if placement.ended?
        if !placement.archived? && (placement.status != "exited" || placement.harness_state != "ended")
          placement.update!(status: "exited", harness_state: "ended")
        end
        return build_end_response(placement, closure_confirmed: true, closed_sandbox_ids: [])
      end

      SessionInvocation.where(
        owner: placement.owner,
        broker_id: placement.broker_id,
        session_id: placement.session_id,
        status: SessionInvocation::ACTIVE_STATUSES
      ).find_each do |inv|
        inv.cancel!
        InvocationBridge.cancel!(inv.invocation_id)
        unless SessionEvent.exists?(
          owner: placement.owner,
          broker_id: placement.broker_id,
          session_id: placement.session_id,
          invocation_id: inv.invocation_id,
          event_type: "invocation_complete"
        )
          SessionEvent.append!(
            placement: placement,
            event_type: "invocation_complete",
            invocation_id: inv.invocation_id,
            payload: {"status" => "cancelled", "stop_reason" => "cancelled", "reason" => reason.to_s}
          )
        end
        SessionState.record!(
          owner: placement.owner,
          broker_id: placement.broker_id,
          session_id: placement.session_id,
          state: "finished",
          invocation_id: inv.invocation_id,
          reason: reason.to_s
        )
      rescue SessionInvocation::Conflict
        nil
      end

      sandbox_ids = ([placement.sandbox_id] + SandboxOperation.where(
        broker_id: placement.broker_id,
        session_id: placement.session_id
      ).pluck(:sandbox_id)).compact.uniq

      revoke_body = revoke_session_with_body!(
        broker,
        placement.session_id,
        require_confirmation: require_broker_confirmation
      )
      closure_confirmed = !revoke_body.nil?
      broker_cancelled = revoke_body.is_a?(Hash) ? Array(revoke_body["cancelled_sandbox_ids"]) : []

      open_additional_ids = SandboxOperation.where(
        broker_id: placement.broker_id,
        session_id: placement.session_id,
        identity_state: "open"
      ).pluck(:sandbox_id).compact.uniq - broker_cancelled

      open_additional_ids.each do |sid|
        confirmed = close_sandbox_identity!(
          broker,
          sid,
          require_confirmation: require_broker_confirmation
        )
        closure_confirmed &&= confirmed
      end

      sandbox_ids.each do |sid|
        notify_provisioner_post!("/v1/managed_sandboxes/#{sid}/archive", {"reason" => "session_ended"})
      end
      notify_provisioner_post!("/v1/sessions/#{placement.session_id}/revoke", {"reason" => reason, "ended_by" => actor})

      SandboxOperation.where(
        broker_id: placement.broker_id,
        session_id: placement.session_id
      ).update_all(status: "archived", identity_state: "closed", identity_closed_at: now, updated_at: now)

      placement.update!(
        status: "exited",
        harness_state: "ended",
        sandbox_state: "released",
        sandbox_id: nil,
        sandbox_endpoint_id: nil,
        attached_clients_count: 0,
        ended_at: now,
        ended_by: actor,
        end_reason: reason.to_s,
        identity_closed_at: now,
        sandbox_identity_closed_at: now
      )

      SessionEvent.append!(
        placement: placement,
        event_type: "state_change",
        payload: {
          "state" => "ended",
          "ended_by" => actor,
          "reason" => reason.to_s,
          "harness_id" => placement.harness_id,
          "closed_sandbox_ids" => sandbox_ids
        }
      )

      build_end_response(placement, closure_confirmed: closure_confirmed, closed_sandbox_ids: sandbox_ids)
    end

    def open_additional_sandbox!(
      placement:,
      broker:,
      configuration: nil,
      requested_grants: nil,
      launch_token: nil,
      reason: nil
    )
      raise HostedPlacement::Conflict, "Session is ended or archived" if placement.ended? || placement.archived?
      raise BrokerClient::Unconfirmed, "Broker client is required to open an additional sandbox" if broker.nil?

      allowed_grants = resolve_template_sandbox_grants(placement, configuration)
      effective_grants = if requested_grants.nil?
        allowed_grants
      else
        normalized = Array(requested_grants).map(&:to_s).uniq
        disallowed = normalized - allowed_grants
        unless disallowed.empty?
          raise GrantEscalationError, "Requested sandbox grants exceed template sandbox grants: #{disallowed.join(", ")}"
        end
        normalized
      end

      now = Time.current
      new_sandbox_id = SecureRandom.hex(16)
      operation = SandboxOperation.create!(
        owner: placement.owner,
        broker_id: placement.broker_id,
        operation_id: SecureRandom.hex(16),
        launch_digest: "additional:#{placement.session_id}:#{SecureRandom.hex(8)}",
        project: placement.project,
        compartment: placement.compartment,
        policy_revision: placement.policy_revision,
        repository: placement.repository,
        repositories_json: placement.repositories_json,
        sandbox_runtime: placement.sandbox_runtime,
        compute_surface: placement.compute_surface,
        started_by_type: "session",
        started_by_id: placement.session_id,
        session_id: placement.session_id,
        sandbox_id: launch_token ? nil : new_sandbox_id,
        status: launch_token ? "starting" : "running",
        role: "additional",
        identity_state: "open",
        sandbox_grants_json: JSON.generate(effective_grants)
      )

      if launch_token
        begin
          result = broker.launch(launch_token, workspace: true)
          operation.record_result!(result)
          operation.update!(identity_state: "open", identity_closed_at: nil)
        rescue BrokerClient::Unconfirmed, BrokerClient::RequestRejected => error
          failed_id = operation.sandbox_id || new_sandbox_id
          close_sandbox_identity_best_effort!(broker, failed_id) if broker && operation.sandbox_id.present?
          operation.update_columns(
            status: "exited",
            identity_state: "closed",
            identity_closed_at: Time.current,
            updated_at: Time.current
          )
          raise error
        end
      end

      SessionEvent.append!(
        placement: placement,
        event_type: "state_change",
        payload: {
          "state" => "sandbox_opened",
          "sandbox_id" => operation.sandbox_id,
          "role" => "additional",
          "sandbox_grants" => effective_grants,
          "reason" => reason
        }.compact
      )

      operation
    end

    def close_additional_sandbox!(
      placement:,
      sandbox_operation:,
      broker:,
      action: "suspend",
      reason: nil,
      require_broker_confirmation: true
    )
      now = Time.current
      target_status = (action.to_s == "suspend") ? "suspended" : "archived"
      closure_confirmed = close_sandbox_identity!(
        broker,
        sandbox_operation.sandbox_id,
        require_confirmation: require_broker_confirmation
      )

      prov_action = (action.to_s == "suspend") ? "suspend" : "archive"
      notify_provisioner_post!("/v1/managed_sandboxes/#{sandbox_operation.sandbox_id}/#{prov_action}", {"reason" => reason || action})

      sandbox_operation.update!(
        status: target_status,
        identity_state: "closed",
        identity_closed_at: now
      )

      SessionEvent.append!(
        placement: placement,
        event_type: "state_change",
        payload: {
          "state" => "sandbox_#{target_status}",
          "sandbox_id" => sandbox_operation.sandbox_id,
          "role" => sandbox_operation.role || "additional",
          "closure_confirmed" => closure_confirmed,
          "reason" => reason
        }.compact
      )

      sandbox_operation
    end

    def wake_additional_sandbox!(
      placement:,
      sandbox_operation:,
      broker:,
      reason: "wake",
      require_broker_confirmation: false
    )
      raise HostedPlacement::Conflict, "Session is ended or archived" if placement.ended? || placement.archived?

      now = Time.current
      if require_broker_confirmation || !sandbox_operation.identity_closed?
        raise BrokerClient::Unconfirmed unless broker

        close_sandbox_identity!(broker, sandbox_operation.sandbox_id, require_confirmation: true)
        sandbox_operation.update_columns(identity_state: "closed", identity_closed_at: now, updated_at: now)
      end

      old_sandbox_id = sandbox_operation.sandbox_id
      new_sandbox_id = SecureRandom.hex(16)
      replacement = SandboxOperation.create!(
        owner: placement.owner,
        broker_id: placement.broker_id,
        operation_id: SecureRandom.hex(16),
        launch_digest: "wake:#{old_sandbox_id}:#{SecureRandom.hex(8)}",
        project: placement.project,
        compartment: placement.compartment,
        policy_revision: placement.policy_revision,
        repository: placement.repository,
        repositories_json: placement.repositories_json,
        sandbox_runtime: placement.sandbox_runtime,
        compute_surface: placement.compute_surface,
        started_by_type: "session",
        started_by_id: placement.session_id,
        session_id: placement.session_id,
        resume_from: old_sandbox_id,
        sandbox_id: new_sandbox_id,
        status: "running",
        role: sandbox_operation.role || "additional",
        identity_state: "open",
        sandbox_grants_json: sandbox_operation.sandbox_grants_json
      )

      SessionEvent.append!(
        placement: placement,
        event_type: "state_change",
        payload: {
          "state" => "sandbox_woken",
          "previous_sandbox_id" => old_sandbox_id,
          "sandbox_id" => new_sandbox_id,
          "role" => replacement.role,
          "reason" => reason
        }.compact
      )

      replacement
    end

    def close_all_session_sandboxes!(placement:, broker:, reason: "session_suspended", now: Time.current, require_broker_confirmation: false)
      open_ops = SandboxOperation.where(
        broker_id: placement.broker_id,
        session_id: placement.session_id,
        identity_state: "open"
      ).to_a

      closed_ids = []
      open_ops.each do |op|
        next if op.sandbox_id.blank?

        close_sandbox_identity!(broker, op.sandbox_id, require_confirmation: require_broker_confirmation)
        notify_provisioner_post!("/v1/managed_sandboxes/#{op.sandbox_id}/suspend", {"reason" => reason})
        op.update!(status: "suspended", identity_state: "closed", identity_closed_at: now)
        closed_ids << op.sandbox_id
      end
      closed_ids
    end

    private

    def build_end_response(placement, closure_confirmed:, closed_sandbox_ids:)
      transcript_count = SessionTranscript.where(
        session_id: placement.session_id,
        owner: placement.owner,
        broker_id: placement.broker_id
      ).count

      placement.metadata.merge(
        "ended" => true,
        "ended_by" => placement.ended_by,
        "end_reason" => placement.end_reason,
        "closure_confirmed" => closure_confirmed,
        "closed_sandbox_ids" => closed_sandbox_ids,
        "transcript_preserved" => true,
        "transcript_entries" => transcript_count
      )
    end

    def active_invocations?(placement)
      SessionInvocation.where(
        owner: placement.owner,
        broker_id: placement.broker_id,
        session_id: placement.session_id,
        status: SessionInvocation::ACTIVE_STATUSES
      ).exists?
    end

    def fail_active_invocations!(placement, reason:, now:)
      ids = []
      SessionInvocation.where(
        owner: placement.owner,
        broker_id: placement.broker_id,
        session_id: placement.session_id,
        status: SessionInvocation::ACTIVE_STATUSES
      ).find_each do |inv|
        inv.update!(status: "failed", completed_at: now)
        InvocationBridge.cancel!(inv.invocation_id)
        ids << inv.invocation_id
      end
      ids
    end

    def resolve_thresholds(placement, configuration)
      template = if configuration&.catalog
        begin
          resolved = configuration.catalog.verify_binding!(
            project: placement.project,
            compartment: placement.compartment,
            repository: placement.repository,
            template: placement.template_name
          )
          resolved.template
        rescue TemplateCatalog::Error
          nil
        end
      end

      surface = PlacementMetadata.for_record(placement)["surface_lifecycle"]
      LifecycleThresholds.resolve(template: template, surface: surface)
    end

    def resolve_template_sandbox_grants(placement, configuration)
      return JSON.parse(placement.sandbox_permissions_json) if placement.sandbox_permissions_json.present?
      return SandboxGrant::WORKSPACE_PERMISSIONS unless configuration&.catalog
      return [] unless configuration.catalog.current_revision?(placement.policy_revision)

      resolved = configuration.catalog.verify_binding!(
        project: placement.project,
        compartment: placement.compartment,
        repository: placement.repository,
        template: placement.template_name
      )
      SandboxGrant.permissions(resolved.template.grants)
    rescue TemplateCatalog::Error, JSON::ParserError
      []
    end

    def revoke_session_with_body!(broker, session_id, require_confirmation:)
      return nil unless broker

      broker.revoke_session(session_id)
    rescue BrokerClient::Unconfirmed, BrokerClient::RequestRejected
      raise if require_confirmation

      nil
    end

    def close_session_identity!(broker, session_id, require_confirmation:)
      raise BrokerClient::Unconfirmed, "Broker client is required to close session identity" if require_confirmation && broker.nil?

      !revoke_session_with_body!(broker, session_id, require_confirmation: require_confirmation).nil?
    end

    def close_sandbox_identity!(broker, sandbox_id, require_confirmation:)
      return false unless broker

      broker.revoke_sandbox_identity(sandbox_id)
      true
    rescue BrokerClient::Unconfirmed, BrokerClient::RequestRejected
      raise if require_confirmation

      false
    end

    def close_session_identity_best_effort!(broker, session_id)
      close_session_identity!(broker, session_id, require_confirmation: false)
    end

    def close_sandbox_identity_best_effort!(broker, sandbox_id)
      close_sandbox_identity!(broker, sandbox_id, require_confirmation: false)
    end

    def notify_provisioner_post!(_path, _payload)
      nil
    end
  end
end
