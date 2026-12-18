require "fileutils"
require "json"

class InvocationBridge
  DEFAULT_ADAPTER_BIN = begin
    repo_adapter = File.expand_path("../../../../harnesses/adapter/bin/ap-adapter.mjs", __dir__)
    File.exist?(repo_adapter) ? repo_adapter.freeze : File.expand_path("../../lib/adapter/bin/ap-adapter.mjs", __dir__).freeze
  end
  CANCEL_GRACE_SECONDS = 0.5
  MAX_STDERR_BYTES = 4096
  PANE_READY_TIMEOUT_SECONDS = 90.0
  PANE_READY_POLL_INTERVAL_SECONDS = 0.5
  RAPID_STEER_WINDOW_SECONDS = 5.0
  STREAMED_EVENT_TYPES = %w[text_delta thinking_delta tool_call tool_result thread_title error].freeze
  MODEL_OUTPUT_EVENT_TYPES = %w[text_delta thinking_delta tool_call tool_result invocation_complete].freeze

  @mutex = Mutex.new
  @active = {}

  class << self
    attr_writer :pane_ready_timeout_seconds, :pane_ready_poll_interval_seconds

    def pane_ready_timeout_seconds
      return @pane_ready_timeout_seconds unless @pane_ready_timeout_seconds.nil?

      env = ENV["DISPATCHER_PANE_READY_TIMEOUT_SECONDS"]
      return env.to_f if env && !env.strip.empty? && env.to_f.positive?

      PANE_READY_TIMEOUT_SECONDS
    end

    def pane_ready_poll_interval_seconds
      @pane_ready_poll_interval_seconds || PANE_READY_POLL_INTERVAL_SECONDS
    end

    def enabled?(configuration = nil)
      !bridge_command(configuration).nil?
    end

    def bridge_command(configuration = nil)
      candidate = configuration&.harness_bridge_cmd
      candidate = ENV["DISPATCHER_HARNESS_BRIDGE_CMD"] if candidate.nil? || candidate.strip.empty?
      candidate && !candidate.strip.empty? ? candidate : nil
    end

    def adapter_bin(configuration = nil)
      candidate = configuration&.adapter_bin
      candidate = ENV["DISPATCHER_ADAPTER_BIN"] if candidate.nil? || candidate.strip.empty?
      candidate && !candidate.strip.empty? ? candidate : DEFAULT_ADAPTER_BIN
    end

    def dispatch!(placement:, invocation:, configuration: nil, previous_model_id: nil)
      cmd = bridge_command(configuration)
      return nil unless cmd

      adapter = adapter_bin(configuration)

      SessionState.record!(
        owner: placement.owner,
        broker_id: placement.broker_id,
        session_id: placement.session_id,
        state: "running",
        invocation_id: invocation.invocation_id
      )

      unless TranscriptEntry.exists?(owner: placement.owner, broker_id: placement.broker_id, session_id: placement.session_id, kind: "system_context")
        ctx = SystemContextSnapshot.build(placement: placement, configuration: configuration, require_catalog: true)
        if ctx.present?
          TranscriptEntry.append!(
            owner: placement.owner,
            broker_id: placement.broker_id,
            session_id: placement.session_id,
            kind: "system_context",
            payload: ctx
          )
        end
      end

      TranscriptEntry.append!(
        owner: placement.owner,
        broker_id: placement.broker_id,
        session_id: placement.session_id,
        kind: "user_prompt",
        payload: {
          "invocation_id" => invocation.invocation_id,
          "role" => "user",
          "prompt" => invocation.prompt,
          "attachments" => invocation.attachments,
          "model" => invocation.model,
          "thinking_level" => invocation.thinking_level
        }.compact
      )

      lock_file = acquire_invocation_lock(invocation.invocation_id)

      entry = {
        invocation_id: invocation.invocation_id,
        cancelled: false,
        pids: [],
        lock_file: lock_file,
        mutex: Mutex.new,
        thread: nil
      }

      @mutex.synchronize { @active[invocation.invocation_id] = entry }

      thread = Thread.new do
        Thread.current.report_on_exception = false
        begin
          run_invocation(
            placement: placement,
            invocation: invocation,
            bridge_cmd: cmd,
            adapter_bin: adapter,
            configuration: configuration,
            entry: entry,
            previous_model_id: previous_model_id
          )
        rescue => error
          Rails.logger&.error("[InvocationBridge] unhandled error for invocation=#{invocation.invocation_id}: #{error.class}: #{error.message}")
        end
      ensure
        @mutex.synchronize { @active.delete(invocation.invocation_id) }
        release_invocation_lock(lock_file, unlink: true)
        ActiveRecord::Base.connection_handler.clear_active_connections!
      end

      entry[:mutex].synchronize { entry[:thread] = thread }
      thread
    end

    def cancel!(invocation_id, grace_seconds: CANCEL_GRACE_SECONDS)
      entry = @mutex.synchronize { @active[invocation_id] }
      return false unless entry

      pids, thread = entry[:mutex].synchronize do
        entry[:cancelled] = true
        [entry[:pids].dup, entry[:thread]]
      end

      signal_pids(pids, "TERM")

      if thread && !thread.join(grace_seconds)
        remaining_pids = entry[:mutex].synchronize { entry[:pids].dup }
        signal_pids(remaining_pids, "KILL")
        thread.join(1.0)
      end

      true
    end

    def active?(invocation_id)
      @mutex.synchronize { @active.key?(invocation_id) }
    end

    def active_count
      @mutex.synchronize { @active.size }
    end

    def invocation_lock_dir
      File.join(ENV.fetch("DISPATCHER_DATA_DIR", Rails.root.join("storage").to_s), "invocation-locks")
    end

    def invocation_lock_path(invocation_id)
      return nil unless invocation_id.is_a?(String) && /\A[a-zA-Z0-9_-]+\z/.match?(invocation_id)

      File.join(invocation_lock_dir, "#{invocation_id}.lock")
    end

    def acquire_invocation_lock(invocation_id)
      path = invocation_lock_path(invocation_id)
      return nil unless path

      FileUtils.mkdir_p(invocation_lock_dir)
      file = File.open(path, File::CREAT | File::RDWR, 0o600)
      if file.flock(File::LOCK_EX | File::LOCK_NB) == 0
        file
      else
        file.close
        nil
      end
    rescue SystemCallError => error
      Rails.logger&.warn("[InvocationBridge] failed to acquire lock for invocation=#{invocation_id}: #{error.class}: #{error.message}")
      nil
    end

    def release_invocation_lock(lock_file, unlink: true)
      return unless lock_file

      path = lock_file.path
      begin
        File.unlink(path) if unlink && path
      rescue Errno::ENOENT
        nil
      ensure
        begin
          lock_file.flock(File::LOCK_UN) unless lock_file.closed?
        rescue IOError, SystemCallError
          nil
        end
        lock_file.close unless lock_file.closed?
      end
    end

    def reconcile_orphaned_invocations!(broker_id: nil)
      return 0 unless ActiveRecord::Base.connection.data_source_exists?("session_invocations") &&
        ActiveRecord::Base.connection.data_source_exists?("hosted_placements")

      scope = SessionInvocation.where(status: SessionInvocation::ACTIVE_STATUSES)
      scope = scope.where(broker_id: broker_id) if broker_id.present?
      reconciled = 0

      scope.find_each do |inv|
        next if active?(inv.invocation_id)

        lock_file = acquire_invocation_lock(inv.invocation_id)
        next unless lock_file

        begin
          inv.reload
          next unless SessionInvocation::ACTIVE_STATUSES.include?(inv.status)

          placement = HostedPlacement.find_by(
            owner: inv.owner,
            broker_id: inv.broker_id,
            session_id: inv.session_id
          )
          if placement.nil? || placement.ended? || placement.archived?
            inv.cancel!
            reconciled += 1
            next
          end

          record_failure!(
            placement: placement,
            invocation: inv,
            reason: "Dispatcher restarted while invocation was in progress",
            exit_status: nil,
            last_recorded_state: "running"
          )
          reconciled += 1
        rescue SessionInvocation::Conflict
          nil
        ensure
          release_invocation_lock(lock_file, unlink: true)
        end
      end

      reconciled
    end

    def peer_active_invocations?(broker_id: nil)
      return false unless ActiveRecord::Base.connection.data_source_exists?("session_invocations")

      scope = SessionInvocation.where(status: SessionInvocation::ACTIVE_STATUSES)
      scope = scope.where(broker_id: broker_id) if broker_id.present?
      scope.pluck(:invocation_id).any? { |id| !active?(id) }
    end

    def watch_deferred_invocations!(broker_id: nil, poll_interval: 5.0)
      return nil unless peer_active_invocations?(broker_id: broker_id)

      Thread.new do
        Thread.current.report_on_exception = false
        loop do
          sleep(poll_interval)
          reconciled = with_db_connection { reconcile_orphaned_invocations!(broker_id: broker_id) }
          if reconciled.positive?
            Rails.logger&.info("[InvocationBridge] deferred reconciliation cleared #{reconciled} orphaned invocation(s)")
          end
          remaining = with_db_connection { peer_active_invocations?(broker_id: broker_id) }
          break unless remaining
        end
      rescue => error
        Rails.logger&.warn("[InvocationBridge] deferred reconciliation watcher stopped: #{error.class}: #{error.message}")
      ensure
        ActiveRecord::Base.connection_handler.clear_active_connections!
      end
    end

    def wait_all(timeout: 5.0)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      loop do
        threads = @mutex.synchronize { @active.values.map { |e| e[:mutex].synchronize { e[:thread] } }.compact }
        return true if threads.empty?

        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        return false if remaining <= 0

        threads.first.join([remaining, 0.1].min)
      end
    end

    private

    def run_invocation(placement:, invocation:, bridge_cmd:, adapter_bin:, configuration:, entry:, previous_model_id: nil)
      return if cancelled?(entry)

      last_recorded_state = "running"
      subsequent_turn = placement.harness_id.present? &&
        SessionInvocation.where(session_id: placement.session_id, harness_id: placement.harness_id)
          .where.not(id: invocation.id).exists?

      emitted_starting = false
      unless subsequent_turn
        resuming = invocation.resumed_from.present?
        with_db_connection do
          SessionEvent.append!(
            placement: placement,
            event_type: "state_change",
            invocation_id: invocation.invocation_id,
            payload: {
              "state" => "starting",
              "phase" => resuming ? "waking_harness" : "starting_harness",
              "message" => resuming ? "Waking #{placement.harness} harness…" : "Starting #{placement.harness} harness…"
            }
          )
        end
        emitted_starting = true
      end

      pane_token = nil
      if configuration&.pane_configured? && placement.harness_id.present?
        pane_token = wait_for_pane_token(
          placement: placement,
          invocation: invocation,
          configuration: configuration,
          entry: entry,
          emitted_starting: emitted_starting
        )
        return if cancelled?(entry)
      end

      env = {
        "AP_HARNESS" => placement.harness.to_s,
        "AP_HARNESS_ID" => placement.harness_id.to_s,
        "AP_INTERFACE" => placement.interface.to_s,
        "AP_SESSION_ID" => placement.session_id.to_s,
        "AP_INVOCATION_ID" => invocation.invocation_id.to_s,
        "AP_MODEL" => invocation.model.to_s,
        "AP_SESSION_MODEL" => (previous_model_id.presence || placement.model_id).to_s,
        "AP_THINKING_LEVEL" => invocation.thinking_level.to_s,
        "AP_REPOSITORY" => placement.repository.to_s
      }
      env["AP_PANE_TOKEN"] = pane_token.to_s if pane_token
      env["AP_PANE_URL"] = configuration.pane_url.to_s if configuration&.pane_url
      env["AP_PANE_SOCKET"] = configuration.pane_socket.to_s if configuration&.pane_socket
      env["AP_PANE_DRAIN"] = "1" if subsequent_turn

      effective_prompt = expand_invoked_skills(placement: placement, prompt: invocation.prompt)
      effective_prompt = preserve_superseded_rapid_steer_prompts(placement: placement, invocation: invocation, prompt: effective_prompt)
      stdin_json = JSON.generate(
        prompt: effective_prompt,
        attachments: invocation.attachments,
        harness: placement.harness,
        model: invocation.model,
        thinking_level: invocation.thinking_level,
        session_id: placement.session_id,
        invocation_id: invocation.invocation_id
      )

      harness_in_r, harness_in_w = IO.pipe
      pipe_r, pipe_w = IO.pipe
      adapter_out_r, adapter_out_w = IO.pipe
      err_r, err_w = IO.pipe

      harness_pid = Process.spawn(env, bridge_cmd, in: harness_in_r, out: pipe_w, err: err_w, pgroup: true)
      adapter_pid = Process.spawn("node", adapter_bin, "--harness", placement.harness, in: pipe_r, out: adapter_out_w, err: err_w, pgroup: true)

      cancelled_during_spawn = entry[:mutex].synchronize do
        entry[:pids] = [harness_pid, adapter_pid]
        entry[:cancelled]
      end

      close_quietly(harness_in_r, pipe_r, pipe_w, adapter_out_w, err_w)

      if cancelled_during_spawn
        signal_pids([harness_pid, adapter_pid], "TERM")
      end

      stderr_buf = +""
      stderr_thread = Thread.new do
        Thread.current.report_on_exception = false
        while (chunk = err_r.read(1024))
          if stderr_buf.bytesize < MAX_STDERR_BYTES
            stderr_buf << chunk.byteslice(0, MAX_STDERR_BYTES - stderr_buf.bytesize)
          end
        end
      rescue IOError, Errno::EBADF
        nil
      end

      begin
        harness_in_w.write("#{stdin_json}\n")
      rescue Errno::EPIPE, IOError
        nil
      ensure
        close_quietly(harness_in_w)
      end

      unless cancelled?(entry)
        model_label = invocation.model.presence || placement.model_id.presence || placement.harness
        with_db_connection do
          SessionEvent.append!(
            placement: placement,
            event_type: "state_change",
            invocation_id: invocation.invocation_id,
            payload: {
              "state" => "running",
              "phase" => "harness_ready",
              "message" => "Waiting for #{model_label}…"
            }
          )
        end
      end

      accumulated_text = +""
      accumulated_tool_calls = []
      accumulated_tool_results = []
      accumulated_blocks = []
      saw_completion = false

      adapter_out_r.each_line do |raw_line|
        break if cancelled?(entry)

        line = raw_line.strip
        next if line.empty?

        event = parse_json_line(line)
        if event.nil?
          with_db_connection do
            SessionEvent.append!(
              placement: placement,
              event_type: "error",
              invocation_id: invocation.invocation_id,
              payload: {"message" => "Invalid JSONL from adapter"}
            )
          end
          next
        end

        event_type = event["type"]
        next unless event_type.is_a?(String) && SessionEvent::EVENT_TYPES.include?(event_type)

        payload = event.except("type")

        case event_type
        when *STREAMED_EVENT_TYPES
          if event_type == "error" && payload["message"].is_a?(String)
            payload = payload.merge("message" => ErrorPresenter.sanitize(payload["message"]))
          end
          case event_type
          when "text_delta"
            if payload["text"].is_a?(String) && !payload["text"].empty?
              accumulated_text << payload["text"]
              if accumulated_blocks.last && accumulated_blocks.last["type"] == "text"
                accumulated_blocks.last["text"] << payload["text"]
              else
                accumulated_blocks << {"type" => "text", "text" => payload["text"].dup}
              end
            end
          when "thinking_delta"
            if payload["text"].is_a?(String) && !payload["text"].empty?
              if accumulated_blocks.last && accumulated_blocks.last["type"] == "thinking"
                accumulated_blocks.last["text"] << payload["text"]
              else
                accumulated_blocks << {"type" => "thinking", "text" => payload["text"].dup}
              end
            end
          when "tool_call"
            accumulated_tool_calls << payload
            accumulated_blocks << {
              "type" => "tool_call",
              "call_id" => payload["call_id"],
              "tool" => payload["tool"],
              "toolkit" => payload["toolkit"],
              "args" => payload["args"]
            }.compact
          when "tool_result"
            accumulated_tool_results << payload
            accumulated_blocks << {
              "type" => "tool_result",
              "call_id" => payload["call_id"],
              "tool" => payload["tool"],
              "toolkit" => payload["toolkit"],
              "output" => payload["output"],
              "is_error" => payload["is_error"]
            }.compact
          when "error"
            accumulated_blocks << {
              "type" => "error",
              "message" => payload["message"]
            }.compact
          end
          with_db_connection do
            SessionEvent.append!(
              placement: placement,
              event_type: event_type,
              invocation_id: invocation.invocation_id,
              payload: payload
            )
          end
        when "state_change"
          state = payload["state"]
          with_db_connection do
            if SessionState::ALLOWED_STATES.include?(state) && state != last_recorded_state
              SessionState.record!(
                owner: placement.owner,
                broker_id: placement.broker_id,
                session_id: placement.session_id,
                state: state,
                invocation_id: invocation.invocation_id,
                reason: payload["reason"]
              )
              last_recorded_state = state
            end
            SessionEvent.append!(
              placement: placement,
              event_type: "state_change",
              invocation_id: invocation.invocation_id,
              payload: payload
            )
          end
        when "invocation_complete"
          saw_completion = true
          with_db_connection do
            if payload["usage"].is_a?(Hash)
              deltas = extract_usage_deltas(payload["usage"])
              if deltas.values.any?(&:positive?)
                SessionUsage.record_delta!(
                  owner: placement.owner,
                  broker_id: placement.broker_id,
                  session_id: placement.session_id,
                  deltas: deltas
                )
              end
            end

            TranscriptEntry.append!(
              owner: placement.owner,
              broker_id: placement.broker_id,
              session_id: placement.session_id,
              kind: "assistant_message",
              payload: {
                "invocation_id" => invocation.invocation_id,
                "role" => "assistant",
                "text" => accumulated_text,
                "tool_calls" => accumulated_tool_calls,
                "tool_results" => accumulated_tool_results,
                "blocks" => accumulated_blocks,
                "usage" => (payload["usage"].is_a?(Hash) && payload["usage"].any? ? payload["usage"] : nil),
                "model" => invocation.model,
                "harness" => placement.harness
              }.compact
            )

            SessionTranscript.append!(
              placement: placement,
              role: "assistant",
              content: accumulated_text,
              invocation_id: invocation.invocation_id,
              harness: placement.harness
            )

            if last_recorded_state != "finished"
              SessionState.record!(
                owner: placement.owner,
                broker_id: placement.broker_id,
                session_id: placement.session_id,
                state: "finished",
                invocation_id: invocation.invocation_id
              )
              last_recorded_state = "finished"
            end

            SessionEvent.append!(
              placement: placement,
              event_type: "invocation_complete",
              invocation_id: invocation.invocation_id,
              payload: payload
            )
          end
        end
      end

      close_quietly(adapter_out_r)
      harness_status = wait_pid(harness_pid)
      adapter_status = wait_pid(adapter_pid)
      stderr_thread&.join(1.0)
      close_quietly(err_r)

      return if cancelled?(entry)

      unless saw_completion
        reason = failure_reason(harness_status, adapter_status, stderr_buf)
        record_failure!(
          placement: placement,
          invocation: invocation,
          reason: reason,
          exit_status: harness_status&.exitstatus,
          last_recorded_state: last_recorded_state,
          configuration: configuration
        )
      end
    rescue => error
      return if cancelled?(entry)

      record_failure!(
        placement: placement,
        invocation: invocation,
        reason: ErrorPresenter.present(error),
        exit_status: nil,
        last_recorded_state: last_recorded_state,
        configuration: configuration
      )
    ensure
      close_quietly(harness_in_r, harness_in_w, pipe_r, pipe_w, adapter_out_r, adapter_out_w, err_r, err_w)
      wait_pid(harness_pid) if harness_pid
      wait_pid(adapter_pid) if adapter_pid
      stderr_thread&.join(0.5)
    end

    def wait_for_pane_token(placement:, invocation:, configuration:, entry:, emitted_starting: false)
      broker = BrokerClient.new(configuration)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + pane_ready_timeout_seconds

      loop do
        return nil if cancelled?(entry)

        begin
          token = broker.pane_token(placement.harness_id)
          if placement.status == "starting"
            with_db_connection do
              HostedPlacement.where(id: placement.id, status: "starting")
                .update_all(status: "running", updated_at: Time.current)
              placement.reload
            end
          end
          return token
        rescue HostedPlacement::Conflict => error
          if HostedPlacement::TERMINAL_STATUSES.include?(error.status)
            with_db_connection do
              HostedPlacement.where(id: placement.id, ended_at: nil)
                .update_all(status: error.status, updated_at: Time.current)
              placement.reload
            end
          end
          raise unless error.status == "starting"

          unless emitted_starting
            emitted_starting = true
            resuming = invocation.resumed_from.present?
            with_db_connection do
              SessionEvent.append!(
                placement: placement,
                event_type: "state_change",
                invocation_id: invocation.invocation_id,
                payload: {
                  "state" => "starting",
                  "phase" => resuming ? "waking_harness" : "starting_harness",
                  "message" => resuming ? "Waking harness…" : "Starting harness…"
                }
              )
            end
          end

          remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          if remaining <= 0
            raise HostedPlacement::Conflict.new(
              "Timed out waiting for harness #{placement.harness_id} to start",
              status: "starting"
            )
          end

          sleep([pane_ready_poll_interval_seconds, remaining].min)
        rescue BrokerClient::Unconfirmed => error
          raise unless error.retryable

          remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          raise if remaining <= 0

          sleep([pane_ready_poll_interval_seconds, remaining].min)
        end
      end
    end

    SKILL_MENTION_RE = /(?:^|[\s(\[])\$([a-zA-Z0-9][a-zA-Z0-9._-]{0,127})(?=$|[\s.,;:!?)\]])/
    MAX_EXPANDED_SKILLS_BYTES = 256 * 1024

    def expand_invoked_skills(placement:, prompt:)
      return prompt unless prompt.is_a?(String) && prompt.include?("$")

      scannable = prompt.gsub(/```[\s\S]*?```/, " ").gsub(/`[^`\n]+`/, " ")
      mentioned = scannable.scan(SKILL_MENTION_RE).flatten.uniq
      return prompt if mentioned.empty?

      skills_content = with_db_connection do
        entry = TranscriptEntry.where(
          owner: placement.owner,
          broker_id: placement.broker_id,
          session_id: placement.session_id,
          kind: "system_context"
        ).order(:id).last
        entry&.decrypted_payload&.dig("context", "skills_content")
      end
      return prompt unless skills_content.is_a?(Hash) && skills_content.any?

      by_lower = {}
      skills_content.each { |k, v| by_lower[k.to_s.downcase] = [k.to_s, v.to_s] if v.is_a?(String) && !v.empty? }

      blocks = []
      total_bytes = 0
      seen = {}
      mentioned.each do |raw_name|
        matched = by_lower[raw_name.downcase]
        next unless matched

        canonical_name, body = matched
        next if seen[canonical_name]
        seen[canonical_name] = true

        block = <<~SKILL.chomp
          <invoked_skill name="#{canonical_name}">
          The user explicitly invoked the `$#{canonical_name}` skill. Follow these skill instructions for this turn:

          #{body}
          </invoked_skill>
        SKILL
        break if total_bytes + block.bytesize > MAX_EXPANDED_SKILLS_BYTES

        blocks << block
        total_bytes += block.bytesize
      end

      return prompt if blocks.empty?

      "#{prompt}\n\n#{blocks.join("\n\n")}"
    rescue StandardError => error
      Rails.logger&.warn("[InvocationBridge] failed to expand invoked skills: #{error.class}: #{error.message}")
      prompt
    end

    def record_failure!(placement:, invocation:, reason:, exit_status:, last_recorded_state:, configuration: nil)
      safe_reason = ErrorPresenter.sanitize(reason)
      with_db_connection do
        if last_recorded_state != "failed"
          SessionState.record!(
            owner: placement.owner,
            broker_id: placement.broker_id,
            session_id: placement.session_id,
            state: "failed",
            invocation_id: invocation.invocation_id,
            reason: safe_reason
          )
        end

        SessionEvent.append!(
          placement: placement,
          event_type: "error",
          invocation_id: invocation.invocation_id,
          payload: {"message" => safe_reason, "exit_status" => exit_status}.compact
        )

        SessionTranscript.append!(
          placement: placement,
          role: "event",
          content: "Invocation #{invocation.invocation_id} failed: #{safe_reason}",
          invocation_id: invocation.invocation_id,
          harness: placement.harness
        )

        if last_recorded_state != "failed"
          SessionEvent.append!(
            placement: placement,
            event_type: "state_change",
            invocation_id: invocation.invocation_id,
            payload: {"state" => "failed", "reason" => safe_reason}
          )
        end

        auto_suspend_failed_first_invocation!(placement: placement, configuration: configuration)
      end
    end

    def auto_suspend_failed_first_invocation!(placement:, configuration:)
      return unless configuration

      placement.reload
      return if placement.ended? || placement.archived? || placement.harness_suspended?
      return if placement.attached_clients_count.to_i > 0

      invocations_on_harness = SessionInvocation.where(
        session_id: placement.session_id,
        harness_id: placement.harness_id
      ).count
      return if invocations_on_harness > 1

      SessionLifecycleService.suspend_harness!(
        placement: placement,
        broker: BrokerClient.new(configuration),
        reason: "first_invocation_failed",
        require_broker_confirmation: false
      )
    rescue StandardError => error
      Rails.logger&.warn("[InvocationBridge] auto-suspend after first invocation failure skipped: #{error.class}: #{error.message}")
      nil
    end

    def failure_reason(harness_status, adapter_status, stderr_buf)
      base =
        if harness_status && !harness_status.success?
          if harness_status.exitstatus
            "Harness exited with status #{harness_status.exitstatus}"
          else
            "Harness terminated by signal #{harness_status.termsig}"
          end
        elsif adapter_status && !adapter_status.success?
          "Adapter exited with status #{adapter_status.exitstatus || adapter_status.termsig}"
        else
          "Harness exited without invocation_complete"
        end

      snippet = stderr_buf.to_s.strip
      snippet.empty? ? base : "#{base}: #{snippet.lines.first.to_s.strip}"
    end

    def extract_usage_deltas(usage)
      {
        "input_tokens" => non_negative_int(usage["input_tokens"]),
        "output_tokens" => non_negative_int(usage["output_tokens"]),
        "cache_read_tokens" => non_negative_int(usage["cache_read_tokens"] || usage["cached_input_tokens"]),
        "cost_usd_micros" => non_negative_int(usage["cost_usd_micros"])
      }
    end

    def non_negative_int(value)
      return 0 unless value.is_a?(Integer) || value.is_a?(Float)

      int = value.to_i
      int.positive? ? int : 0
    end

    def parse_json_line(line)
      parsed = JSON.parse(line)
      parsed.is_a?(Hash) ? parsed : nil
    rescue JSON::ParserError
      nil
    end

    def cancelled?(entry)
      entry[:mutex].synchronize { entry[:cancelled] }
    end

    def signal_pids(pids, signal)
      pids.each do |pid|
        next unless pid

        begin
          Process.kill(signal, -pid)
        rescue Errno::ESRCH, Errno::EPERM
          begin
            Process.kill(signal, pid)
          rescue Errno::ESRCH, Errno::EPERM
            nil
          end
        end
      end
    end

    def wait_pid(pid)
      return nil unless pid

      _, status = Process.wait2(pid)
      status
    rescue Errno::ECHILD
      nil
    end

    def close_quietly(*ios)
      ios.each do |io|
        io.close if io && !io.closed?
      rescue IOError, Errno::EBADF
        nil
      end
    end

    def preserve_superseded_rapid_steer_prompts(placement:, invocation:, prompt:)
      recent = SessionInvocation.where(
        owner: placement.owner,
        broker_id: placement.broker_id,
        session_id: placement.session_id
      ).where("id < ?", invocation.id).order(id: :desc).limit(5).to_a
      return prompt if recent.empty?

      superseded = []
      anchor_time = invocation.created_at || Time.current
      recent.each do |prev|
        break unless prev.status == "cancelled"
        break if prev.updated_at.nil? || (anchor_time - prev.updated_at) > RAPID_STEER_WINDOW_SECONDS

        produced_output = SessionEvent.where(
          owner: placement.owner,
          broker_id: placement.broker_id,
          session_id: placement.session_id,
          invocation_id: prev.invocation_id,
          event_type: MODEL_OUTPUT_EVENT_TYPES
        ).exists?
        break if produced_output

        text = prev.prompt.to_s.strip
        superseded << text unless text.empty?
        anchor_time = prev.created_at || prev.updated_at
      end
      return prompt if superseded.empty?

      prefix = superseded.reverse.map do |text|
        "[Earlier follow-up message from user (superseded while busy)]:\n#{text}"
      end.join("\n\n")
      "#{prefix}\n\n#{prompt}"
    rescue => error
      Rails.logger&.warn("[InvocationBridge] rapid-steer prompt preservation failed for invocation=#{invocation.invocation_id}: #{error.class}: #{error.message}")
      prompt
    end

    def with_db_connection(&block)
      ActiveRecord::Base.connection_pool.with_connection(&block)
    end
  end
end
