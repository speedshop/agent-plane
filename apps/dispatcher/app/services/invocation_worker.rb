class InvocationWorker
  def self.run
    configuration = Rails.application.config.x.dispatcher
    raise "Missing invocation bridge" unless InvocationBridge.enabled?(configuration) && InvocationBridge.external_worker?

    draining = false
    %w[TERM INT].each { |signal| Signal.trap(signal) { draining = true } }
    broker_id = configuration.broker_id
    reconcile_at = 0
    loop do
      begin
        InvocationBridge.cancel_revoked!
        break if draining && InvocationBridge.active_count.zero?

        unless draining
          now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          if now >= reconcile_at
            InvocationBridge.reconcile_orphaned_invocations!(broker_id: broker_id)
            reconcile_at = now + 5
          end
          SessionInvocation.where(broker_id: broker_id, bridge_pending: true, status: "running").order(:id).each do |invocation|
            break if draining
            InvocationBridge.claim!(invocation, configuration)
          end
        end
      rescue ActiveRecord::StatementInvalid, ActiveRecord::ConnectionTimeoutError => error
        Rails.logger.warn("Invocation polling failed: #{error.class}")
      ensure
        ActiveRecord::Base.connection_handler.clear_active_connections!
      end
      sleep 0.25
    end
  end
end
