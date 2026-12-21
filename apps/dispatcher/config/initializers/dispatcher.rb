require_relative "../../lib/dispatcher_configuration"

ActionDispatch::Request.parameter_parsers = {}
Rails.application.config.x.dispatcher = DispatcherConfiguration.new(ENV) unless Rails.env.test?

Rails.application.config.after_initialize do
  next if Rails.env.test?
  next unless defined?(Puma::Server)

  config = Rails.application.config.x.dispatcher
  next unless InvocationBridge.enabled?(config)
  next if InvocationBridge.external_worker?

  reconciled = InvocationBridge.reconcile_orphaned_invocations!(broker_id: config.broker_id)
  Rails.logger&.info("[InvocationBridge] reconciled #{reconciled} orphaned invocation(s) on boot") if reconciled.positive?
  InvocationBridge.watch_deferred_invocations!(broker_id: config.broker_id)

  at_exit do
    drain_seconds = ENV.fetch("DISPATCHER_SHUTDOWN_DRAIN_SECONDS", "25").to_f
    if drain_seconds.positive? && InvocationBridge.active_count.positive?
      Rails.logger&.info("[InvocationBridge] draining #{InvocationBridge.active_count} active invocation(s) for up to #{drain_seconds}s before exit")
      drained = InvocationBridge.wait_all(timeout: drain_seconds)
      Rails.logger&.info("[InvocationBridge] drain complete (all_finished=#{drained})")
    end
  end
rescue => error
  Rails.logger&.warn("[InvocationBridge] orphaned invocation reconciliation skipped: #{error.class}: #{error.message}")
end
