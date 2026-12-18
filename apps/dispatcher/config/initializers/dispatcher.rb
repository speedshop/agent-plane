require_relative "../../lib/dispatcher_configuration"

ActionDispatch::Request.parameter_parsers = {}
Rails.application.config.x.dispatcher = DispatcherConfiguration.new(ENV) unless Rails.env.test?

Rails.application.config.after_initialize do
  next if Rails.env.test?
  next unless defined?(Puma::Server)

  config = Rails.application.config.x.dispatcher
  next unless InvocationBridge.enabled?(config)

  reconciled = InvocationBridge.reconcile_orphaned_invocations!(broker_id: config.broker_id)
  Rails.logger&.info("[InvocationBridge] reconciled #{reconciled} orphaned invocation(s) on boot") if reconciled.positive?
rescue => error
  Rails.logger&.warn("[InvocationBridge] orphaned invocation reconciliation skipped: #{error.class}: #{error.message}")
end
