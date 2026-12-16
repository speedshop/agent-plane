Rails.application.config.after_initialize do
  next unless Rails.env.production?
  next if ENV["BROKER_MODEL_DISCOVERY_PREWARM"] == "0"
  next if defined?(Rails::Console) || File.basename($PROGRAM_NAME).start_with?("rake")

  refresh_interval = [ModelDiscovery::CACHE_TTL_SECONDS - 60, 30].max

  Thread.new do
    loop do
      begin
        settings = BrokerSettings.current
        ModelDiscovery.new(settings).discover(force_refresh: true)
      rescue => e
        Rails.logger&.warn("ModelDiscovery background prewarm failed: #{e.class}: #{e.message}")
      end
      sleep refresh_interval
    end
  end
end
