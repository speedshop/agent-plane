require_relative "config/environment"
if ENV.key?("BROKER_CATALOG_PATH")
  settings = BrokerSettings.current
  SurfacePlacementAuthorizer.validate_catalog!(settings, settings.catalog)
end
run Rails.application
