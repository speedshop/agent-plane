require "prosopite/middleware/rack"

Rails.application.configure do
  config.enable_reloading = false
  config.eager_load = false
  config.consider_all_requests_local = false
  config.action_dispatch.show_exceptions = :none
  config.middleware.insert_before ActionDispatch::ShowExceptions, Prosopite::Middleware::Rack
end
