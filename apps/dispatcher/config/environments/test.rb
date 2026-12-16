require "prosopite/middleware/rack"

Rails.application.configure do
  config.action_dispatch.show_exceptions = :rescuable
  config.middleware.insert_before ActionDispatch::ShowExceptions, Prosopite::Middleware::Rack
end
