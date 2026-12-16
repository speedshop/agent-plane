ENV["RAILS_ENV"] ||= "test"
ENV["BROKER_SANDBOX_CAPABILITY_SECRET"] ||= "test-broker-sandbox-capability-secret"
require_relative "../config/environment"
require "rails/test_help"
require "httpx"
require "isolator"
require "prosopite"

Isolator.config.raise_exceptions = true
Isolator.config.send_notifications = false
unless Isolator.adapters.key?("httpx")
  Isolator.isolate :httpx,
    target: HTTPX::Session,
    method_name: :request,
    exception_class: Isolator::HTTPError,
    details_message: ->(_obj, args) { "#{args[0]} #{args[1]}" }
end

Prosopite.raise = true
Prosopite.rails_logger = false
Prosopite.stderr_logger = true

class ActiveSupport::TestCase
  setup do
    Isolator.transactions_threshold = use_transactional_tests ? 2 : 1
  end
end
