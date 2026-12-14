require_relative "boot"

require "rails"
require "active_record/railtie"
require "action_controller/railtie"
require "rails/test_unit/railtie"

module Provisioner
  class Application < Rails::Application
    config.load_defaults 8.1
    config.api_only = true
    config.eager_load = Rails.env.production?
    config.consider_all_requests_local = false
    config.active_record.dump_schema_after_migration = false
    config.action_controller.wrap_parameters_by_default = false
    config.filter_parameters += %i[authorization lease command response_body input data]
    config.log_level = :warn
    config.logger = ActiveSupport::Logger.new($stdout) if Rails.env.production?
  end
end
