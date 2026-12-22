require_relative "boot"

require "rails"
require "active_record/railtie"
require "action_controller/railtie"
require "rails/test_unit/railtie"

Bundler.require(*Rails.groups)

module Broker
  class Application < Rails::Application
    config.load_defaults 8.1
    config.api_only = true
    config.log_level = :info
    config.action_controller.wrap_parameters_by_default = false
    config.active_record.dump_schema_after_migration = false
    config.active_record.maintain_test_schema = false
    config.filter_parameters += %i[authorization launch lease pulse command pane_token model_token sealed proof ticket input messages tools system secret token]

    shared_lib = [
      File.expand_path("../../../lib/agent_plane_shared", __dir__),
      File.expand_path("../lib/agent_plane_shared", __dir__)
    ].find { |path| Dir.exist?(path) }
    if shared_lib
      $LOAD_PATH.unshift(shared_lib) unless $LOAD_PATH.include?(shared_lib)
      config.autoload_paths << shared_lib
      config.eager_load_paths << shared_lib
      require "http_client"
    end
  end
end
