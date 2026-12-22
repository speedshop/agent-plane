require_relative "boot"

require "rails"
require "active_record/railtie"
require "action_controller/railtie"
require "rails/test_unit/railtie"

module Dispatcher
  class Application < Rails::Application
    config.load_defaults 8.1
    config.api_only = true
    config.eager_load = Rails.env.production?
    config.consider_all_requests_local = false
    config.active_record.dump_schema_after_migration = false
    config.action_controller.wrap_parameters_by_default = false
    config.filter_parameters += %i[authorization launch launch_digest resume_launch pane_token input data stdout stderr payload payload_ciphertext data_uri]
    config.log_level = :warn
    config.logger = ActiveSupport::Logger.new($stdout) if Rails.env.production?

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
