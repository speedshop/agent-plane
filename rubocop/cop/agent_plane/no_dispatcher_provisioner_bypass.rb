# frozen_string_literal: true

module RuboCop
  module Cop
    module AgentPlane
      class NoDispatcherProvisionerBypass < Base
        MSG = "Direct Dispatcher -> Provisioner HTTP calls via DISPATCHER_PROVISIONER_URL are forbidden (mediate through Broker)."

        def on_str(node)
          add_offense(node) if node.value == "DISPATCHER_PROVISIONER_URL"
        end
      end
    end
  end
end
