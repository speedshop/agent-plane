# frozen_string_literal: true

module RuboCop
  module Cop
    module AgentPlane
      class NoControlPlaneShellExec < Base
        MSG = "Direct shell execution is forbidden in control-plane services (route untrusted sandbox commands through SandboxIsolationRunner)."
        RESTRICT_ON_SEND = %i[spawn system exec popen2 popen2e popen3 capture2 capture2e capture3].freeze
        SHELL_EXECUTABLES = %w[sh bash /bin/sh /bin/bash].freeze

        def on_xstr(node)
          add_offense(node)
        end

        def on_send(node)
          return unless node.arguments.any? { |arg| arg.str_type? && SHELL_EXECUTABLES.include?(arg.value) }

          add_offense(node)
        end
      end
    end
  end
end
