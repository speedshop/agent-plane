# frozen_string_literal: true

module RuboCop
  module Cop
    module AgentPlane
      class NoHardcodedSecretFallback < Base
        MSG_DEFAULT_SECRET = "Hardcoded DEFAULT_SECRET constant is forbidden (fail closed when secret env var is unset)."
        MSG_ENV_FETCH = "ENV.fetch fallback string for %<key>s is forbidden (fail closed)."
        SECRET_ENV_KEY = /\A[A-Z0-9_]+(?:SECRET|TOKEN|KEY)\z/

        def_node_matcher :default_secret_assignment?, <<~PATTERN
          (casgn nil? :DEFAULT_SECRET {str dstr})
        PATTERN

        def_node_matcher :env_fetch_with_fallback?, <<~PATTERN
          (send (const {nil? cbase} :ENV) :fetch (str $_) (str $_) ...)
        PATTERN

        def on_casgn(node)
          add_offense(node, message: MSG_DEFAULT_SECRET) if default_secret_assignment?(node)
        end

        def on_send(node)
          env_fetch_with_fallback?(node) do |key, fallback|
            next unless key.match?(SECRET_ENV_KEY) && !fallback.empty?

            add_offense(node, message: format(MSG_ENV_FETCH, key: key))
          end
        end
      end
    end
  end
end
