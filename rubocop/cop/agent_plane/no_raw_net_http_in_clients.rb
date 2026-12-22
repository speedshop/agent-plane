# frozen_string_literal: true

module RuboCop
  module Cop
    module AgentPlane
      class NoRawNetHttpInClients < Base
        MSG = "Direct Net::HTTP and raw HTTPX calls are forbidden in *_client.rb services (use AgentPlaneShared::HttpClient)."

        def_node_matcher :raw_net_http?, <<~PATTERN
          {
            (send (const (const {nil? cbase} :Net) :HTTP) ...)
            (send (const (const (const {nil? cbase} :Net) :HTTP) _) ...)
          }
        PATTERN

        def_node_matcher :raw_httpx?, <<~PATTERN
          (send (const {nil? cbase} :HTTPX) ...)
        PATTERN

        def on_send(node)
          return unless raw_net_http?(node) || raw_httpx?(node)

          add_offense(node)
        end
      end
    end
  end
end
