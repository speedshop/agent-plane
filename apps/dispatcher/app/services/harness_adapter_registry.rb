# frozen_string_literal: true

class HarnessAdapterRegistry
  class UnsupportedHarness < TemplateCatalog::InvalidModelSelection
    def initialize(message, code: "unsupported_harness")
      super(message, code: code)
    end
  end

  Adapter = Data.define(
    :harness,
    :display_name,
    :interfaces,
    :adapter_protocol,
    :guest_entrypoint,
    :runs_outside_sandbox,
    :sandbox_optional
  )

  ADAPTERS = {
    "pi" => Adapter.new(
      harness: "pi",
      display_name: "Pi",
      interfaces: %w[tui rpc].freeze,
      adapter_protocol: "ap-adapter-v1",
      guest_entrypoint: "/app/launch.mjs",
      runs_outside_sandbox: true,
      sandbox_optional: true
    ),
    "claude" => Adapter.new(
      harness: "claude",
      display_name: "Claude Code",
      interfaces: %w[tui stream-json].freeze,
      adapter_protocol: "ap-adapter-v1",
      guest_entrypoint: "/app/launch.mjs",
      runs_outside_sandbox: true,
      sandbox_optional: true
    ),
    "codex" => Adapter.new(
      harness: "codex",
      display_name: "Codex",
      interfaces: %w[tui rpc stream-json].freeze,
      adapter_protocol: "ap-adapter-v1",
      guest_entrypoint: "/app/launch.mjs",
      runs_outside_sandbox: true,
      sandbox_optional: true
    ),
    "agy" => Adapter.new(
      harness: "agy",
      display_name: "agy",
      interfaces: %w[tui rpc stream-json].freeze,
      adapter_protocol: "ap-adapter-v1",
      guest_entrypoint: "/app/launch.mjs",
      runs_outside_sandbox: true,
      sandbox_optional: true
    )
  }.freeze

  INTERFACES = ADAPTERS.transform_values(&:interfaces).freeze
  SUPPORTED_HARNESSES = ADAPTERS.keys.freeze

  def self.all
    ADAPTERS.values
  end

  def self.fetch(harness)
    return nil unless harness.is_a?(String)

    ADAPTERS[harness]
  end

  def self.supported?(harness)
    !fetch(harness).nil?
  end

  def self.supports_interface?(harness, interface)
    adapter = fetch(harness)
    return false unless adapter && interface.is_a?(String)

    adapter.interfaces.include?(interface)
  end

  def self.require_supported!(harness)
    adapter = fetch(harness)
    return adapter if adapter

    raise UnsupportedHarness.new(
      "Harness #{harness.inspect} is not supported; registered adapters: #{SUPPORTED_HARNESSES.join(", ")}",
      code: "unsupported_harness"
    )
  end
end
