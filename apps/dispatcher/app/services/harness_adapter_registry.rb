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
    :sandbox_optional,
    :default_model_path
  )

  def self.adapters
    @adapters ||= ApCatalogClient.harnesses.each_with_object({}) do |desc, acc|
      name = desc.fetch("harness")
      acc[name] = Adapter.new(
        harness: name,
        display_name: desc.fetch("display_name"),
        interfaces: desc.fetch("supported_interfaces"),
        adapter_protocol: desc.fetch("adapter_protocol"),
        guest_entrypoint: desc.fetch("guest_entrypoint"),
        runs_outside_sandbox: desc.fetch("runs_outside_sandbox"),
        sandbox_optional: desc.fetch("sandbox_optional"),
        default_model_path: desc.fetch("default_model_path")
      )
    end.freeze
  end

  def self.interfaces
    @interfaces ||= adapters.transform_values(&:interfaces).freeze
  end

  def self.supported_harnesses
    @supported_harnesses ||= adapters.keys.freeze
  end

  def self.const_missing(name)
    case name
    when :ADAPTERS then const_set(:ADAPTERS, adapters)
    when :INTERFACES then const_set(:INTERFACES, interfaces)
    when :SUPPORTED_HARNESSES then const_set(:SUPPORTED_HARNESSES, supported_harnesses)
    else super
    end
  end

  def self.all
    adapters.values
  end

  def self.fetch(harness)
    return nil unless harness.is_a?(String)

    adapters[harness]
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
      "Harness #{harness.inspect} is not supported; registered adapters: #{supported_harnesses.join(", ")}",
      code: "unsupported_harness"
    )
  end
end
