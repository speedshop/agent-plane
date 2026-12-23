# frozen_string_literal: true

require "json"

module HarnessProfile
  ROOT = File.expand_path("../../harnesses", __dir__)
  RESOURCES = JSON.parse(File.read(File.join(ROOT, "profile.json"))).freeze
  ADAPTERS = Dir.glob(File.join(ROOT, "*", "adapter.json")).to_h do |path|
    manifest = JSON.parse(File.read(path))
    name = File.basename(File.dirname(path))
    raise "Invalid harness adapter #{name}" unless manifest.fetch("harness") == name &&
      manifest.fetch("runs_outside_sandbox") && manifest.fetch("local_execution_disabled")
    [name, manifest.freeze]
  end.freeze
  INTERFACES = ADAPTERS.transform_values { |entry| entry.fetch("supported_interfaces").freeze }.freeze
  CPUS = RESOURCES.fetch("cpus")
  MEMORY_MIB = RESOURCES.fetch("memory_mib")
end
