# frozen_string_literal: true

module DefaultComputeSurface
  def self.host_os
    case RbConfig::CONFIG["host_os"]
    when /darwin/i then "darwin"
    when /linux/i then "linux"
    else RbConfig::CONFIG["host_os"].to_s.downcase
    end
  end

  def self.host_arch
    case RbConfig::CONFIG["host_cpu"]
    when /arm64|aarch64/i then "arm64"
    when /x86_64|amd64/i then "amd64"
    else RbConfig::CONFIG["host_cpu"].to_s.downcase
    end
  end

  def self.description(nomad:)
    {
      "id" => nomad ? "nomad-sandboxes" : "local-smolvm",
      "kind" => nomad ? "nomad" : "local",
      "runtimes" => nomad ? %w[smolvm docker] : %w[smolvm],
      "os" => nomad ? "linux" : host_os,
      "arch" => host_arch,
      "tier" => "owned",
      "workloads" => %w[sandbox harness],
      "features" => [],
      "optional_operations" => %w[prepare_image suspend wake snapshot place_harness egress_policy preview_tunnel],
      "metadata" => nomad ? {"namespace" => "sandboxes"} : {}
    }
  end
end
