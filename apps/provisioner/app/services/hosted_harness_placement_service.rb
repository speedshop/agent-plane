# frozen_string_literal: true

require "securerandom"

class HostedHarnessPlacementService
  class PlacementError < StandardError; end
  class UnsupportedHarnessError < PlacementError; end

  ADAPTERS = {
    "pi" => {
      "harness" => "pi",
      "interfaces" => %w[tui rpc].freeze,
      "entrypoint" => "/app/launch.mjs",
      "runs_outside_sandbox" => true
    }.freeze,
    "claude" => {
      "harness" => "claude",
      "interfaces" => %w[tui stream-json].freeze,
      "entrypoint" => "/app/launch.mjs",
      "runs_outside_sandbox" => true
    }.freeze,
    "codex" => {
      "harness" => "codex",
      "interfaces" => %w[tui rpc stream-json].freeze,
      "entrypoint" => "/app/launch.mjs",
      "runs_outside_sandbox" => true
    }.freeze,
    "agy" => {
      "harness" => "agy",
      "interfaces" => %w[tui rpc stream-json].freeze,
      "entrypoint" => "/app/launch.mjs",
      "runs_outside_sandbox" => true
    }.freeze
  }.freeze

  def initialize(registry: ComputeSurfaceRegistry.default)
    @placement_service = SurfacePlacementService.new(registry: registry)
  end

  def place!(
    harness:,
    interface:,
    session_id:,
    model_id:,
    model_url:,
    harness_id: nil,
    mcp_url: nil,
    mcp_servers: [],
    sandbox_id: nil,
    sandbox_endpoint: nil,
    required_surfaces: [],
    preferred_surfaces: [],
    features: [],
    resources: {},
    os: nil,
    arch: nil,
    &placer
  )
    adapter = ADAPTERS[harness.to_s]
    raise UnsupportedHarnessError, "Unsupported harness: #{harness.inspect}" unless adapter
    unless adapter["interfaces"].include?(interface.to_s)
      raise UnsupportedHarnessError, "Unsupported interface #{interface.inspect} for harness #{harness}"
    end
    raise PlacementError, "session_id is required" if session_id.to_s.strip.empty?
    raise PlacementError, "model_id is required" if model_id.to_s.strip.empty?
    raise PlacementError, "model_url is required" if model_url.to_s.strip.empty?

    placement = @placement_service.place!(
      workload: "harness",
      resources: resources,
      features: features,
      os: os,
      arch: arch,
      required_surfaces: required_surfaces,
      preferred_surfaces: preferred_surfaces,
      &placer
    )
    surface = placement[:surface]

    endpoints = {"model" => model_url.to_s}
    if mcp_url.present?
      endpoints["mcp"] = mcp_url.to_s
      servers = Array(mcp_servers).map(&:to_s).reject(&:empty?)
      endpoints["mcp_servers"] = servers if servers.any?
    end

    sandbox_attached = sandbox_id.present? || sandbox_endpoint.present?
    if sandbox_attached
      endpoints["sandbox"] = sandbox_endpoint.presence || "sandbox://#{sandbox_id}"
    end

    {
      "harness_id" => harness_id.presence || SecureRandom.hex(16),
      "session_id" => session_id.to_s,
      "harness" => adapter["harness"],
      "interface" => interface.to_s,
      "model_id" => model_id.to_s,
      "adapter_entrypoint" => adapter["entrypoint"],
      "runs_outside_sandbox" => true,
      "sandbox_required" => false,
      "sandbox_attached" => sandbox_attached,
      "sandbox_id" => sandbox_id.presence,
      "endpoints" => endpoints,
      "compute_surface" => surface.id,
      "surface_kind" => surface.kind,
      "surface_tier" => surface.tier,
      "tried_surfaces" => placement[:tried]
    }
  end
end
