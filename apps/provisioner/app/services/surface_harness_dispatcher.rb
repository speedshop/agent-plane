# frozen_string_literal: true

require "digest"
require "json"
require "securerandom"

class SurfaceHarnessDispatcher
  RETRYABLE_REASONS = %w[capacity_exhausted surface_unreachable plugin_transport_error].freeze

  def initialize(configuration:, registry: ComputeSurfaceRegistry.default, control_base_url: nil)
    @configuration = configuration
    @registry = registry
    @runtime = RuntimeClient.new(configuration)
    @control_base_url = control_base_url
  end

  def create(compact_lease, claims:, harness_id:, sealed_operation_credential: nil)
    candidates = resolve_plugin_surfaces_for_create(claims)
    return @runtime.create_harness(compact_lease, harness_id: harness_id) unless candidates

    create_on_plugin_surfaces(
      claims,
      harness_id: harness_id,
      candidates: candidates,
      sealed_operation_credential: sealed_operation_credential
    )
  end

  def show(operation)
    session = RemoteHarnessSession.find_by(harness_id: operation.harness_id)
    return @runtime.show_harness(operation.harness_id) unless session

    status = session.expired? && session.status != "exited" ? "exited" : session.status
    RuntimeClient::Response.new(
      200,
      JSON.generate("harness_id" => operation.harness_id, "status" => status),
      "application/json"
    )
  end

  def suspend(compact_lease, operation:, sealed_operation_credential: nil)
    session = RemoteHarnessSession.find_by(harness_id: operation.harness_id)
    return @runtime.suspend_harness(compact_lease, harness_id: operation.harness_id) unless session

    session.update!(stop_requested: true, status: "suspended")
    if (surface = @registry.find(session.surface_id))&.plugin?
      begin
        ComputeSurfaceAdapter.new(surface).invoke!(
          operation: "terminate",
          params: {"sandbox_id" => operation.harness_id, "harness_id" => operation.harness_id},
          sealed_operation_credential: sealed_operation_credential
        )
      rescue ComputeSurfaceContract::StructuredError => e
        Rails.logger.warn("Remote harness terminate deferred for #{operation.harness_id} on #{surface.id}: #{e.reason_code}")
      end
    end

    RuntimeClient::Response.new(
      200,
      JSON.generate("harness_id" => operation.harness_id, "status" => "suspended"),
      "application/json"
    )
  end

  def selected_surface_id
    @selected_surface_id
  end

  private

  def resolve_plugin_surfaces_for_create(claims)
    aud = claims["aud"].to_s
    direct = @registry.find(aud)
    raise SignedLease::Invalid if direct&.plugin? && !direct.supports_operation?("place_harness")
    return [direct] if direct&.plugin?

    nil
  end

  def create_on_plugin_surfaces(claims, harness_id:, candidates:, sealed_operation_credential: nil)
    last_error = nil
    candidates.each do |surface|
      guest_token = SecureRandom.urlsafe_base64(32)
      control_url = "#{effective_control_base_url}/v1/harnesses/#{harness_id}/guest"
      session = RemoteHarnessSession.create!(
        harness_id: harness_id,
        surface_id: surface.id,
        session_id: claims.fetch("session_id"),
        status: "starting",
        guest_token_sha256: Digest::SHA256.hexdigest(guest_token),
        expires_at: claims["exp"] ? Time.at(claims["exp"]) : (Time.current + 3600)
      )

      adapter = ComputeSurfaceAdapter.new(surface)
      result = adapter.invoke!(
        operation: "place_harness",
        params: {
          "harness_id" => harness_id,
          "session_id" => claims.fetch("session_id"),
          "harness" => claims.fetch("harness"),
          "interface" => claims.fetch("interface"),
          "model_id" => claims.fetch("model_id"),
          "sandbox_id" => claims["sandbox_id"],
          "project" => claims["project"],
          "compartment" => claims["compartment"],
          "resources" => {"cpus" => claims["cpus"], "memory_mib" => claims["memory_mib"]},
          "expires_at" => claims["exp"],
          "guest_bootstrap" => {
            "command" => ["ap-harness-guest", "remote", claims.fetch("harness"), claims.fetch("interface"), claims["exp"].to_s],
            "control_url" => control_url,
            "guest_auth" => guest_token,
            "model_upstream" => ENV["PROVISIONER_REMOTE_MODEL_UPSTREAM"].presence,
            "mcp_upstream" => ENV["PROVISIONER_REMOTE_MCP_UPSTREAM"].presence
          }.compact
        }.compact,
        sealed_operation_credential: sealed_operation_credential,
        forbidden_values: [guest_token]
      )
      @selected_surface_id = surface.id
      reported = %w[starting running].include?(result["status"].to_s) ? result["status"].to_s : "starting"
      session.update!(status: reported) if reported != session.status

      return RuntimeClient::Response.new(
        200,
        JSON.generate("harness_id" => harness_id, "status" => reported),
        "application/json"
      )
    rescue ComputeSurfaceContract::StructuredError => e
      RemoteHarnessSession.where(harness_id: harness_id).delete_all
      last_error = e
      next if RETRYABLE_REASONS.include?(e.reason_code)

      return RuntimeClient::Response.new(e.http_status, JSON.generate("error" => e.reason_code, "detail" => e.to_h), "application/json")
    end

    status = last_error ? last_error.http_status : 503
    body = last_error ? JSON.generate("error" => last_error.reason_code, "detail" => last_error.to_h) : JSON.generate("error" => "no_qualifying_surface")
    RuntimeClient::Response.new(status, body, "application/json")
  end

  def effective_control_base_url
    base = @control_base_url.presence || ENV["PROVISIONER_PUBLIC_URL"].presence || "http://127.0.0.1:4050"
    base.to_s.sub(%r{/+\z}, "")
  end
end
