# frozen_string_literal: true

require "base64"
require "digest"
require "json"
require "net/http"
require "openssl"
require "securerandom"
require "uri"

module ApprovalProviders
  class ExternalWebhookProvider < Base
    def initialize(provider_name: "external_webhook")
      @provider_name = provider_name.to_s
    end

    attr_reader :provider_name

    def create_challenge(access_request)
      external_id = "ext_#{SecureRandom.hex(12)}"
      base_url = ENV["BROKER_APPROVAL_EXTERNAL_URL_BASE"].to_s.strip.delete_suffix("/")
      approval_url = if base_url.empty?
        "https://approvals.external.local/requests/#{access_request.request_id}"
      else
        "#{base_url}/#{access_request.request_id}"
      end

      dispatch_challenge_webhook(access_request, external_id, approval_url)

      {
        approval_url: approval_url,
        external_challenge_id: external_id
      }
    end

    def verify_decision(access_request, payload)
      raise Error.new("payload must be a JSON object", code: "invalid_request", http_status: 400) unless payload.is_a?(Hash)

      decision = parse_decision!(payload)
      verify_provider_callback_signature!(access_request, payload, decision)

      if decision == "deny"
        return {
          decision: "deny",
          authenticator_id: payload["authenticator_id"].presence || payload["credential_id"].presence || provider_name,
          proof: {"type" => "external_provider_denial", "provider" => provider_name}
        }
      end

      hardware_proof = payload["hardware_proof"] || payload["assertion"]
      raise HardwareAssertionRequired, "External provider approval must include a hardware authenticator assertion" unless hardware_proof.is_a?(Hash) && !hardware_proof.empty?

      if hardware_proof.key?("client_data_json") && hardware_proof.key?("authenticator_data")
        return WebauthnProvider.new.verify_decision(access_request, {"decision" => "approve", "assertion" => hardware_proof})
      end

      verify_hardware_enclave_proof!(access_request, hardware_proof)
    end

    private

    def verify_provider_callback_signature!(access_request, payload, decision)
      secret = ENV["BROKER_APPROVAL_WEBHOOK_SECRET"].to_s.strip
      raise InvalidProviderSignature, "BROKER_APPROVAL_WEBHOOK_SECRET is not configured" if secret.empty?

      presented_sig = payload["provider_signature"].to_s
      raise InvalidProviderSignature, "provider_signature is required" if presented_sig.empty?

      if payload["request_id"].present? && payload["request_id"].to_s != access_request.request_id
        raise InvalidProviderSignature, "request_id mismatch in external provider decision"
      end

      presented_digest = payload["arguments_sha256"].to_s
      unless presented_digest.bytesize == access_request.arguments_sha256.bytesize &&
          ActiveSupport::SecurityUtils.secure_compare(presented_digest, access_request.arguments_sha256)
        raise InvalidProviderSignature, "arguments_sha256 mismatch in external provider decision"
      end

      if payload["external_challenge_id"].present? && access_request.external_challenge_id.present? &&
          payload["external_challenge_id"].to_s != access_request.external_challenge_id
        raise InvalidProviderSignature, "external_challenge_id mismatch in external provider decision"
      end

      canonical_message = [
        provider_name,
        access_request.request_id,
        access_request.arguments_sha256,
        access_request.external_challenge_id.to_s,
        decision
      ].join(":")

      expected_sig = OpenSSL::HMAC.hexdigest("SHA256", secret, canonical_message)
      unless presented_sig.bytesize == expected_sig.bytesize &&
          ActiveSupport::SecurityUtils.secure_compare(presented_sig, expected_sig)
        raise InvalidProviderSignature, "external provider HMAC signature mismatch"
      end
    end

    def verify_hardware_enclave_proof!(access_request, proof)
      credential_id = proof["credential_id"]
      raise HardwareAssertionRequired, "hardware_proof.credential_id is required" unless credential_id.is_a?(String) && !credential_id.strip.empty?

      authenticator = HardwareAuthenticator.active.find_by(credential_id: credential_id)
      raise InvalidHardwareAssertion, "unknown or revoked hardware authenticator" unless authenticator

      sign_count = proof["sign_count"]
      unless sign_count.is_a?(Integer) && sign_count >= 0
        raise InvalidHardwareAssertion, "hardware_proof.sign_count must be a non-negative integer"
      end

      signature_bytes = decode_base64url(proof["signature"], field_name: "hardware_proof.signature")
      signed_data = "#{access_request.expected_challenge_payload}:#{sign_count}"

      unless authenticator.verify_signature?(signed_data, signature_bytes)
        raise InvalidHardwareAssertion, "hardware authenticator signature verification failed"
      end

      begin
        authenticator.verify_and_advance_sign_count!(sign_count)
      rescue HardwareAuthenticator::SignCountReplay => e
        raise InvalidHardwareAssertion, e.message
      end

      {
        decision: "approve",
        authenticator_id: authenticator.credential_id,
        proof: {
          "type" => "external_hardware_enclave",
          "provider" => provider_name,
          "credential_id" => authenticator.credential_id,
          "algorithm" => authenticator.key_algorithm,
          "sign_count" => sign_count
        }
      }
    end

    def dispatch_challenge_webhook(access_request, external_id, approval_url)
      webhook_url = ENV["BROKER_APPROVAL_WEBHOOK_URL"].to_s.strip
      return if webhook_url.empty?

      uri = URI.parse(webhook_url)
      body = JSON.generate(
        provider: provider_name,
        external_challenge_id: external_id,
        request_id: access_request.request_id,
        session_id: access_request.session_id,
        project: access_request.project,
        compartment: access_request.compartment,
        capability: access_request.capability,
        tool_name: access_request.tool_name,
        arguments: access_request.arguments,
        arguments_sha256: access_request.arguments_sha256,
        grant_mode: access_request.grant_mode,
        ttl_seconds: access_request.ttl_seconds,
        challenge: access_request.expected_challenge_b64url,
        approval_url: approval_url,
        expires_at: access_request.expires_at&.utc&.iso8601(6)
      )

      req = Net::HTTP::Post.new(uri.request_uri)
      req["Content-Type"] = "application/json"
      secret = ENV["BROKER_APPROVAL_WEBHOOK_SECRET"].to_s.strip
      unless secret.empty?
        req["X-Broker-Signature"] = OpenSSL::HMAC.hexdigest("SHA256", secret, body)
      end
      req.body = body

      Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https", open_timeout: 2, read_timeout: 2) do |http|
        http.request(req)
      end
    rescue StandardError => e
      Rails.logger.warn("external approval provider webhook dispatch failed provider=#{provider_name} error=#{e.class}: #{e.message}")
    end
  end
end
