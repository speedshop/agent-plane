# frozen_string_literal: true

require "base64"
require "digest"
require "json"

module ApprovalProviders
  class WebauthnProvider < Base
    USER_PRESENT_FLAG = 0x01
    MIN_AUTH_DATA_BYTES = 37

    def provider_name
      "webauthn"
    end

    def create_challenge(access_request)
      origin = broker_public_origin
      {
        approval_url: "#{origin}/approvals/#{access_request.request_id}",
        external_challenge_id: "webauthn_#{access_request.request_id}"
      }
    end

    def verify_decision(access_request, payload)
      raise Error.new("payload must be a JSON object", code: "invalid_request", http_status: 400) unless payload.is_a?(Hash)

      decision = parse_decision!(payload)
      assertion = payload["assertion"]

      if decision == "deny"
        if assertion.is_a?(Hash)
          verified = verify_webauthn_assertion!(access_request, assertion)
          return {
            decision: "deny",
            authenticator_id: verified[:authenticator_id],
            proof: verified[:proof]
          }
        end
        return {
          decision: "deny",
          authenticator_id: payload["operator_id"].presence || "operator",
          proof: {"type" => "operator_denial"}
        }
      end

      raise HardwareAssertionRequired unless assertion.is_a?(Hash) && !assertion.empty?

      verified = verify_webauthn_assertion!(access_request, assertion)
      {
        decision: "approve",
        authenticator_id: verified[:authenticator_id],
        proof: verified[:proof]
      }
    end

    private

    def broker_public_origin
      raw = ENV["BROKER_PUBLIC_ORIGIN"].to_s.strip
      origin = raw.empty? ? "https://broker.local" : raw
      origin.delete_suffix("/")
    end

    def verify_webauthn_assertion!(access_request, assertion)
      credential_id = assertion["credential_id"]
      raise HardwareAssertionRequired, "credential_id is required" unless credential_id.is_a?(String) && !credential_id.strip.empty?

      authenticator = HardwareAuthenticator.active.find_by(credential_id: credential_id)
      raise InvalidHardwareAssertion, "unknown or revoked hardware authenticator" unless authenticator

      client_data_raw = extract_client_data_bytes!(assertion["client_data_json"])
      client_data = parse_client_data_json!(client_data_raw)

      unless client_data["type"] == "webauthn.get"
        raise InvalidHardwareAssertion, "clientDataJSON.type must be webauthn.get"
      end

      expected_challenge = access_request.expected_challenge_b64url
      presented_challenge = client_data["challenge"].to_s
      unless presented_challenge.bytesize == expected_challenge.bytesize &&
          ActiveSupport::SecurityUtils.secure_compare(presented_challenge, expected_challenge)
        raise InvalidHardwareAssertion, "WebAuthn challenge is not bound to this access request and arguments digest"
      end

      expected_origin = ENV["BROKER_PUBLIC_ORIGIN"].to_s.strip.delete_suffix("/")
      if !expected_origin.empty? && client_data["origin"].present? && client_data["origin"].to_s.delete_suffix("/") != expected_origin
        raise InvalidHardwareAssertion, "WebAuthn origin mismatch"
      end

      auth_data_bytes = decode_base64url(assertion["authenticator_data"], field_name: "authenticator_data")
      if auth_data_bytes.bytesize < MIN_AUTH_DATA_BYTES
        raise InvalidHardwareAssertion, "authenticator_data must be at least #{MIN_AUTH_DATA_BYTES} bytes"
      end

      flags = auth_data_bytes.getbyte(32)
      unless (flags & USER_PRESENT_FLAG) != 0
        raise InvalidHardwareAssertion, "WebAuthn user presence (UP) flag is not set"
      end

      sign_count = auth_data_bytes.byteslice(33, 4).unpack1("N")
      signature_bytes = decode_base64url(assertion["signature"], field_name: "signature")

      signed_payload = auth_data_bytes + Digest::SHA256.digest(client_data_raw)
      unless authenticator.verify_signature?(signed_payload, signature_bytes)
        raise InvalidHardwareAssertion, "WebAuthn cryptographic signature verification failed"
      end

      begin
        authenticator.verify_and_advance_sign_count!(sign_count)
      rescue HardwareAuthenticator::SignCountReplay => e
        raise InvalidHardwareAssertion, e.message
      end

      {
        authenticator_id: authenticator.credential_id,
        proof: {
          "type" => "webauthn",
          "credential_id" => authenticator.credential_id,
          "algorithm" => authenticator.key_algorithm,
          "sign_count" => sign_count,
          "rp_id_hash" => auth_data_bytes.byteslice(0, 32).unpack1("H*")
        }
      }
    end

    def extract_client_data_bytes!(raw)
      raise InvalidHardwareAssertion, "client_data_json is required" unless raw.is_a?(String) && !raw.empty?

      if raw.lstrip.start_with?("{")
        raw.b
      else
        decode_base64url(raw, field_name: "client_data_json")
      end
    end

    def parse_client_data_json!(bytes)
      parsed = JSON.parse(bytes)
      raise InvalidHardwareAssertion, "clientDataJSON must be a JSON object" unless parsed.is_a?(Hash)
      parsed
    rescue JSON::ParserError
      raise InvalidHardwareAssertion, "clientDataJSON is malformed JSON"
    end
  end
end
