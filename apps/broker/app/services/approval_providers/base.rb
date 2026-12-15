# frozen_string_literal: true

module ApprovalProviders
  class Base
    class Error < StandardError
      attr_reader :code, :http_status

      def initialize(message = nil, code: "approval_provider_error", http_status: 403)
        @code = code
        @http_status = http_status
        super(message || code)
      end
    end

    class HardwareAssertionRequired < Error
      def initialize(message = "Approving an access request requires a hardware authenticator assertion")
        super(message, code: "hardware_assertion_required", http_status: 403)
      end
    end

    class InvalidHardwareAssertion < Error
      def initialize(message = "Hardware authenticator assertion failed cryptographic verification")
        super(message, code: "invalid_hardware_assertion", http_status: 403)
      end
    end

    class InvalidProviderSignature < Error
      def initialize(message = "External approval provider decision signature is invalid")
        super(message, code: "invalid_provider_signature", http_status: 403)
      end
    end

    class UnsupportedProvider < Error
      def initialize(message = "Unsupported approval provider")
        super(message, code: "unsupported_approval_provider", http_status: 400)
      end
    end

    def provider_name
      raise NotImplementedError
    end

    def create_challenge(_access_request)
      raise NotImplementedError
    end

    def verify_decision(_access_request, _payload)
      raise NotImplementedError
    end

    protected

    def decode_base64url(value, field_name:)
      raise InvalidHardwareAssertion, "#{field_name} must be a non-empty string" unless value.is_a?(String) && !value.empty?

      padded = value.tr("-_", "+/")
      padded += "=" * ((4 - padded.length % 4) % 4)
      Base64.strict_decode64(padded)
    rescue ArgumentError
      raise InvalidHardwareAssertion, "#{field_name} is not valid base64url"
    end

    def parse_decision!(payload)
      decision = payload["decision"].to_s.downcase
      unless %w[approve deny].include?(decision)
        raise Error.new("decision must be approve or deny", code: "invalid_request", http_status: 400)
      end
      decision
    end
  end
end
