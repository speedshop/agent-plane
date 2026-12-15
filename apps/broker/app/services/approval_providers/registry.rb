# frozen_string_literal: true

module ApprovalProviders
  class Registry
    EXTERNAL_PROVIDERS = %w[external_webhook secure_enclave okta_verify duo pam].freeze

    def self.current
      name = ENV.fetch("BROKER_APPROVAL_PROVIDER", "webauthn").to_s.strip.downcase
      name = "webauthn" if name.empty?
      self.for(name)
    end

    def self.for(name)
      key = name.to_s.strip.downcase
      case key
      when "webauthn"
        WebauthnProvider.new
      when *EXTERNAL_PROVIDERS
        ExternalWebhookProvider.new(provider_name: key)
      else
        raise Base::UnsupportedProvider, "Unsupported approval provider: #{name.inspect}"
      end
    end
  end
end
