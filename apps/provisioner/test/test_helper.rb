ENV["RAILS_ENV"] = "test"
require_relative "../config/environment"
require "rails/test_help"
require "httpx"
require "isolator"
require "prosopite"
require "base64"
require "json"
require "socket"
require "tempfile"
require "tmpdir"

Isolator.config.raise_exceptions = true
Isolator.config.send_notifications = false
unless Isolator.adapters.key?("httpx")
  Isolator.isolate :httpx,
    target: HTTPX::Session,
    method_name: :request,
    exception_class: Isolator::HTTPError,
    details_message: ->(_obj, args) { "#{args[0]} #{args[1]}" }
end

Prosopite.raise = true
Prosopite.rails_logger = false
Prosopite.stderr_logger = true

class ActiveSupport::TestCase
  setup do
    Isolator.transactions_threshold = use_transactional_tests ? 2 : 1
  end
end

module SignedLeaseFixture
  BROKER_TOKEN = SecureRandom.hex(18)
  RUNTIME_TOKEN = SecureRandom.hex(18)
  SIGNING_KEY = OpenSSL::PKey.generate_key("ED25519")
  RUNTIME_ID = "local-mac"
  OPERATION_ID = "1" * 32
  SANDBOX_ID = "2" * 32

  def configure(socket, runtime_id: RUNTIME_ID, surface: nil)
    Tempfile.create do |key|
      key.write(SIGNING_KEY.public_to_pem)
      key.flush
      env = {
        "PROVISIONER_BROKER_TOKEN" => BROKER_TOKEN,
        "PROVISIONER_RUNTIME_TOKEN" => RUNTIME_TOKEN,
        "PROVISIONER_RUNTIME_ID" => runtime_id,
        "PROVISIONER_RUNTIME_SOCKET" => socket,
        "PROVISIONER_LEASE_PUBLIC_KEY_FILE" => key.path
      }
      env["PROVISIONER_SURFACE"] = surface unless surface.nil?
      Rails.application.config.x.provisioner = ProvisionerConfiguration.new(env)
    end
  end

  def claims(now = Time.now.to_i)
    {"aud" => RUNTIME_ID, "jti" => OPERATION_ID, "sub" => SANDBOX_ID, "iat" => now - 2,
     "exp" => now + 60, "repository" => "owner/repo", "command" => "printf 'hello\\n'",
     "cpus" => 1, "memory_mib" => 512}
  end

  def sign(payload, header: {alg: "EdDSA", typ: "JWT"}, key: SIGNING_KEY)
    input = [header, payload].map do |value|
      Base64.urlsafe_encode64(value.is_a?(String) ? value : JSON.generate(value), padding: false)
    end.join(".")
    "#{input}.#{Base64.urlsafe_encode64(key.sign(nil, input), padding: false)}"
  end
end
