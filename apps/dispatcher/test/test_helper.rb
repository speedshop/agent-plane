ENV["RAILS_ENV"] = "test"
require_relative "../config/environment"
require "rails/test_help"
require "httpx"
require "isolator"
require "prosopite"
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

module SandboxFixtures
  OPERATOR_TOKEN = SecureRandom.hex(20)
  BROKER_TOKEN = SecureRandom.hex(20)
  SIGNING_KEY = OpenSSL::PKey.generate_key("ED25519")
  OPERATION_ID = "1" * 32
  SANDBOX_ID = "2" * 32

  def configure(url, **overrides)
    Tempfile.create("dispatcher-key") do |key|
      key.write(SIGNING_KEY.public_to_pem)
      key.flush
      env = {
        "DISPATCHER_OPERATOR_TOKEN" => OPERATOR_TOKEN,
        "DISPATCHER_BROKER_TOKEN" => BROKER_TOKEN,
        "DISPATCHER_BROKER_URL" => url,
        "DISPATCHER_BROKER_ID" => "test-broker",
        "DISPATCHER_PROJECT" => "test-project",
        "DISPATCHER_REPOSITORY" => "owner/repo",
        "DISPATCHER_COMPARTMENT" => "test-compartment",
        "DISPATCHER_POLICY_REVISION" => "test-revision",
        "DISPATCHER_OPERATOR_PUBLIC_KEY_FILE" => key.path
      }.merge(overrides)
      Rails.application.config.x.dispatcher = DispatcherConfiguration.new(env)
    end
  end

  def launch_claims(now = Time.now.to_i)
    {"aud" => "test-broker", "project" => "test-project", "repository" => "owner/repo",
     "compartment" => "test-compartment", "policy_revision" => "test-revision", "jti" => OPERATION_ID,
     "iat" => now - 2, "exp" => now + 60, "command" => "printf 'hello\\n'", "cpus" => 1,
     "memory_mib" => 512, "lease_seconds" => 300}
  end

  def sign(claims = launch_claims, header: {alg: "EdDSA", typ: "JWT"}, key: SIGNING_KEY)
    input = [header, claims].map do |value|
      Base64.urlsafe_encode64(value.is_a?(String) ? value : JSON.generate(value), padding: false)
    end.join(".")
    "#{input}.#{Base64.urlsafe_encode64(key.sign(nil, input), padding: false)}"
  end

  def with_broker(unix: false)
    Dir.mktmpdir("ap-d-", "/tmp") do |dir|
      path = File.join(dir, "broker.sock")
      server = unix ? UNIXServer.new(path) : TCPServer.new("127.0.0.1", 0)
      @broker_url = unix ? "unix://#{path}" : "http://127.0.0.1:#{server.addr[1]}"
      configure(@broker_url)
      @broker_requests = Queue.new
      @broker_replies = Queue.new
      server_error = nil
      thread = Thread.new do
        loop do
          server.accept.tap do |socket|
            begin
              request_line = socket.gets
              next unless request_line

              method, target = request_line.split(" ", 3)
              headers = {}
              while (line = socket.gets) && line != "\r\n"
                key, value = line.split(":", 2)
                headers[key.downcase] = value.strip
              end
              body = socket.read(headers.fetch("content-length", 0).to_i)
              @broker_requests << [method, target, headers, body]
              status, reply = @broker_replies.pop
              next unless status

              socket.write("HTTP/1.1 #{status} Test\r\nContent-Type: application/json\r\nContent-Length: #{reply.bytesize}\r\nConnection: close\r\n\r\n#{reply}")
            ensure
              socket.close
            end
          end
        end
      rescue IOError, Errno::EBADF
        server_error = $! unless server.closed?
      rescue => error
        server_error = error
      end
      yield
    ensure
      server&.close unless server&.closed?
      thread&.kill
      thread&.join
      raise server_error if server_error && $!.nil?
    end
  end

  def reply(status, body = nil)
    @broker_replies << [status, body.is_a?(String) ? body : JSON.generate(body)]
  end
end
