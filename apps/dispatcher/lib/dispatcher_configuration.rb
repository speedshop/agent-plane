require "openssl"
require "socket"
require "uri"
require_relative "../app/services/template_catalog"

class DispatcherConfiguration
  OPERATOR_OWNER = "operator".freeze
  TOKEN = /\A[A-Za-z0-9._~+\/-]+={0,2}\z/
  REPOSITORY = /\A[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*\/[A-Za-z0-9_.-]{1,100}\z/

  attr_reader :pane_socket, :broker_token, :broker_uri, :broker_socket, :launch_bindings, :operator_public_key, :catalog

  def initialize(env)
    @operator_token = token(env, "DISPATCHER_OPERATOR_TOKEN")
    @broker_token = token(env, "DISPATCHER_BROKER_TOKEN")
    raise ArgumentError, "Dispatcher tokens must differ" if @operator_token == @broker_token
    configure_broker(required(env, "DISPATCHER_BROKER_URL"))
    if env.key?("DISPATCHER_PANE_SOCKET")
      @pane_socket = required(env, "DISPATCHER_PANE_SOCKET")
      raise ArgumentError, "Invalid pane socket" unless @pane_socket.start_with?("/") && @pane_socket != @broker_socket
      Socket.sockaddr_un(@pane_socket)
    end
    @launch_bindings = {
      "aud" => required(env, "DISPATCHER_BROKER_ID"),
      "project" => required(env, "DISPATCHER_PROJECT"),
      "repository" => required(env, "DISPATCHER_REPOSITORY"),
      "compartment" => required(env, "DISPATCHER_COMPARTMENT"),
      "policy_revision" => required(env, "DISPATCHER_POLICY_REVISION")
    }.freeze
    repository = @launch_bindings.fetch("repository")
    owner, repo = repository.split("/", 2)
    unless REPOSITORY.match?(repository) && owner.bytesize <= 39 && !%w[. ..].include?(repo)
      raise ArgumentError, "DISPATCHER_REPOSITORY must be a public GitHub owner/repo"
    end
    @operator_public_key = read_operator_key(required(env, "DISPATCHER_OPERATOR_PUBLIC_KEY_FILE"))
    if env.key?("DISPATCHER_CATALOG_PATH")
      @catalog = TemplateCatalog.load(required(env, "DISPATCHER_CATALOG_PATH"),
        revision: @launch_bindings.fetch("policy_revision"))
    end
    freeze
  end

  def broker_id = launch_bindings.fetch("aud")

  def authenticate(authorization)
    candidate = /\ABearer (\S+)\z/i.match(authorization.to_s)&.[](1)
    OPERATOR_OWNER if candidate && ActiveSupport::SecurityUtils.secure_compare(@operator_token, candidate)
  end

  private

  def required(env, name)
    value = env.fetch(name)
    raise ArgumentError, "#{name} cannot be blank" if value.strip.empty?
    value.dup.freeze
  end

  def token(env, name)
    value = required(env, name)
    unless value.bytesize >= 32 && TOKEN.match?(value)
      raise ArgumentError, "#{name} must be a bearer token of at least 32 characters"
    end
    value
  end

  def configure_broker(url)
    if url.start_with?("unix:")
      path = url.delete_prefix("unix://")
      unless %r{\A(?:/[A-Za-z0-9._-]+)+\z}.match?(path) && (path.split("/") & %w[. ..]).empty?
        raise ArgumentError, "DISPATCHER_BROKER_URL must use unix:/// with an absolute socket path"
      end
      Socket.sockaddr_un(path)
      @broker_socket = path.freeze
      @broker_uri = URI("http://localhost/v1/sandboxes").freeze
    else
      uri = URI.parse(url)
      secure = uri.is_a?(URI::HTTPS) || (uri.is_a?(URI::HTTP) && %w[127.0.0.1 ::1].include?(uri.hostname))
      unless secure && uri.host.present? && ["", "/"].include?(uri.path) && !uri.userinfo && !uri.query && !uri.fragment
        raise ArgumentError, "DISPATCHER_BROKER_URL must be an HTTPS or loopback HTTP origin"
      end
      uri.path = "/v1/sandboxes"
      @broker_uri = uri.freeze
    end
  end

  def read_operator_key(path)
    pem = File.read(path).strip
    unless pem.start_with?("-----BEGIN PUBLIC KEY-----\n") && pem.end_with?("\n-----END PUBLIC KEY-----")
      raise ArgumentError, "DISPATCHER_OPERATOR_PUBLIC_KEY_FILE must contain a PEM public key"
    end
    key = OpenSSL::PKey.read(pem)
    raise ArgumentError, "Expected an Ed25519 public key" unless key.oid == "ED25519"
    key
  end
end
