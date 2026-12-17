require "openssl"
require "socket"
require "uri"
require "template_catalog"

class DispatcherConfiguration
  OPERATOR_OWNER = "operator".freeze
  TOKEN = /\A[A-Za-z0-9._~+\/-]+={0,2}\z/
  REPOSITORY = /\A[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*\/[A-Za-z0-9_.-]{1,100}\z/

  attr_reader :pane_socket, :pane_url, :broker_token, :broker_uri, :broker_socket, :operator_public_key, :catalog_path,
    :harness_bridge_cmd, :adapter_bin, :harness_host, :sandbox_runtime, :compute_surface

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
    if (raw_pane_url = optional(env, "DISPATCHER_PANE_URL"))
      @pane_url = parse_pane_url(raw_pane_url.strip)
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
      @catalog_path = required(env, "DISPATCHER_CATALOG_PATH")
      loaded_catalog = TemplateCatalog.load(@catalog_path,
        revision: @launch_bindings.fetch("policy_revision"),
        enforce_starlark_rules: false,
        validate_scripts: false,
        apply_starlark_filters: true)
    end
    @catalog_lock = Mutex.new
    @catalog_state = {
      catalog: loaded_catalog,
      fingerprint: catalog_fingerprint(@catalog_path),
      checked_at: Process.clock_gettime(Process::CLOCK_MONOTONIC),
      launch_bindings: if loaded_catalog
        @launch_bindings.merge("policy_revision" => loaded_catalog.resolved_revision).freeze
      else
        @launch_bindings
      end
    }
    @harness_bridge_cmd = optional(env, "DISPATCHER_HARNESS_BRIDGE_CMD")
    @adapter_bin = optional(env, "DISPATCHER_ADAPTER_BIN") || default_adapter_bin
    @harness_host = optional(env, "DISPATCHER_HARNESS_HOST") || optional(env, "DISPATCHER_HARNESS_SURFACE") || "hosted".freeze
    @sandbox_runtime = optional(env, "DISPATCHER_SANDBOX_RUNTIME") || "firecracker".freeze
    @compute_surface = optional(env, "DISPATCHER_COMPUTE_SURFACE") || "nomad".freeze
    freeze
  end

  def catalog
    refresh_catalog_if_changed!
    @catalog_state[:catalog]
  end

  def launch_bindings
    refresh_catalog_if_changed!
    @catalog_state[:launch_bindings]
  end

  def reload_catalog!(revision: nil)
    raise TemplateCatalog::InvalidCatalog, "Catalog path is not configured" unless @catalog_path

    current = @catalog_state[:catalog]
    target = if revision.nil? || revision.to_s.strip.empty?
      current&.git? ? "HEAD" : @catalog_state[:launch_bindings].fetch("policy_revision")
    else
      revision.to_s.strip
    end

    loaded = TemplateCatalog.load(@catalog_path,
      revision: target,
      enforce_starlark_rules: false,
      validate_scripts: false,
      apply_starlark_filters: true)
    fp = catalog_fingerprint(@catalog_path)
    now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    @catalog_lock.synchronize do
      @catalog_state[:catalog] = loaded
      @catalog_state[:fingerprint] = fp
      @catalog_state[:checked_at] = now
      @catalog_state[:launch_bindings] = @launch_bindings.merge("policy_revision" => loaded.resolved_revision).freeze
    end
    loaded
  end

  def refresh_catalog_if_changed!(force: false)
    return unless @catalog_path && File.directory?(@catalog_path)

    now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    last_checked = @catalog_state[:checked_at]
    return if !force && last_checked && (now - last_checked) < 2.0

    fp = catalog_fingerprint(@catalog_path)
    if fp == @catalog_state[:fingerprint]
      @catalog_lock.synchronize { @catalog_state[:checked_at] = now }
      return
    end

    reload_catalog!
  rescue TemplateCatalog::Error => e
    Rails.logger.warn("dispatcher catalog auto-reload failed: #{e.class}: #{e.message}") if defined?(Rails) && Rails.logger
    @catalog_lock.synchronize { @catalog_state[:checked_at] = now }
  end

  def catalog_fingerprint(path)
    return nil unless path && File.directory?(path)

    Dir.glob(File.join(path, "**/*")).sort.filter_map do |entry|
      next if entry.include?("/.git/") || File.basename(entry) == ".git"

      st = File.lstat(entry)
      "#{entry}:#{st.mtime.to_r}:#{st.size}"
    rescue Errno::ENOENT
      nil
    end.join("\n")
  end

  def broker_id = launch_bindings.fetch("aud")

  def pane_configured? = !@pane_socket.nil? || !@pane_url.nil?

  def authenticate(authorization)
    candidate = /\ABearer (\S+)\z/i.match(authorization.to_s)&.[](1)
    OPERATOR_OWNER if candidate && ActiveSupport::SecurityUtils.secure_compare(@operator_token, candidate)
  end

  def authenticate_broker(authorization)
    candidate = /\ABearer (\S+)\z/i.match(authorization.to_s)&.[](1)
    !!(candidate && ActiveSupport::SecurityUtils.secure_compare(@broker_token, candidate))
  end

  private

  def required(env, name)
    value = env.fetch(name)
    raise ArgumentError, "#{name} cannot be blank" if value.strip.empty?
    value.dup.freeze
  end

  def optional(env, name)
    value = env[name]
    return nil if value.nil? || value.strip.empty?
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

  def parse_pane_url(url)
    uri = URI.parse(url)
    secure = uri.is_a?(URI::HTTPS) || (uri.is_a?(URI::HTTP) && %w[127.0.0.1 ::1].include?(uri.hostname))
    unless secure && uri.host.present? && ["", "/"].include?(uri.path) && !uri.userinfo && !uri.query && !uri.fragment
      raise ArgumentError, "DISPATCHER_PANE_URL must be an HTTPS or loopback HTTP origin"
    end
    uri.path = ""
    uri.to_s.freeze
  rescue URI::InvalidURIError
    raise ArgumentError, "DISPATCHER_PANE_URL must be an HTTPS or loopback HTTP origin"
  end

  def default_adapter_bin
    repo_adapter = File.expand_path("../../../harnesses/adapter/bin/ap-adapter.mjs", __dir__)
    return repo_adapter.freeze if File.exist?(repo_adapter)

    File.expand_path("adapter/bin/ap-adapter.mjs", __dir__).freeze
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
