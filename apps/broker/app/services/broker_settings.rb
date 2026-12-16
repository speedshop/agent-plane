require "base64"
require "bigdecimal"
require "openssl"
require "uri"

class BrokerSettings
  GITHUB_OWNER = /\A[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*\z/
  GITHUB_REPO = /\A[A-Za-z0-9_.-]{1,100}\z/
  CPU_RANGE = 1..64
  MEMORY_RANGE = 256..131_072
  LEASE_RANGE = 1..3600
  TOKEN = /\A[A-Za-z0-9._~+\/-]+={0,2}\z/

  attr_reader :preview_token, :host_key, :models, :gateway_token, :inference, :request_limit,
    :token_budget, :spend_budget_usd_micros, :model_pricing,
    :dispatcher_uri, :dispatcher_socket, :dispatcher_usage_token,
    :egress_token, :route_env, :model_discovery_cache
  attr_reader :broker_id, :project, :compartment, :repository, :catalog_path,
    :max_lease_seconds, :dispatcher_token, :operator_token,
    :provisioner_token, :provisioner_uri, :runtime_id, :operator_key, :lease_key, :nomad_dispatch,
    :public_url, :github_app_install_url

  def initialize(env)
    @models = %w[pi claude].filter_map do |harness|
      name = "BROKER_#{harness.upcase}_MODEL"
      next unless env.key?(name)
      model = required(env, name)
      raise ArgumentError, "Invalid model ID" unless /\A[a-zA-Z0-9][a-zA-Z0-9_.:\/-]{0,199}\z/.match?(model)
      [harness, model]
    end.to_h.freeze
    if !@models.empty? || env.key?("BROKER_HOST_KEY_FILE")
      key = File.binread(required(env, "BROKER_HOST_KEY_FILE"), 66).delete_suffix("\n")
      raise ArgumentError, "Invalid harness host key" unless /\A[0-9a-f]{64}\z/.match?(key)
      @host_key = [key].pack("H*").freeze
    end
    @broker_id = required(env, "BROKER_ID")
    @public_url = env["BROKER_PUBLIC_URL"].to_s.strip.sub(%r{/\z}, "").presence
    @github_app_install_url = env["BROKER_GITHUB_APP_INSTALL_URL"].to_s.strip.presence
    @project = required(env, "BROKER_PROJECT")
    @compartment = required(env, "BROKER_COMPARTMENT")
    if [@project, @compartment].any? { |value| value.bytesize > 256 || !value.valid_encoding? || value.blank? }
      raise ArgumentError, "Invalid placement scope"
    end
    @policy_revision = required(env, "BROKER_POLICY_REVISION")
    @repository = required(env, "BROKER_REPOSITORY")
    owner, repo = @repository.split("/", 2)
    unless owner.bytesize <= 39 && GITHUB_OWNER.match?(owner) && GITHUB_REPO.match?(repo) && !%w[. ..].include?(repo)
      raise ArgumentError, "BROKER_REPOSITORY must be a public GitHub owner/repo"
    end

    @max_lease_seconds = bound(env, "BROKER_MAX_LEASE_SECONDS", LEASE_RANGE)
    @dispatcher_token = service_token(env, "BROKER_DISPATCHER_TOKEN")
    @provisioner_token = service_token(env, "BROKER_PROVISIONER_TOKEN")
    raise ArgumentError, "Service tokens must differ" if @dispatcher_token == @provisioner_token

    @inference = {}
    if env.key?("BROKER_GATEWAY_TOKEN")
      @gateway_token = service_token(env, "BROKER_GATEWAY_TOKEN")
      raise ArgumentError, "Invalid gateway token" unless /\A[0-9a-f]{64}\z/.match?(@gateway_token)
      raise ArgumentError, "Gateway token must differ" if [@dispatcher_token, @provisioner_token].include?(@gateway_token)
      @request_limit = bound(env, "BROKER_SESSION_REQUEST_LIMIT", 1..1_000_000)
      @token_budget = optional_bound(env, "BROKER_SESSION_TOKEN_BUDGET", 1..1_000_000_000)
      @spend_budget_usd_micros = parse_spend_budget(env)
      @model_pricing = parse_model_pricing(env)
      InferenceCall::ROUTES.each do |harness, route|
        prefix = "BROKER_#{harness.upcase}_UPSTREAM"
        next unless env.key?("#{prefix}_URL") || env.key?("#{prefix}_API_KEY_FILE")
        raise ArgumentError, "Missing hosted model" unless @models.key?(harness)
        @inference[route] = InferenceRoute.new(route, required(env, "#{prefix}_URL"), required(env, "#{prefix}_MODEL"),
          key_file: env["#{prefix}_API_KEY_FILE"])
      end
      raise ArgumentError, "Missing inference route" if @inference.empty? && !env.key?("BROKER_CATALOG_PATH")
    end
    @inference.freeze
    if env.key?("BROKER_PREVIEW_TOKEN")
      @preview_token = service_token(env, "BROKER_PREVIEW_TOKEN")
      unless /\A[0-9a-f]{64}\z/.match?(@preview_token) && ![@dispatcher_token, @provisioner_token, @gateway_token].include?(@preview_token)
        raise ArgumentError, "Invalid or reused preview gateway token"
      end
    end
    if env.key?("BROKER_EGRESS_TOKEN")
      @egress_token = service_token(env, "BROKER_EGRESS_TOKEN")
    end
    if env.key?("BROKER_OPERATOR_TOKEN")
      @operator_token = service_token(env, "BROKER_OPERATOR_TOKEN")
      if [@dispatcher_token, @provisioner_token, @gateway_token, @egress_token, @preview_token].compact.include?(@operator_token)
        raise ArgumentError, "Operator token must differ from service tokens"
      end
    end
    configure_dispatcher_reporting(env)
    @provisioner_uri = provisioner_uri_for(required(env, "BROKER_PROVISIONER_URL")).freeze
    @nomad_dispatch = NomadDispatch.new(env.fetch("BROKER_NOMAD_FILE")) if env.key?("BROKER_NOMAD_FILE")
    @runtime_id = required(env, "BROKER_RUNTIME_ID")
    @operator_key = read_key(env, "BROKER_OPERATOR_PUBLIC_KEY_FILE", private_key: false)
    @lease_key = read_key(env, "BROKER_LEASE_PRIVATE_KEY_FILE", private_key: true)
    raise ArgumentError, "Operator and lease keys must differ" if @operator_key.public_to_der == @lease_key.public_to_der
    if env.key?("BROKER_CATALOG_PATH")
      @catalog_path = required(env, "BROKER_CATALOG_PATH")
      loaded_catalog = TemplateCatalog.load(@catalog_path, revision: @policy_revision)
    end
    @catalog_lock = Mutex.new
    @catalog_state = {
      catalog: loaded_catalog,
      policy_revision: loaded_catalog ? loaded_catalog.resolved_revision : @policy_revision,
      fingerprint: catalog_fingerprint(@catalog_path),
      checked_at: Process.clock_gettime(Process::CLOCK_MONOTONIC)
    }
    @model_discovery_cache = ModelDiscovery::Cache.new
    @route_env = env.each_with_object({}) do |(key, value), acc|
      next unless key.is_a?(String) && value.is_a?(String)
      if key.start_with?("BROKER_ROUTE_") ||
          key.start_with?("BROKER_429_") ||
          key == "GOOGLE_OAUTH_TOKEN_URL" ||
          key.end_with?("_API_KEY", "_API_KEY_FILE", "_OAUTH_TOKEN", "_OAUTH_TOKEN_FILE", "_UPSTREAM_URL", "_BASE_URL", "_MODELS_URL")
        acc[key.dup.freeze] = value.dup.freeze
      end
    end.freeze
  end

  def catalog
    refresh_catalog_if_changed!
    @catalog_state[:catalog]
  end

  def policy_revision
    refresh_catalog_if_changed!
    @catalog_state[:policy_revision]
  end

  def reload_catalog!(revision: nil)
    raise TemplateCatalog::InvalidCatalog, "Catalog path is not configured" unless @catalog_path

    current = @catalog_state[:catalog]
    target = if revision.nil? || revision.to_s.strip.empty?
      current&.git? ? "HEAD" : @catalog_state[:policy_revision]
    else
      revision.to_s.strip
    end

    loaded = TemplateCatalog.load(@catalog_path, revision: target)
    fp = catalog_fingerprint(@catalog_path)
    now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    @catalog_lock.synchronize do
      @catalog_state[:catalog] = loaded
      @catalog_state[:policy_revision] = loaded.resolved_revision
      @catalog_state[:fingerprint] = fp
      @catalog_state[:checked_at] = now
    end
    @model_discovery_cache.clear!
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
    Rails.logger.warn("broker catalog auto-reload failed: #{e.class}: #{e.message}") if defined?(Rails) && Rails.logger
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

  def authorize_catalog_binding!(project:, compartment:, policy_revision:, repository:, template: nil, harness: nil, model_id: nil, thinking_level: nil)
    current_catalog = catalog
    unless current_catalog
      unless [project, compartment, policy_revision, repository] == [@project, @compartment, self.policy_revision, @repository] && template.nil?
        raise LaunchAuthorization::Invalid
      end
      return nil
    end

    unless current_catalog.current_revision?(policy_revision)
      raise TemplateCatalog::SupersededRevision if current_catalog.superseded_revision?(policy_revision)
      raise LaunchAuthorization::Invalid
    end

    active_routes = db_routes_for_compartment(compartment)
    begin
      current_catalog.verify_binding!(
        project: project,
        compartment: compartment,
        repository: repository,
        template: template,
        harness: harness,
        model_id: model_id,
        thinking_level: thinking_level,
        active_routes: active_routes
      )
    rescue TemplateCatalog::InvalidBinding
      raise LaunchAuthorization::Invalid unless model_id && current_catalog.models.none? { |entry| entry["id"] == model_id }

      discovered = ModelDiscovery.new(self).discover(compartment: compartment)
      current_catalog.verify_binding!(
        project: project,
        compartment: compartment,
        repository: repository,
        template: template,
        harness: harness,
        model_id: model_id,
        thinking_level: thinking_level,
        active_routes: discovered["routes"],
        discovered_models: discovered["models"]
      )
    end
  rescue TemplateCatalog::InvalidBinding
    raise LaunchAuthorization::Invalid
  end

  def authorized_compartment?(candidate)
    return false unless candidate.is_a?(String) && !candidate.strip.empty?
    return true if candidate == @compartment
    current_catalog = catalog
    return false unless current_catalog

    current_catalog.projects.values.any? { |p| p.compartment == candidate } ||
      current_catalog.project_rules.any? { |r| r.compartment == candidate } ||
      current_catalog.templates.values.any? { |t| t.allowed_compartments.include?(candidate) }
  end

  def db_routes_for_compartment(compartment)
    return nil unless ActiveRecord::Base.connection.data_source_exists?("model_routes")

    records = ModelRoute.for_compartment(compartment).ordered.to_a
    return nil if records.empty?

    records.each_with_object({}) do |record, map|
      map[record.name] = record.to_api_hash
    end
  end

  def preview_identity
    Digest::SHA256.hexdigest(operator_key.public_to_der + preview_token)
  end

  def handoff_key(session_id, harness_id)
    Base64.urlsafe_encode64(lease_key.sign(nil, "ap-rebind-v1:#{session_id}:#{harness_id}"), padding: false)
  end

  def workspace_token(session_id, placement, bound_harness_id = nil)
    if bound_harness_id
      mac = OpenSSL::HMAC.digest("SHA512", handoff_key(session_id, bound_harness_id), "ap-workspace-v1:#{placement}")
      return Base64.urlsafe_encode64(mac, padding: false)
    end
    Base64.urlsafe_encode64(lease_key.sign(nil, "ap-tools-v1:#{session_id}:#{placement}"), padding: false)
  end

  def self.current
    Rails.application.config.x.broker.settings ||= new(ENV)
  end

  private

  def required(env, name)
    value = env.fetch(name)
    raise ArgumentError, "#{name} cannot be blank" if value.strip.empty?
    value.dup.freeze
  end

  def bound(env, name, range)
    value = Integer(required(env, name), 10, exception: false)
    raise ArgumentError, "#{name} must be in #{range}" unless range.cover?(value)
    value
  end

  def optional_bound(env, name, range)
    return nil unless env.key?(name) && !env[name].to_s.strip.empty?
    bound(env, name, range)
  end

  def parse_spend_budget(env)
    if env.key?("BROKER_SESSION_SPEND_BUDGET_USD_MICROS") && !env["BROKER_SESSION_SPEND_BUDGET_USD_MICROS"].to_s.strip.empty?
      return bound(env, "BROKER_SESSION_SPEND_BUDGET_USD_MICROS", 1..10_000_000_000)
    end
    if env.key?("BROKER_SESSION_SPEND_BUDGET_USD") && !env["BROKER_SESSION_SPEND_BUDGET_USD"].to_s.strip.empty?
      raw = env["BROKER_SESSION_SPEND_BUDGET_USD"].to_s.strip
      raise ArgumentError, "BROKER_SESSION_SPEND_BUDGET_USD must be a positive decimal" unless /\A\d+(?:\.\d+)?\z/.match?(raw)
      micros = (BigDecimal(raw) * 1_000_000).round.to_i
      raise ArgumentError, "BROKER_SESSION_SPEND_BUDGET_USD must be > 0" unless (1..10_000_000_000).cover?(micros)
      return micros
    end
    nil
  end

  def parse_model_pricing(env)
    raw = env["BROKER_MODEL_PRICING_JSON"].to_s.strip
    return {}.freeze if raw.empty?

    parsed = JSON.parse(raw, allow_duplicate_key: false, max_nesting: 4)
    raise ArgumentError, "BROKER_MODEL_PRICING_JSON must be a JSON object" unless parsed.is_a?(Hash)
    parsed.freeze
  rescue JSON::ParserError
    raise ArgumentError, "BROKER_MODEL_PRICING_JSON must be valid JSON"
  end

  def configure_dispatcher_reporting(env)
    raw_url = env["BROKER_DISPATCHER_URL"].to_s.strip
    return if raw_url.empty?

    if raw_url.start_with?("unix:")
      path = raw_url.delete_prefix("unix://")
      unless %r{\A(?:/[A-Za-z0-9._-]+)+\z}.match?(path) && (path.split("/") & %w[. ..]).empty?
        raise ArgumentError, "BROKER_DISPATCHER_URL must use unix:/// with an absolute socket path"
      end
      @dispatcher_socket = path.freeze
      @dispatcher_uri = URI("http://localhost/").freeze
    else
      uri = URI.parse(raw_url)
      secure = uri.is_a?(URI::HTTPS) || (uri.is_a?(URI::HTTP) && %w[127.0.0.1 ::1].include?(uri.hostname))
      unless secure && uri.host.present? && ["", "/"].include?(uri.path) && !uri.userinfo && !uri.query && !uri.fragment
        raise ArgumentError, "BROKER_DISPATCHER_URL must be an HTTPS or loopback HTTP origin"
      end
      uri.path = "/"
      @dispatcher_uri = uri.freeze
    end

    @dispatcher_usage_token = if env.key?("BROKER_DISPATCHER_USAGE_TOKEN") && !env["BROKER_DISPATCHER_USAGE_TOKEN"].to_s.strip.empty?
      service_token(env, "BROKER_DISPATCHER_USAGE_TOKEN")
    else
      @dispatcher_token
    end
  end

  def service_token(env, name)
    value = required(env, name)
    raise ArgumentError, "#{name} must be a bearer token of at least 32 characters" unless TOKEN.match?(value) && value.bytesize >= 32
    value
  end

  def provisioner_uri_for(origin)
    uri = URI.parse(origin)
    if uri.scheme == "unix"
      raise ArgumentError, "Invalid Provisioner socket" unless origin.match?(%r{\Aunix:///[a-zA-Z0-9._/-]+\z}) && uri.path.start_with?("/") && uri.host.to_s.empty?
      return uri
    end
    secure = uri.is_a?(URI::HTTPS) || (uri.is_a?(URI::HTTP) && %w[127.0.0.1 ::1].include?(uri.hostname))
    unless secure && uri.host.present? && ["", "/"].include?(uri.path) && !uri.userinfo && !uri.query && !uri.fragment
      raise ArgumentError, "BROKER_PROVISIONER_URL must be an HTTPS or loopback HTTP origin"
    end
    uri.path = "/v1/sandboxes"
    uri
  end

  def read_key(env, name, private_key:)
    pem = File.read(required(env, name)).strip
    marker = private_key ? "PRIVATE KEY" : "PUBLIC KEY"
    unless pem.start_with?("-----BEGIN #{marker}-----\n") && pem.end_with?("\n-----END #{marker}-----")
      raise ArgumentError, "#{name} must contain a PEM #{marker}"
    end
    key = OpenSSL::PKey.read(pem)
    raise ArgumentError, "#{name} must contain an Ed25519 #{marker}" unless key.oid == "ED25519"
    key
  end
end
