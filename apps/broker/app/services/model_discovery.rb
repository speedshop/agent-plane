require "json"
require "net/http"
require "uri"

class ModelDiscovery
  include ModelRouteEndpoints

  CACHE_TTL_SECONDS = 300
  FAILURE_CACHE_TTL_SECONDS = 30
  CONNECT_TIMEOUT_SECONDS = 3
  READ_TIMEOUT_SECONDS = 5
  MAX_RESPONSE_BYTES = 2 * 1024 * 1024

  DEFAULT_MODELS_URLS = {
    "baseten" => "https://inference.baseten.co/v1/models",
    "openai" => "https://api.openai.com/v1/models",
    "vercel" => "https://ai-gateway.vercel.sh/v1/models",
    "vercel-ai-gateway" => "https://ai-gateway.vercel.sh/v1/models",
    "anthropic" => "https://api.anthropic.com/v1/models",
    "google" => "https://generativelanguage.googleapis.com/v1beta/models",
    "google-api" => "https://generativelanguage.googleapis.com/v1beta/models"
  }.freeze

  PROVIDER_ENV_ALIASES = {
    "vercel-ai-gateway" => %w[vercel],
    "google-api" => %w[google]
  }.freeze

  ANTHROPIC_PROVIDERS = %w[anthropic].freeze
  VERTEX_MAX_PAGES = 10
  GOOGLE_PROVIDERS = %w[google google-api].freeze
  ANTHROPIC_VERSION = "2023-06-01".freeze
  CODEX_VERSION = HarnessProfile::ADAPTERS.fetch("codex").fetch("package_version")
  CODEX_MODELS_URL = "https://chatgpt.com/backend-api/codex/models?client_version=#{CODEX_VERSION}".freeze
  CODEX_USER_AGENT = "codex_cli_rs/#{CODEX_VERSION}".freeze

  NON_CHAT_PATTERNS = [
    /\Awhisper(?:[-_.]|\z)/i,
    /\Atts(?:[-_.]|\z)/i,
    /\Adall-e(?:[-_.]|\z)/i,
    /\Atext-embedding(?:[-_.]|\z)/i,
    /\Aembedding(?:[-_.]|\z)/i,
    /\Aomni-moderation(?:[-_.]|\z)/i,
    /\Atext-moderation(?:[-_.]|\z)/i,
    /\Amoderation(?:[-_.]|\z)/i,
    /\Ababbage(?:[-_.]|\z)/i,
    /\Adavinci(?:[-_.]|\z)/i,
    /\Adecision-models\//i,
    /\Aimagen(?:[-_.]|\z)/i,
    /\Aveo(?:[-_.]|\z)/i,
    /\Aaqa\z/i
  ].freeze

  SANITIZED_ROUTE_KEYS = %w[name provider inference_provider billing priority inference_policies allowed_harnesses status active].freeze

  class Cache
    def initialize(ttl: CACHE_TTL_SECONDS, failure_ttl: FAILURE_CACHE_TTL_SECONDS)
      @ttl = ttl
      @failure_ttl = failure_ttl
      @mutex = Mutex.new
      @entries = {}
      @generation = 0
      @discovered = {}
    end

    def fetch(key, now: Time.now.to_f)
      @mutex.synchronize do
        entry = @entries[key]
        return entry[:models] if entry && now < entry[:expires_at]
      end
      nil
    end

    def store(key, models, now: Time.now.to_f)
      @mutex.synchronize do
        @entries[key] = {models: models.dup.freeze, expires_at: now + @ttl}
        @generation += 1
        @discovered.clear
      end
    end

    def store_failure(key, now: Time.now.to_f)
      @mutex.synchronize do
        previous = @entries[key]
        preserved = previous && !previous[:models].empty? ? previous[:models] : [].freeze
        @entries[key] = {models: preserved, expires_at: now + @failure_ttl}
        @generation += 1
        @discovered.clear
        preserved
      end
    end

    def fetch_discovered(key, now: Time.now.to_f)
      @mutex.synchronize do
        entry = @discovered[key]
        return entry[:value] if entry && now < entry[:expires_at] && entry[:generation] == @generation
      end
      nil
    end

    def store_discovered(key, value, ttl: 15, now: Time.now.to_f)
      @mutex.synchronize do
        max_exp = now + [ttl, @ttl, @failure_ttl].min
        @entries.each_value { |e| max_exp = e[:expires_at] if e[:expires_at] < max_exp }
        @discovered[key] = {value: value, expires_at: max_exp, generation: @generation}
      end
    end

    def clear!
      @mutex.synchronize do
        @entries.clear
        @generation += 1
        @discovered.clear
      end
    end
  end

  def initialize(settings, env: nil, cache: nil, models_dev: nil)
    @settings = settings
    @env = env || settings.route_env || {}
    @cache = cache || settings.model_discovery_cache
    @models_dev = models_dev || ModelsDevCatalog.default
  end

  def discover(compartment: nil, force_refresh: false)
    target_compartment = compartment.nil? || compartment.empty? ? @settings.compartment : compartment
    routes_map = build_routes_map(target_compartment)
    active_routes = routes_map.select { |_name, route| route_active?(route) }

    memo_key = nil
    unless force_refresh
      memo_key = [target_compartment, routes_map.hash, @env.hash]
      cached_result = @cache.fetch_discovered(memo_key)
      return cached_result if cached_result
    end

    live_by_route = fetch_live_models_for_routes(active_routes, force_refresh: force_refresh)
    derived_by_route = discover_non_api_key_routes(active_routes, live_by_route)
    merged_models = merge_models(active_routes, live_by_route, derived_by_route)

    result = {
      "routes" => sanitize_routes(routes_map),
      "models" => merged_models
    }
    @cache.store_discovered(memo_key, result) if memo_key
    result
  end

  def self.build_routes_map(settings:, compartment:)
    merged = {}
    if settings.catalog
      settings.catalog.routes.each do |name, entry|
        merged[name] = entry.merge("name" => name)
      end
    end

    if ActiveRecord::Base.connection.data_source_exists?("model_routes")
      ModelRoute.for_compartment(compartment).ordered.each do |record|
        base = merged[record.name] || {}
        merged[record.name] = base.merge(record.to_api_hash)
      end
    end

    merged
  end

  def list_active_routes(compartment: nil)
    target_compartment = compartment.nil? || compartment.empty? ? @settings.compartment : compartment
    db_routes_by_name = if ActiveRecord::Base.connection.data_source_exists?("model_routes")
      ModelRoute.for_compartment(target_compartment).ordered.index_by(&:name)
    else
      {}
    end

    routes_map = build_routes_map(target_compartment)
    routes_map.each_with_object([]) do |(name, route), out|
      next unless route_active?(route)

      if db_routes_by_name.key?(name)
        out << db_routes_by_name[name].to_api_hash
        next
      end

      provider = route["provider"] || route["inference_provider"] || name
      auth_mode = determine_auth_mode(route, provider)
      next unless catalog_route_configured?(name, provider, route, auth_mode)

      out << {
        "name" => name,
        "compartment" => target_compartment,
        "provider" => provider,
        "billing" => billing_for_route(route, auth_mode),
        "priority" => route["priority"].is_a?(Integer) ? route["priority"] : 100,
        "inference_policies" => Array(route["inference_policies"]),
        "allowed_harnesses" => Array(route["allowed_harnesses"]),
        "secret_configured" => auth_mode == "api_key",
        "status" => "active",
        "source" => "catalog",
        "revoked_at" => nil,
        "created_at" => nil,
        "updated_at" => nil
      }
    end.sort_by { |entry| [entry["priority"].to_i, entry["name"].to_s] }
  end

  def discovered_route_names_for(model_id, compartment: nil)
    result = discover(compartment: compartment)
    result["models"].filter_map { |entry| entry["route"] if entry["id"] == model_id }.uniq
  end

  def self.non_chat_model?(model_id)
    return true unless model_id.is_a?(String) && !model_id.empty?

    leaf = model_id.include?("/") ? model_id.split("/", 2).last : model_id
    NON_CHAT_PATTERNS.any? { |pattern| pattern.match?(model_id) || pattern.match?(leaf) }
  end

  private

  def build_routes_map(compartment)
    self.class.build_routes_map(settings: @settings, compartment: compartment)
  end

  def catalog_route_configured?(name, provider, route, auth_mode)
    case auth_mode
    when "none"
      !resolve_models_url(name, provider, route).nil?
    when "api_key"
      !resolve_api_key(name, provider).nil?
    when "oauth_egress"
      !read_oauth_secret(name, provider).nil?
    else
      false
    end
  end

  def billing_for_route(route, auth_mode)
    explicit = non_empty(route["billing"])
    return explicit if explicit

    case auth_mode
    when "none"
      "none"
    when "api_key"
      "api_key"
    else
      "subscription"
    end
  end

  def route_active?(route)
    route.is_a?(Hash) && route["status"] != "revoked" && route["active"] != false
  end

  def sanitize_routes(routes_map)
    routes_map.each_with_object({}) do |(name, route), out|
      next unless route.is_a?(Hash)

      sanitized = route.slice(*SANITIZED_ROUTE_KEYS)
      sanitized["name"] ||= name
      sanitized["status"] ||= route_active?(route) ? "active" : "revoked"
      out[name] = sanitized
    end
  end

  def fetch_live_models_for_routes(active_routes, force_refresh: false)
    targets = []
    results = {}

    active_routes.each do |name, route|
      provider = route["provider"] || route["inference_provider"]
      auth_mode = determine_auth_mode(route, provider)
      codex_route = ModelRouteResolver.codex_responses_route?(route_name: name, provider: provider, auth_mode: auth_mode)

      if auth_mode == "api_key"
        models_url = resolve_models_url(name, provider, route)
        next unless models_url

        credential = resolve_api_key(name, provider)
        next unless credential
      elsif auth_mode == "none"
        models_url = resolve_models_url(name, provider, route)
        next unless models_url

        credential = nil
      elsif codex_route
        models_url = resolve_codex_models_url(name, route)
        next unless models_url

        raw = read_oauth_secret(name, provider)
        credential = ChatgptOauthAuth.resolve_bearer_token(raw, route_name: name, env: @env)
        next unless credential
      else
        next
      end

      cache_key = "#{name}|#{models_url}"
      cached = force_refresh ? nil : @cache.fetch(cache_key)
      if !cached.nil?
        results[name] = cached unless cached.empty? && codex_route
      else
        target = {name: name, provider: provider, models_url: models_url, api_key: credential, codex: codex_route, cache_key: cache_key}
        if google_vertex?(name, provider)
          base = configured_upstream(name, provider, route)
          target[:vertex_project] = base.to_s[%r{/projects/([a-zA-Z0-9.-]+)/locations/}, 1]
        end
        targets << target
      end
    end

    if targets.size <= 1
      targets.each do |target|
        models = fetch_upstream_models(target)
        if models
          @cache.store(target[:cache_key], models)
          results[target[:name]] = models
        else
          preserved = @cache.store_failure(target[:cache_key])
          results[target[:name]] = preserved unless preserved.empty?
        end
      end
    else
      threads = targets.map do |target|
        Thread.new do
          models = fetch_upstream_models(target)
          [target, models]
        end
      end
      threads.each do |thread|
        target, models = thread.value
        if models
          @cache.store(target[:cache_key], models)
          results[target[:name]] = models
        else
          preserved = @cache.store_failure(target[:cache_key])
          results[target[:name]] = preserved unless preserved.empty?
        end
      end
    end

    results
  end

  def fetch_upstream_models(target)
    uri = URI.parse(target[:models_url])
    return nil unless uri.is_a?(URI::HTTP) || uri.is_a?(URI::HTTPS)

    if google_vertex?(target[:name], target[:provider])
      return nil unless uri.is_a?(URI::HTTPS) || %w[127.0.0.1 ::1 localhost].include?(uri.hostname)
      return nil if uri.userinfo || uri.fragment

      return fetch_vertex_models(uri, target)
    end

    headers = build_headers(target[:provider], target[:api_key], codex: target[:codex])
    parsed = fetch_models_page(uri, target, headers)
    extract_upstream_models(parsed, target[:provider], codex: target[:codex])
  rescue StandardError => error
    Rails.logger.warn("model discovery failed route=#{target[:name]} provider=#{target[:provider]} error=#{error.class}")
    nil
  end

  def fetch_vertex_models(uri, target)
    token = GoogleVertexAuth.resolve_bearer_token(target[:api_key], env: @env)
    return nil unless token

    headers = {"Authorization" => "Bearer #{token}", "Accept" => "application/json"}
    headers["x-goog-user-project"] = target[:vertex_project] if target[:vertex_project]
    query = URI.decode_www_form(uri.query.to_s).to_h
    entries = []
    tokens = {}
    VERTEX_MAX_PAGES.times do |index|
      page = fetch_models_page(uri, target, headers)
      return nil unless page.is_a?(Hash)
      return extract_upstream_models(page, target[:provider]) if index.zero? && !page.key?("publisherModels")

      models = page["publisherModels"]
      return nil unless models.is_a?(Array)

      entries.concat(models.filter_map { |model| vertex_chat_model(model) })

      next_token = page["nextPageToken"]
      if next_token.nil? || next_token == ""
        result = extract_upstream_models({"data" => entries}, target[:provider])
        Rails.logger.info("model discovery route=#{target[:name]} count=#{result.size}")
        return result
      end
      return nil unless next_token.is_a?(String) && !tokens[next_token]

      tokens[next_token] = true
      uri.query = URI.encode_www_form(query.merge("pageToken" => next_token))
    end
    nil
  end

  def vertex_chat_model(model)
    return unless model.is_a?(Hash) && model["name"].is_a?(String)

    id = model["name"][%r{\Apublishers/google/models/(gemini-[^/@]+)(?:@\d+)?\z}, 1]
    return if !id || id.match?(/-(?:embedding|tts|live|image|transcribe)(?:-|$)/)

    {"id" => id}
  end

  def fetch_models_page(uri, target, headers)
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = uri.scheme == "https"
    http.open_timeout = CONNECT_TIMEOUT_SECONDS
    http.read_timeout = READ_TIMEOUT_SECONDS
    http.write_timeout = READ_TIMEOUT_SECONDS if http.respond_to?(:write_timeout=)

    request = Net::HTTP::Get.new(uri.request_uri)
    headers.each { |k, v| request[k] = v }

    body = +"".b
    status = nil
    http.start do |conn|
      conn.request(request) do |response|
        status = response.code.to_i
        unless status == 200
          Rails.logger.warn("model discovery rejected route=#{target[:name]} provider=#{target[:provider]} status=#{status}") if defined?(Rails) && Rails.respond_to?(:logger) && Rails.logger
          return nil
        end

        response.read_body do |chunk|
          return nil if body.bytesize + chunk.bytesize > MAX_RESPONSE_BYTES
          body << chunk
        end
      end
    end

    return nil unless body.force_encoding(Encoding::UTF_8).valid_encoding?

    JSON.parse(body, allow_comments: false, max_nesting: 16)
  end

  def build_headers(provider, api_key, codex: false)
    return {"Accept" => "application/json"} if api_key.nil? || api_key.empty?

    if codex
      {
        "Authorization" => "Bearer #{api_key}",
        "Accept" => "application/json",
        "User-Agent" => CODEX_USER_AGENT
      }
    elsif ANTHROPIC_PROVIDERS.include?(provider)
      {
        "x-api-key" => api_key,
        "anthropic-version" => ANTHROPIC_VERSION,
        "Accept" => "application/json"
      }
    elsif GOOGLE_PROVIDERS.include?(provider)
      {
        "x-goog-api-key" => api_key,
        "Accept" => "application/json"
      }
    else
      {
        "Authorization" => "Bearer #{api_key}",
        "Accept" => "application/json"
      }
    end
  end

  def extract_upstream_models(parsed, provider, codex: false)
    return nil unless parsed.is_a?(Hash)

    raw_items = if GOOGLE_PROVIDERS.include?(provider)
      list = parsed["models"]
      return nil unless list.is_a?(Array)

      list.filter_map do |item|
        next unless item.is_a?(Hash)

        methods = item["supportedGenerationMethods"]
        next if methods.is_a?(Array) && !methods.empty? && !methods.include?("generateContent")

        raw_name = item["name"] || item["id"]
        next unless raw_name.is_a?(String)

        id = raw_name.delete_prefix("models/")
        levels = extract_upstream_thinking_levels(item)
        levels ? {"id" => id, "thinking_levels" => levels} : {"id" => id}
      end
    elsif codex
      list = parsed["models"] || parsed["data"]
      return nil unless list.is_a?(Array)

      list.filter_map do |item|
        if item.is_a?(Hash)
          next if item["supported_in_api"] == false
          next if item["visibility"] == "hide"

          id = item["slug"] || item["id"] || item["name"]
          next unless id.is_a?(String)

          levels = extract_upstream_thinking_levels(item)
          levels ? {"id" => id, "thinking_levels" => levels} : {"id" => id}
        elsif item.is_a?(String)
          {"id" => item}
        end
      end
    else
      list = parsed["data"] || parsed["models"]
      return nil unless list.is_a?(Array)

      list.filter_map do |item|
        if item.is_a?(Hash)
          id = item["id"] || item["name"]
          next unless id.is_a?(String)

          levels = extract_upstream_thinking_levels(item)
          levels ? {"id" => id, "thinking_levels" => levels} : {"id" => id}
        elsif item.is_a?(String)
          {"id" => item}
        end
      end
    end

    seen = {}
    raw_items.each_with_object([]) do |entry, out|
      id = entry["id"]
      next unless id.is_a?(String) && ModelRouteResolver::MODEL_ID_PATTERN.match?(id)
      next if self.class.non_chat_model?(id)
      next if seen[id]

      seen[id] = true
      out << entry
    end
  end

  def extract_upstream_thinking_levels(item)
    return nil unless item.is_a?(Hash)

    levels = []
    if item["supported_reasoning_levels"].is_a?(Array)
      item["supported_reasoning_levels"].each do |entry|
        val = entry.is_a?(Hash) ? entry["effort"] : entry
        next unless val.is_a?(String)

        cleaned = val.strip
        levels << cleaned unless cleaned.empty?
      end
    end
    if levels.empty? && item["thinking_levels"].is_a?(Array)
      item["thinking_levels"].each do |val|
        next unless val.is_a?(String)

        cleaned = val.strip
        levels << cleaned unless cleaned.empty?
      end
    end
    if levels.empty? && item["reasoning_options"].is_a?(Array)
      item["reasoning_options"].each do |entry|
        if entry.is_a?(String)
          cleaned = entry.strip
          levels << cleaned unless cleaned.empty?
        elsif entry.is_a?(Hash) && (entry["type"].nil? || entry["type"].to_s == "effort") && entry["values"].is_a?(Array)
          entry["values"].each do |val|
            next unless val.is_a?(String)

            cleaned = val.strip
            levels << cleaned unless cleaned.empty?
          end
        end
      end
    end

    if levels.empty? && item.dig("meta", "llamaswap", "reasoning", "efforts").is_a?(Array)
      item.dig("meta", "llamaswap", "reasoning", "efforts").each do |val|
        next unless val.is_a?(String)

        cleaned = val.strip
        levels << cleaned unless cleaned.empty?
      end
    end

    levels.uniq!
    levels.empty? ? nil : levels
  end

  def normalize_discovered_entry(raw)
    if raw.is_a?(Hash)
      [raw["id"], raw["thinking_levels"]]
    else
      [raw, nil]
    end
  end

  def discover_non_api_key_routes(active_routes, live_by_route)
    live_by_provider = Hash.new { |h, k| h[k] = [] }
    live_by_route.each do |route_name, entries|
      route = active_routes[route_name]
      next unless route.is_a?(Hash)

      ids = entries.filter_map { |e| e.is_a?(Hash) ? e["id"] : e }
      [route["inference_provider"], route["provider"]].compact.uniq.each do |prov|
        live_by_provider[prov.to_s.downcase].concat(ids)
      end
    end
    live_by_provider.transform_values!(&:uniq)

    derived = {}
    active_routes.each do |route_name, route|
      next if live_by_route.key?(route_name)

      provider = route["provider"] || route["inference_provider"]
      next if %w[api_key none].include?(determine_auth_mode(route, provider))

      providers = route_discovery_providers(route)
      next if providers.empty?

      ids = []
      providers.each do |prov|
        ids.concat(live_by_provider[prov.to_s.downcase])
        if @models_dev
          ids.concat(@models_dev.models_for_provider(prov))
        end
      end

      filtered = ids.uniq
        .select { |id| id.is_a?(String) && ModelRouteResolver::MODEL_ID_PATTERN.match?(id) }
        .reject { |id| self.class.non_chat_model?(id) }
      derived[route_name] = filtered unless filtered.empty?
    end
    derived
  end

  def route_discovery_providers(route)
    return [] unless route.is_a?(Hash)

    explicit = route["models_providers"]
    if explicit.is_a?(Array) && !explicit.empty?
      return explicit.select { |v| v.is_a?(String) && !v.strip.empty? }.map(&:strip).uniq
    end

    [route["inference_provider"], route["provider"]]
      .select { |v| v.is_a?(String) && !v.strip.empty? }
      .map(&:strip)
      .uniq
  end

  def merge_models(active_routes, live_by_route, derived_by_route = {})
    catalog_models = @settings.catalog ? @settings.catalog.models : []

    exact_catalog = {}
    metadata_by_id = {}
    catalog_models.each do |entry|
      id = entry["id"]
      route = entry["route"]
      exact_catalog[[id, route]] ||= entry
      metadata_by_id[id] ||= entry
    end

    merged = []
    seen = {}

    active_routes.each do |route_name, route|
      discovered_entries = live_by_route[route_name] || derived_by_route[route_name]
      next unless discovered_entries

      source_label = live_by_route.key?(route_name) ? "live" : "discovered"
      route_harnesses = route["allowed_harnesses"].is_a?(Array) && !route["allowed_harnesses"].empty? ? route["allowed_harnesses"] : nil

      discovered_entries.each do |raw_entry|
        model_id, upstream_thinking_levels = normalize_discovered_entry(raw_entry)
        next unless route_allows_model?(route, model_id)

        key = [model_id, route_name]
        next if seen[key]
        seen[key] = true

        exact = exact_catalog[key]
        meta = exact || metadata_by_id[model_id]

        entry = {
          "id" => model_id,
          "route" => route_name,
          "source" => source_label
        }

        harnesses = if exact && exact["harnesses"].is_a?(Array) && !exact["harnesses"].empty?
          exact["harnesses"]
        else
          route_harnesses
        end
        entry["harnesses"] = harnesses if harnesses

        thinking_levels = if meta && meta["thinking_levels"].is_a?(Array) && !meta["thinking_levels"].empty?
          meta["thinking_levels"]
        elsif upstream_thinking_levels.is_a?(Array) && !upstream_thinking_levels.empty?
          upstream_thinking_levels
        else
          models_dev_thinking_levels(route, model_id)
        end
        entry["thinking_levels"] = thinking_levels if thinking_levels && !thinking_levels.empty?

        if meta && meta["tags"].is_a?(Array) && !meta["tags"].empty?
          entry["tags"] = meta["tags"]
        end

        merged << entry
      end
    end

    catalog_models.each do |entry|
      route_name = entry["route"]
      next unless active_routes.key?(route_name)
      next unless route_allows_model?(active_routes[route_name], entry["id"])

      key = [entry["id"], route_name]
      next if seen[key]
      seen[key] = true

      merged << entry.merge("source" => "catalog")
    end

    merged
  end

  def models_dev_thinking_levels(route, model_id)
    return nil unless @models_dev && route.is_a?(Hash)

    providers = route_discovery_providers(route)
    providers.each do |prov|
      meta = @models_dev.lookup(provider: prov, model_id: model_id)
      opts = meta && meta["reasoning_options"]
      return opts if opts.is_a?(Array) && !opts.empty?
    end
    nil
  end

  def route_allows_model?(route, model_id)
    return true unless route.is_a?(Hash)

    allowed = route["allowed_models"]
    return true unless allowed.is_a?(Array) && !allowed.empty?

    allowed.any? { |pattern| pattern.is_a?(String) && File.fnmatch?(pattern, model_id.to_s, File::FNM_CASEFOLD) }
  end

  def determine_auth_mode(route, provider)
    explicit = route["auth_mode"]
    return explicit if explicit.is_a?(String) && !explicit.empty?

    billing = route["billing"]
    return "api_key" if billing == "api_key"

    if billing == "subscription"
      return "first_party_passthrough" if ModelRouteResolver::FIRST_PARTY_PASSTHROUGH_PROVIDERS.include?(provider)
      return "host_auth" if ModelRouteResolver::HOST_AUTH_PROVIDERS.include?(provider)
      return "oauth_egress"
    end

    "api_key"
  end

  def resolve_models_url(name, provider, route)
    explicit = non_empty(route["models_url"])
    return explicit if explicit

    env_route_url = non_empty(@env["BROKER_ROUTE_#{env_slug(name)}_MODELS_URL"])
    return env_route_url if env_route_url

    provider_keys = [provider, *Array(PROVIDER_ENV_ALIASES[provider])].compact
    provider_keys.each do |candidate|
      env_provider_url = non_empty(@env["BROKER_#{env_slug(candidate)}_MODELS_URL"])
      return env_provider_url if env_provider_url
    end

    base = configured_upstream(name, provider, route)
    return DEFAULT_MODELS_URLS[provider] unless base

    uri = URI.parse(base)
    secure = uri.is_a?(URI::HTTPS) || (uri.is_a?(URI::HTTP) && %w[127.0.0.1 ::1 localhost].include?(uri.hostname))
    return nil unless secure && uri.hostname.present? && !uri.userinfo && !uri.fragment

    clean_path = uri.path.chomp("/")
    uri.path = if google_vertex?(name, provider)
      uri.query = URI.encode_www_form(pageSize: 100, fields: "nextPageToken,publisherModels(name)")
      "/v1beta1/publishers/google/models"
    elsif GOOGLE_PROVIDERS.include?(provider) && clean_path.match?(%r{/v1beta(?:/openai(?:/chat/completions)?)?$})
      clean_path.sub(%r{/v1beta.*$}, "/v1beta/models")
    elsif clean_path.empty?
      "/v1/models"
    elsif clean_path.end_with?("/v1")
      "#{clean_path}/models"
    elsif clean_path.end_with?("/v1/chat/completions")
      "#{clean_path.delete_suffix("/chat/completions")}/models"
    elsif clean_path.end_with?("/v1/responses")
      "#{clean_path.delete_suffix("/responses")}/models"
    elsif clean_path.end_with?("/v1/messages")
      "#{clean_path.delete_suffix("/messages")}/models"
    else
      "#{clean_path}/v1/models"
    end
    uri.to_s
  rescue URI::InvalidURIError
    nil
  end

  def resolve_api_key(name, provider)
    return google_vertex_credential(name, provider) if google_vertex?(name, provider)

    provider_keys = [provider, *Array(PROVIDER_ENV_ALIASES[provider])].compact
    file_keys = ["BROKER_ROUTE_#{env_slug(name)}_API_KEY_FILE"] +
      provider_keys.map { |candidate| "BROKER_#{env_slug(candidate)}_API_KEY_FILE" }
    value_keys = ["BROKER_ROUTE_#{env_slug(name)}_API_KEY"] +
      provider_keys.map { |candidate| "BROKER_#{env_slug(candidate)}_API_KEY" }

    read_secret_value(file_keys: file_keys, value_keys: value_keys)
  end

  def resolve_codex_models_url(name, route)
    explicit = non_empty(route["models_url"])
    return explicit if explicit

    env_route_url = non_empty(@env["BROKER_ROUTE_#{env_slug(name)}_MODELS_URL"])
    return env_route_url if env_route_url

    env_chatgpt_url = non_empty(@env["BROKER_CHATGPT_MODELS_URL"])
    return env_chatgpt_url if env_chatgpt_url

    return nil if defined?(Rails) && Rails.respond_to?(:env) && Rails.env.test?

    CODEX_MODELS_URL
  end

  def read_oauth_secret(name, provider)
    provider_keys = [provider, *Array(PROVIDER_ENV_ALIASES[provider])].compact
    file_keys = ["BROKER_ROUTE_#{env_slug(name)}_OAUTH_TOKEN_FILE"] +
      provider_keys.map { |candidate| "BROKER_#{env_slug(candidate)}_OAUTH_TOKEN_FILE" }
    value_keys = ["BROKER_ROUTE_#{env_slug(name)}_OAUTH_TOKEN"] +
      provider_keys.map { |candidate| "BROKER_#{env_slug(candidate)}_OAUTH_TOKEN" }

    read_secret_value(file_keys: file_keys, value_keys: value_keys)
  end
end
