class ModelRouteResolver
  class InvalidRequest < StandardError; end
  class RouteNotAllowed < StandardError; end
  class RoutesExhausted < StandardError; end

  SUPPORTED_HARNESSES = TemplateCatalog::SUPPORTED_HARNESSES
  MODEL_ID_PATTERN = /\A[a-zA-Z0-9][a-zA-Z0-9_.:\/-]{0,199}\z/
  FIRST_PARTY_PASSTHROUGH_PROVIDERS = %w[claude claude-code anthropic].freeze
  HOST_AUTH_PROVIDERS = %w[agy].freeze
  ANTHROPIC_API_KEY_PROVIDERS = %w[anthropic claude claude-code].freeze

  DEFAULT_UPSTREAM_URLS = {
    "anthropic" => "https://api.anthropic.com/v1/messages",
    "claude" => "https://api.anthropic.com/v1/messages",
    "claude-code" => "https://api.anthropic.com/v1/messages",
    "openai" => "https://api.openai.com/v1/chat/completions",
    "chatgpt" => "https://chatgpt.com/backend-api/codex/responses",
    "baseten" => "https://inference.baseten.co/v1/chat/completions",
    "google" => "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
    "google-api" => "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
    "openrouter" => "https://openrouter.ai/api/v1/chat/completions",
    "vercel" => "https://ai-gateway.vercel.sh/v1/chat/completions",
    "vercel-ai-gateway" => "https://ai-gateway.vercel.sh/v1/chat/completions"
  }.freeze

  def self.codex_responses_route?(route_name:, provider:, auth_mode:)
    route_name == "chatgpt" || provider == "chatgpt" || (auth_mode == "oauth_egress" && provider == "openai")
  end

  def self.claude_oauth_route?(provider:, auth_mode:)
    ANTHROPIC_API_KEY_PROVIDERS.include?(provider) && %w[oauth_egress first_party_passthrough].include?(auth_mode)
  end

  def initialize(settings, env: nil)
    @settings = settings
    @env = env || settings.route_env || {}
  end

  def resolve!(harness: nil, model_id: nil, inference_policy: nil, compartment: nil, exclude_routes: nil, harness_id: nil, session_id: nil, template: nil, allowed_routes: nil, include_sealed_auth: false)
    excluded = normalize_exclude_routes(exclude_routes)
    ordered_routes = normalize_allowed_routes(allowed_routes)

    if !harness_id.nil? || !session_id.nil?
      harness, model_id, inference_policy, compartment, lease_routes = resolve_from_lease!(
        harness_id: harness_id,
        session_id: session_id,
        harness: harness,
        model_id: model_id,
        inference_policy: inference_policy,
        compartment: compartment
      )
      ordered_routes = lease_routes if ordered_routes.empty? && !lease_routes.empty?
    else
      compartment = normalize_compartment(compartment)
    end

    if !template.nil? && !template.empty?
      template_routes = resolve_template_routes!(template)
      ordered_routes = template_routes if ordered_routes.empty?
    end

    validate_inputs!(harness: harness, model_id: model_id, inference_policy: inference_policy)
    policy = inference_policy.nil? || inference_policy.empty? ? "unrestricted" : inference_policy

    merged_routes = build_routes_map(compartment)
    candidates = gather_candidates(merged_routes, harness: harness, model_id: model_id, compartment: compartment)

    eligible = candidates.filter_map do |candidate|
      evaluate_candidate(candidate, harness: harness, policy: policy)
    end

    if !ordered_routes.empty?
      eligible = eligible.select { |item| ordered_routes.include?(item[:name]) }
    end

    if eligible.empty?
      raise RouteNotAllowed, "no eligible route for harness=#{harness} model=#{model_id} policy=#{policy}"
    end

    ordered = if !ordered_routes.empty?
      eligible.sort_by { |item| ordered_routes.index(item[:name]) }
    else
      eligible.sort_by { |item| [item[:priority], item[:name]] }
    end
    remaining = ordered.reject { |item| excluded.include?(item[:name]) }

    if remaining.empty?
      raise RoutesExhausted, "all eligible routes exhausted for harness=#{harness} model=#{model_id}"
    end

    winner = remaining.first
    route = winner[:route]
    provider = route["provider"] || route["inference_provider"]
    billing = route["billing"]
    auth_mode = winner[:auth_mode]
    raw_auth_header = resolve_auth_header(winner[:name], provider, auth_mode)

    result = {
      "route_name" => winner[:name],
      "provider" => provider,
      "billing" => billing,
      "upstream_url" => resolve_upstream_url(winner[:name], provider, route, auth_mode),
      "upstream_model" => resolve_upstream_model(winner[:name], provider, winner[:upstream_model] || model_id),
      "credential_configured" => auth_mode == "none" || raw_auth_header.present?,
      "auth_mode" => auth_mode,
      "allowed_harnesses" => winner[:allowed_harnesses],
      "priority" => winner[:priority]
    }
    result["sealed_auth_header"] = raw_auth_header ? SealedSecret.new(raw_auth_header) : nil if include_sealed_auth
    result
  end

  def resolve_internal!(**kwargs)
    resolve!(**kwargs, include_sealed_auth: true)
  end

  def refresh_oauth_auth_header(route_name:, provider:, auth_mode:)
    return nil unless self.class.codex_responses_route?(route_name: route_name, provider: provider, auth_mode: auth_mode)

    raw = read_oauth_secret(route_name, provider)
    return nil unless raw

    token = ChatgptOauthAuth.resolve_bearer_token(raw, route_name: route_name, env: @env, force_refresh: true)
    return nil unless token

    SealedSecret.new("Authorization: Bearer #{token}")
  end

  def inspect_oauth_route_credentials(compartment:, names: nil, now: Time.current)
    merged_routes = build_routes_map(compartment)
    name_filter = names.is_a?(Array) && !names.empty? ? names.to_set : nil
    entries = []

    merged_routes.keys.sort.each do |route_name|
      route = merged_routes[route_name]
      next unless route.is_a?(Hash)
      next if route["status"] == "revoked" || route["active"] == false

      auth_mode = determine_auth_mode(route)
      next unless %w[oauth_egress first_party_passthrough].include?(auth_mode)

      entry_name = "route:#{route_name}"
      next if name_filter && !name_filter.include?(entry_name) && !name_filter.include?(route_name)

      provider = (route["provider"] || route["inference_provider"] || route_name).to_s
      raw = read_oauth_secret(route_name, provider)
      next unless raw

      info = if self.class.codex_responses_route?(route_name: route_name, provider: provider, auth_mode: auth_mode)
        ChatgptOauthAuth.inspect_credential(raw, route_name: route_name, now: now)
      else
        exp = ChatgptOauthAuth.decode_jwt_exp(raw)
        {
          expired: exp.present? && exp <= now.to_i,
          refreshable: false,
          expires_at: exp ? Time.at(exp).utc : nil,
          refresh_error: nil
        }
      end
      next unless info

      findings = []
      if info[:expired]
        detail = info[:refreshable] ? "refresh failed" : "no refresh token configured"
        findings << "route '#{route_name}' OAuth token is expired (#{detail})"
      end
      if info[:refresh_error].present? && !info[:expired]
        findings << "route '#{route_name}' OAuth token refresh failed: #{info[:refresh_error]}"
      end

      entries << {
        "name" => entry_name,
        "provider" => provider,
        "kind" => "route_oauth",
        "status" => findings.empty? ? "ok" : "issue",
        "expired" => info[:expired],
        "missing_scopes" => [],
        "over_privileged_scopes" => [],
        "actual_scopes" => [],
        "required_scopes" => [],
        "introspection_checked" => true,
        "introspection_error" => info[:refresh_error],
        "findings" => findings
      }
    end

    entries
  end

  private

  def normalize_exclude_routes(raw)
    return [] if raw.nil?
    unless raw.is_a?(Array) && raw.all? { |item| item.is_a?(String) && !item.empty? && item.length <= ModelRoute::MAX_NAME_LENGTH }
      raise InvalidRequest, "exclude_routes must be an array of route names"
    end

    raw.uniq
  end

  def normalize_allowed_routes(raw)
    return [] if raw.nil?
    unless raw.is_a?(Array) && raw.all? { |item| item.is_a?(String) && !item.empty? && item.length <= ModelRoute::MAX_NAME_LENGTH }
      raise InvalidRequest, "allowed_routes must be an array of route names"
    end

    raw.uniq
  end

  def resolve_template_routes!(template_name)
    unless template_name.is_a?(String) && !template_name.strip.empty?
      raise InvalidRequest, "invalid template"
    end
    return [] unless @settings.catalog

    tpl = @settings.catalog.templates[template_name]
    raise RouteNotAllowed, "unknown template #{template_name}" unless tpl

    tpl.allowed_routes
  end

  def normalize_compartment(compartment)
    if compartment.nil? || compartment == ""
      return @settings.compartment
    end
    unless compartment.is_a?(String) && !compartment.strip.empty? && compartment.bytesize <= ModelRoute::MAX_COMPARTMENT_BYTES
      raise InvalidRequest, "invalid compartment"
    end
    if !@settings.catalog && compartment != @settings.compartment
      raise RouteNotAllowed, "compartment not authorized"
    end

    compartment
  end

  def resolve_from_lease!(harness_id:, session_id:, harness:, model_id:, inference_policy:, compartment:)
    scope = HarnessLease.authorized(@settings).where(status: "running")
    if !harness_id.nil?
      unless harness_id.is_a?(String) && LaunchAuthorization::OPERATION_ID.match?(harness_id)
        raise InvalidRequest, "invalid harness_id"
      end
      scope = scope.where(harness_id: harness_id)
    end
    if !session_id.nil?
      unless session_id.is_a?(String) && LaunchAuthorization::OPERATION_ID.match?(session_id)
        raise InvalidRequest, "invalid session_id"
      end
      scope = scope.where(session_id: session_id)
    end

    lease = scope.order(id: :desc).first
    raise RouteNotAllowed, "no active harness lease" unless lease

    if !harness.nil? && !harness.empty? && harness != lease.harness
      raise RouteNotAllowed, "harness mismatch with active lease"
    end
    if !model_id.nil? && !model_id.empty? && model_id != lease.model_id
      raise RouteNotAllowed, "model mismatch with active lease"
    end
    if !compartment.nil? && !compartment.empty? && compartment != lease.compartment
      raise RouteNotAllowed, "compartment mismatch with active lease"
    end

    resolved_policy = inference_policy
    lease_routes = []
    if @settings.catalog
      begin
        resolved = @settings.catalog.verify_binding!(
          project: lease.project,
          compartment: lease.compartment,
          repository: lease.repository,
          template: lease.template
        )
        catalog_policy = @settings.catalog.effective_policy_for(resolved)
        if !inference_policy.nil? && !inference_policy.empty? && inference_policy != catalog_policy
          raise RouteNotAllowed, "inference_policy mismatch with lease policy"
        end
        resolved_policy = catalog_policy
        lease_routes = resolved.template.allowed_routes
      rescue TemplateCatalog::InvalidBinding
        raise RouteNotAllowed, "lease catalog binding invalid"
      end
    end

    [lease.harness, lease.model_id, resolved_policy, lease.compartment, lease_routes]
  end

  def validate_inputs!(harness:, model_id:, inference_policy:)
    unless harness.is_a?(String) && SUPPORTED_HARNESSES.include?(harness)
      raise InvalidRequest, "invalid or unsupported harness"
    end
    unless model_id.is_a?(String) && MODEL_ID_PATTERN.match?(model_id)
      raise InvalidRequest, "invalid model_id"
    end
    if !inference_policy.nil? && !inference_policy.empty?
      unless inference_policy.is_a?(String) && inference_policy.length <= ModelRoute::MAX_ITEM_LENGTH && ModelRoute::IDENTIFIER.match?(inference_policy)
        raise InvalidRequest, "invalid inference_policy"
      end
    end
  end

  def build_routes_map(compartment)
    ModelDiscovery.build_routes_map(settings: @settings, compartment: compartment)
  end

  def gather_candidates(merged_routes, harness:, model_id:, compartment: nil)
    if @settings.catalog
      seen = {}
      unless @settings.catalog.models.empty?
        from_catalog = @settings.catalog.models.filter_map do |entry|
          next unless entry["id"] == model_id
          if entry["harnesses"].is_a?(Array) && !entry["harnesses"].empty? && !entry["harnesses"].include?(harness)
            next
          end

          route_name = entry["route"]
          next if seen[route_name]

          route = merged_routes[route_name]
          next unless route

          seen[route_name] = true
          {name: route_name, route: route, upstream_model: non_empty(entry["upstream_model"])}
        end
        return from_catalog unless from_catalog.empty?
      end

      discovered_routes = ModelDiscovery.new(@settings, env: @env).discovered_route_names_for(model_id, compartment: compartment)
      from_discovery = discovered_routes.filter_map do |route_name|
        next if seen[route_name]

        route = merged_routes[route_name]
        next unless route

        seen[route_name] = true
        {name: route_name, route: route, upstream_model: non_empty(route["upstream_model"])}
      end
      return from_discovery unless from_discovery.empty?
      return [] unless @settings.catalog.models.empty?
    end

    merged_routes.map { |name, route| {name: name, route: route} }
  end

  def evaluate_candidate(candidate, harness:, policy:)
    route = candidate[:route]
    return nil unless route.is_a?(Hash)
    return nil if route["status"] == "revoked" || route["active"] == false

    policies = route["inference_policies"]
    if policies.is_a?(Array) && !policies.empty? && !policies.include?(policy)
      return nil
    end

    auth_mode = determine_auth_mode(route)
    raw_harnesses = route["allowed_harnesses"].is_a?(Array) ? route["allowed_harnesses"] : []

    allowed_harnesses = case auth_mode
    when "first_party_passthrough"
      effective = raw_harnesses.empty? ? ["claude"] : (raw_harnesses & ["claude"])
      return nil unless effective.include?(harness)
      effective
    when "host_auth"
      effective = raw_harnesses.empty? ? ["agy"] : (raw_harnesses & ["agy"])
      return nil unless effective.include?(harness)
      effective
    else
      if !raw_harnesses.empty? && !raw_harnesses.include?(harness)
        return nil
      end
      raw_harnesses
    end

    priority = route["priority"].is_a?(Integer) ? route["priority"] : 100
    {
      name: candidate[:name],
      route: route,
      auth_mode: auth_mode,
      allowed_harnesses: allowed_harnesses,
      priority: priority,
      upstream_model: candidate[:upstream_model] || non_empty(route["upstream_model"])
    }
  end

  def determine_auth_mode(route)
    explicit = route["auth_mode"]
    return explicit if explicit.is_a?(String) && !explicit.empty?

    billing = route["billing"]
    provider = route["provider"] || route["inference_provider"]
    return "api_key" if billing == "api_key"

    if billing == "subscription"
      return "first_party_passthrough" if FIRST_PARTY_PASSTHROUGH_PROVIDERS.include?(provider)
      return "host_auth" if HOST_AUTH_PROVIDERS.include?(provider)
      return "oauth_egress"
    end

    "api_key"
  end

  def resolve_upstream_url(name, provider, route, auth_mode)
    url = non_empty(route["upstream_url"]) || non_empty(route["base_url"]) ||
      non_empty(@env["BROKER_ROUTE_#{env_slug(name)}_UPSTREAM_URL"]) ||
      non_empty(@env["BROKER_ROUTE_#{env_slug(name)}_BASE_URL"])

    if url.nil?
      return nil if auth_mode == "host_auth"

      url = non_empty(@env["BROKER_#{env_slug(provider)}_UPSTREAM_URL"]) ||
        non_empty(@env["BROKER_#{env_slug(provider)}_BASE_URL"])
    end

    if url.nil?
      url = if self.class.codex_responses_route?(route_name: name, provider: provider, auth_mode: auth_mode)
        DEFAULT_UPSTREAM_URLS["chatgpt"]
      else
        DEFAULT_UPSTREAM_URLS[provider]
      end
    end

    return nil unless url

    if google_vertex?(name, provider) || url.chomp("/").end_with?("/endpoints/openapi")
      clean = url.chomp("/")
      return clean.end_with?("/chat/completions") ? clean : "#{clean}/chat/completions"
    end

    url
  end

  def resolve_upstream_model(name, provider, model)
    return model unless model.is_a?(String) && !model.empty?

    if google_vertex?(name, provider) && !model.include?("/")
      "google/#{model}"
    else
      model
    end
  end

  def resolve_auth_header(name, provider, auth_mode)
    return nil if auth_mode == "host_auth" || auth_mode == "none"

    if google_vertex?(name, provider)
      raw = read_secret_value(
        file_keys: [
          "BROKER_ROUTE_#{env_slug(name)}_API_KEY_FILE",
          "BROKER_#{env_slug(provider)}_API_KEY_FILE",
          "BROKER_ROUTE_#{env_slug(name)}_OAUTH_TOKEN_FILE",
          "BROKER_#{env_slug(provider)}_OAUTH_TOKEN_FILE"
        ],
        value_keys: [
          "BROKER_ROUTE_#{env_slug(name)}_API_KEY",
          "BROKER_#{env_slug(provider)}_API_KEY",
          "BROKER_ROUTE_#{env_slug(name)}_OAUTH_TOKEN",
          "BROKER_#{env_slug(provider)}_OAUTH_TOKEN"
        ]
      )
      return nil unless raw

      token = GoogleVertexAuth.resolve_bearer_token(raw, env: @env)
      return nil unless token

      return "Authorization: Bearer #{token}"
    end

    if auth_mode == "api_key"
      key = read_secret_value(
        file_keys: ["BROKER_ROUTE_#{env_slug(name)}_API_KEY_FILE", "BROKER_#{env_slug(provider)}_API_KEY_FILE"],
        value_keys: ["BROKER_ROUTE_#{env_slug(name)}_API_KEY", "BROKER_#{env_slug(provider)}_API_KEY"]
      )
      return nil unless key

      if ANTHROPIC_API_KEY_PROVIDERS.include?(provider)
        "x-api-key: #{key}"
      else
        "Authorization: Bearer #{key}"
      end
    else
      raw = read_oauth_secret(name, provider)
      return nil unless raw

      token = if self.class.codex_responses_route?(route_name: name, provider: provider, auth_mode: auth_mode)
        ChatgptOauthAuth.resolve_bearer_token(raw, route_name: name, env: @env)
      else
        raw
      end
      return nil unless token

      "Authorization: Bearer #{token}"
    end
  end

  def read_oauth_secret(name, provider)
    read_secret_value(
      file_keys: ["BROKER_ROUTE_#{env_slug(name)}_OAUTH_TOKEN_FILE", "BROKER_#{env_slug(provider)}_OAUTH_TOKEN_FILE"],
      value_keys: ["BROKER_ROUTE_#{env_slug(name)}_OAUTH_TOKEN", "BROKER_#{env_slug(provider)}_OAUTH_TOKEN"]
    )
  end

  def google_vertex?(name, provider)
    provider == "google-vertex" || name == "google-vertex"
  end

  def read_secret_value(file_keys:, value_keys:)
    file_keys.each do |key|
      path = non_empty(@env[key])
      next unless path && File.file?(path)
      value = File.read(path).strip
      return value unless value.empty?
    end

    value_keys.each do |key|
      value = non_empty(@env[key])
      return value if value
    end

    nil
  end

  def env_slug(value)
    value.to_s.upcase.gsub(/[^A-Z0-9]+/, "_")
  end

  def non_empty(value)
    value.is_a?(String) && !value.strip.empty? ? value.strip : nil
  end
end
