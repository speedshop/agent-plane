require "uri"

class InferenceRoute
  class Dynamic
    CLAUDE_OAUTH_BETA = "claude-code-20250219,oauth-2025-04-20,interleaved-thinking-2025-05-14,context-management-2025-06-27,per-turn-control-2026-07-01,thinking-token-count-2026-05-13,effort-2025-11-24,thinking-display-updates-2026-08-18"
    CLAUDE_OAUTH_USER_AGENT = "claude-cli/#{HarnessProfile::ADAPTERS.fetch("claude").fetch("package_version")} (external, cli)"

    attr_reader :url, :model, :pricing, :digest, :wire_protocol, :route_name, :provider_name, :auth_mode

    def initialize(route:, resolved:, model_id:)
      raw_url = resolved["upstream_url"]
      auth_header = nil
      if resolved["sealed_auth_header"].is_a?(SealedSecret)
        resolved["sealed_auth_header"].expose { |raw| auth_header = raw }
      else
        auth_header = resolved["auth_header"]
      end
      route_name = resolved["route_name"]
      provider = resolved["provider"]
      auth_mode = resolved["auth_mode"]
      @route = route.to_s.freeze
      @model_id = model_id.to_s.freeze
      @pricing = resolved["pricing"]
      @route_name = route_name.to_s.freeze
      @provider_name = provider.to_s.freeze
      @auth_mode = auth_mode.to_s.freeze
      @raw_url = raw_url.to_s.freeze
      @raw_upstream_model = resolved["upstream_model"]&.to_s&.freeze
      unauthenticated = auth_mode == "none"
      raise ArgumentError, "Missing upstream URL or auth header" if raw_url.to_s.strip.empty? || (!unauthenticated && auth_header.to_s.strip.empty?)
      @codex_responses_upstream = ModelRouteResolver.codex_responses_route?(route_name: route_name, provider: provider, auth_mode: auth_mode)
      @wire_protocol = if route == "chat/completions" && @codex_responses_upstream
        :codex_responses
      else
        :passthrough
      end
      @claude_oauth = ModelRouteResolver.claude_oauth_route?(provider: provider, auth_mode: auth_mode)

      @url = self.class.normalize_url(
        raw_url.strip,
        route,
        provider,
        route_name,
        codex_responses_upstream: @codex_responses_upstream
      ).freeze
      raw_model = (resolved["upstream_model"] || model_id).to_s
      if (provider == "google-vertex" || route_name == "google-vertex") && !raw_model.empty? && !raw_model.include?("/")
        raw_model = "google/#{raw_model}"
      end
      @model = raw_model.freeze
      raise ArgumentError, "Invalid upstream model" unless /\A[A-Za-z0-9][A-Za-z0-9_.:\/-]{0,199}\z/.match?(@model)

      @messages = route == "messages"
      if unauthenticated && auth_header.to_s.strip.empty?
        @auth_header_name = nil
        @auth_header_value = nil
        @secret = "".freeze
      else
        header_name, header_value = auth_header.split(": ", 2)
        raise ArgumentError, "Invalid auth header" if header_name.to_s.strip.empty? || header_value.to_s.strip.empty?

        @auth_header_name = header_name.strip.freeze
        @auth_header_value = header_value.strip.freeze
        @secret = @auth_header_value.delete_prefix("Bearer ").freeze
        if auth_mode == "api_key" && !ModelRouteEndpoints.google_vertex?(route_name, provider) && ModelRouteEndpoints.oauth_credential?(@secret)
          raise ArgumentError, "OAuth token cannot be used on an api_key route"
        end
      end
      @digest = Digest::SHA256.hexdigest(JSON.generate([
        route,
        route_name,
        @wire_protocol.to_s,
        @url,
        @model,
        @auth_header_name.to_s,
        Digest::SHA256.hexdigest(@auth_header_value.to_s)
      ])).freeze
      freeze
    end

    def inspect = "#<InferenceRoute::Dynamic url=#{url.inspect} model=#{model.inspect}>"

    def codex_responses_upstream? = @codex_responses_upstream

    def with_sealed_auth_header(sealed_auth)
      self.class.new(
        route: @route,
        model_id: @model_id,
        resolved: {
          "upstream_url" => @raw_url,
          "sealed_auth_header" => sealed_auth,
          "route_name" => @route_name,
          "pricing" => @pricing,
          "provider" => @provider_name,
          "auth_mode" => @auth_mode,
          "upstream_model" => @raw_upstream_model
        }
      )
    end

    def disclosed_in?(event) = !@secret.empty? && event.include?(@secret)

    def headers
      result = {}
      result["anthropic-version"] = "2023-06-01" if @messages || @claude_oauth
      if @claude_oauth
        result["anthropic-beta"] = CLAUDE_OAUTH_BETA
        result["user-agent"] = CLAUDE_OAUTH_USER_AGENT
      end
      if @codex_responses_upstream
        result.merge!(ChatgptOauthAuth.codex_attribution_headers(@secret))
      end
      result[@auth_header_name] = @auth_header_value if @auth_header_name
      result
    end

    def self.normalize_url(raw_url, route, provider, route_name = nil, codex_responses_upstream: false)
      uri = URI.parse(raw_url)
      secure = uri.is_a?(URI::HTTPS) || (uri.is_a?(URI::HTTP) && %w[127.0.0.1 ::1 localhost].include?(uri.hostname))
      unless secure && uri.hostname.present? && !uri.userinfo && !uri.fragment && !uri.hostname.include?("%")
        raise ArgumentError, "Invalid dynamic inference route URL"
      end

      clean_path = uri.path.chomp("/")
      if codex_responses_upstream
        uri.path = "/backend-api/codex/responses" if ["", "/"].include?(uri.path)
      elsif clean_path.end_with?("/endpoints/openapi") || provider == "google-vertex" || route_name == "google-vertex"
        uri.path = "#{clean_path}/#{route}" unless clean_path.end_with?("/#{route}")
      elsif ["", "/"].include?(uri.path) || ["/v1", "/v1/"].include?(uri.path)
        uri.path = "/v1/#{route}"
      elsif route == "responses" && clean_path.end_with?("/chat/completions")
        uri.path = "#{clean_path.delete_suffix("/chat/completions")}/responses"
      elsif route == "messages" && clean_path.end_with?("/chat/completions")
        uri.path = "#{clean_path.delete_suffix("/chat/completions")}/messages"
      elsif route == "chat/completions" && ModelRouteResolver::ANTHROPIC_API_KEY_PROVIDERS.include?(provider) && uri.path == "/v1/messages"
        uri.path = "/v1/chat/completions"
      end

      uri.to_s
    rescue URI::InvalidURIError
      raise ArgumentError, "Invalid dynamic inference route URL"
    end
  end
end
