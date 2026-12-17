require "uri"

class InferenceRoute
  attr_reader :url, :model, :digest

  def initialize(route, url, model, key_file: nil)
    uri = URI.parse(url)
    unless uri.is_a?(URI::HTTPS) && uri.hostname.present? && !uri.userinfo && !uri.query && !uri.fragment &&
        uri.path == "/v1/#{route}" && !uri.hostname.include?("%") && /\A[A-Za-z0-9][A-Za-z0-9_.:\/-]{0,199}\z/.match?(model)
      raise ArgumentError, "Invalid inference route"
    end
    @url = url.freeze
    @model = model.freeze
    @messages = route == "messages"
    @key = read_key(key_file) if key_file
    binding = [route, url, model]
    binding << Digest::SHA256.hexdigest(@key) if @key
    @digest = Digest::SHA256.hexdigest(JSON.generate(binding)).freeze
    freeze
  end

  def inspect = "#<InferenceRoute url=#{url.inspect} model=#{model.inspect}>"

  def wire_protocol = :passthrough

  def codex_responses_upstream? = false

  def disclosed_in?(event) = @key && event.include?(@key)

  def headers
    if @messages
      headers = {"anthropic-version" => "2023-06-01"}
      headers["x-api-key"] = @key if @key
      headers
    elsif @key
      {"Authorization" => "Bearer #{@key}"}
    else
      {}
    end
  end

  private

  def read_key(path)
    File.open(path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |file|
      stat = file.stat
      unless stat.file? && stat.nlink == 1 && (stat.mode & 0o077).zero? && stat.size.between?(1, 8192)
        raise ArgumentError, "Expected a private provider key file"
      end
      data = JSON.parse(file.read(8193), allow_duplicate_key: false, max_nesting: 2)
      unless data.is_a?(Hash) && data.keys.sort == %w[api_key model url] && data["url"] == @url && data["model"] == @model
        raise ArgumentError, "Provider key does not match inference route"
      end
      key = data["api_key"]
      unless key.is_a?(String) && key.bytesize.between?(24, 4096) && BrokerSettings::TOKEN.match?(key) && !key.start_with?("sk-ant-oat")
        raise ArgumentError, "Invalid provider API key"
      end
      key.freeze
    end
  rescue JSON::ParserError, TypeError
    raise ArgumentError, "Invalid provider key file", cause: nil
  end

  class Dynamic
    CLAUDE_OAUTH_BETA = "claude-code-20250219,oauth-2025-04-20,interleaved-thinking-2025-05-14,context-management-2025-06-27,per-turn-control-2026-07-01,thinking-token-count-2026-05-13,effort-2025-11-24,thinking-display-updates-2026-08-18"
    CLAUDE_OAUTH_USER_AGENT = "claude-cli/2.1.334 (external, cli)"

    attr_reader :url, :model, :digest, :wire_protocol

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

    def disclosed_in?(event) = !@secret.empty? && event.include?(@secret)

    def headers
      result = {}
      result["anthropic-version"] = "2023-06-01" if @messages || @claude_oauth
      if @claude_oauth
        result["anthropic-beta"] = CLAUDE_OAUTH_BETA
        result["user-agent"] = CLAUDE_OAUTH_USER_AGENT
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
