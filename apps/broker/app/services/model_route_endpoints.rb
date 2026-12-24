require "base64"
require "json"

module ModelRouteEndpoints
  def self.google_vertex?(name, provider)
    provider == "google-vertex" || name == "google-vertex"
  end

  def self.oauth_credential?(value)
    return false unless value.is_a?(String)

    stripped = value.strip
    return false if stripped.empty?
    return true if stripped.start_with?("sk-ant-oat")

    parts = stripped.split(".")
    if parts.length == 3 && parts.none?(&:empty?)
      header = decode_jwt_json_segment(parts[0])
      payload = decode_jwt_json_segment(parts[1])
      return true if header.is_a?(Hash) && payload.is_a?(Hash)
    end

    if stripped.start_with?("{")
      begin
        parsed = JSON.parse(stripped, max_nesting: 10)
        if parsed.is_a?(Hash)
          tokens = parsed["tokens"]
          return true if parsed.key?("access_token") || parsed.key?("refresh_token")
          return true if tokens.is_a?(Hash) && (tokens.key?("access_token") || tokens.key?("refresh_token"))
        end
      rescue JSON::ParserError
        return false
      end
    end

    false
  end

  def self.decode_jwt_json_segment(segment)
    return nil unless /\A[A-Za-z0-9_-]+\z/.match?(segment)

    padded = segment + ("=" * ((4 - (segment.length % 4)) % 4))
    decoded = Base64.urlsafe_decode64(padded)
    parsed = JSON.parse(decoded, max_nesting: 10)
    parsed.is_a?(Hash) ? parsed : nil
  rescue ArgumentError, JSON::ParserError
    nil
  end
  private_class_method :decode_jwt_json_segment

  private

  def configured_upstream(name, provider, route, host_auth: false)
    url = non_empty(route["upstream_url"]) || non_empty(route["base_url"]) ||
      non_empty(@env["BROKER_ROUTE_#{env_slug(name)}_UPSTREAM_URL"]) ||
      non_empty(@env["BROKER_ROUTE_#{env_slug(name)}_BASE_URL"])
    return url if url || host_auth

    non_empty(@env["BROKER_#{env_slug(provider)}_UPSTREAM_URL"]) ||
      non_empty(@env["BROKER_#{env_slug(provider)}_BASE_URL"])
  end

  def env_slug(value)
    value.to_s.upcase.gsub(/[^A-Z0-9]+/, "_")
  end

  def non_empty(value)
    value.is_a?(String) && !value.strip.empty? ? value.strip : nil
  end

  def read_raw_api_key_secret(name, provider, provider_aliases: nil)
    aliases = provider_aliases ? Array(provider_aliases[provider]) : []
    provider_keys = [provider, *aliases].compact
    file_keys = ["BROKER_ROUTE_#{env_slug(name)}_API_KEY_FILE"] +
      provider_keys.map { |candidate| "BROKER_#{env_slug(candidate)}_API_KEY_FILE" }
    value_keys = ["BROKER_ROUTE_#{env_slug(name)}_API_KEY"] +
      provider_keys.map { |candidate| "BROKER_#{env_slug(candidate)}_API_KEY" }

    read_secret_value(file_keys: file_keys, value_keys: value_keys)
  end

  def resolve_api_key_secret(name, provider, provider_aliases: nil)
    return google_vertex_credential(name, provider) if google_vertex?(name, provider)

    raw = read_raw_api_key_secret(name, provider, provider_aliases: provider_aliases)
    return nil unless raw

    if ModelRouteEndpoints.oauth_credential?(raw)
      if defined?(Rails) && Rails.respond_to?(:logger) && Rails.logger
        Rails.logger.warn("api_key route credential rejected route=#{name} provider=#{provider} reason=oauth_token_not_allowed")
      end
      return nil
    end

    raw
  end

  def google_vertex_credential(name, provider)
    read_secret_value(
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
  end

  def google_vertex?(name, provider)
    ModelRouteEndpoints.google_vertex?(name, provider)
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
end
