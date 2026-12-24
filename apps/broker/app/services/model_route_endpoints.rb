module ModelRouteEndpoints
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
end
