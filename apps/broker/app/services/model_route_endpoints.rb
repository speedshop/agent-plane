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
end
