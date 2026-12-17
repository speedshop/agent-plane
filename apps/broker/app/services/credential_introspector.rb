require "json"
require "net/http"
require "time"
require "uri"

class CredentialIntrospector
  HTTP_TIMEOUT_SECONDS = 5
  OVER_PRIVILEGED_PATTERNS = %w[* all admin root repo write:org delete_repo admin:org full_access].freeze

  def self.introspect(credentials:, expected_scopes_by_name: {}, now: Time.current)
    new.introspect(credentials: credentials, expected_scopes_by_name: expected_scopes_by_name, now: now)
  end

  def introspect(credentials:, expected_scopes_by_name: {}, now: Time.current)
    results = credentials.map do |credential|
      introspect_one(
        credential,
        expected_raw: expected_scopes_by_name[credential.name],
        now: now
      )
    end

    {
      "checked" => results.size,
      "healthy" => results.all? { |entry| entry["status"] == "ok" },
      "credentials" => results
    }
  end

  private

  def introspect_one(credential, expected_raw:, now:)
    provider = credential.respond_to?(:provider) ? credential.provider : credential.service
    raw_declared = credential.respond_to?(:declared_scopes) ? credential.declared_scopes : connection_declared_scopes(credential)
    declared = flatten_scopes(raw_declared)
    expired = credential.respond_to?(:expired?) ? credential.expired?(now) : connection_expired?(credential, now)
    introspection_url = credential.respond_to?(:introspection_url) ? credential.introspection_url : credential.metadata["introspection_url"]
    introspection_checked = false
    introspection_error = nil
    live_scopes = nil

    if introspection_url.present?
      introspection_checked = true
      live_result = call_introspection_endpoint(credential, provider: provider, introspection_url: introspection_url)
      if live_result[:error]
        introspection_error = live_result[:error]
      else
        if live_result[:active] == false
          expired = true
        end
        if live_result[:expires_at] && live_result[:expires_at] <= now
          expired = true
        end
        live_scopes = live_result[:scopes] if live_result.key?(:scopes)
      end
    end

    actual_scopes = live_scopes.nil? ? declared : live_scopes
    required_scopes = if expected_raw.nil?
      live_scopes.nil? ? [] : declared
    else
      flatten_scopes(expected_raw)
    end

    missing_scopes = (required_scopes - actual_scopes).uniq.sort

    over_privileged = []
    unless required_scopes.empty?
      over_privileged.concat(actual_scopes - required_scopes)
    end
    actual_scopes.each do |scope|
      normalized = scope.to_s.strip.downcase
      if OVER_PRIVILEGED_PATTERNS.include?(normalized) || normalized.end_with?(":admin") || normalized.end_with?(".*")
        over_privileged << scope unless required_scopes.include?(scope)
      end
    end
    over_privileged = over_privileged.uniq.sort

    findings = []
    findings << "credential '#{credential.name}' is expired" if expired
    unless missing_scopes.empty?
      findings << "credential '#{credential.name}' is missing required scopes: #{missing_scopes.join(", ")}"
    end
    unless over_privileged.empty?
      findings << "credential '#{credential.name}' has over-privileged scopes: #{over_privileged.join(", ")}"
    end
    if introspection_error
      findings << "credential '#{credential.name}' introspection failed: #{introspection_error}"
    end

    status = findings.empty? ? "ok" : "issue"

    {
      "name" => credential.name,
      "provider" => provider,
      "kind" => credential.kind,
      "status" => status,
      "expired" => expired,
      "missing_scopes" => missing_scopes,
      "over_privileged_scopes" => over_privileged,
      "actual_scopes" => actual_scopes.sort,
      "required_scopes" => required_scopes.sort,
      "introspection_checked" => introspection_checked,
      "introspection_error" => introspection_error,
      "findings" => findings
    }
  end

  def call_introspection_endpoint(credential, provider:, introspection_url:)
    uri = URI.parse(introspection_url)
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = (uri.scheme == "https")
    http.open_timeout = HTTP_TIMEOUT_SECONDS
    http.read_timeout = HTTP_TIMEOUT_SECONDS

    req = Net::HTTP::Post.new(uri.request_uri)
    req["Content-Type"] = "application/json"
    req["Accept"] = "application/json"
    token = credential.secret
    req["Authorization"] = "Bearer #{token}" if token.present?
    req.body = JSON.generate({
      "credential" => credential.name,
      "provider" => provider
    })

    res = http.request(req)
    unless res.is_a?(Net::HTTPSuccess)
      return {error: "HTTP #{res.code}"}
    end

    data = JSON.parse(res.body.to_s)
    unless data.is_a?(Hash)
      return {error: "invalid JSON response"}
    end

    result = {}
    result[:active] = data["active"] if data.key?("active")
    if data["expires_at"].is_a?(String) && !data["expires_at"].strip.empty?
      begin
        result[:expires_at] = Time.iso8601(data["expires_at"])
      rescue ArgumentError
      end
    elsif data["exp"].is_a?(Numeric)
      result[:expires_at] = Time.at(data["exp"]).utc
    end

    if data.key?("scopes") || data.key?("permissions") || data.key?("repositories")
      scope_obj = {}
      scope_obj["scopes"] = data["scopes"] if data.key?("scopes")
      scope_obj["permissions"] = data["permissions"] if data.key?("permissions")
      scope_obj["repositories"] = data["repositories"] if data.key?("repositories")
      result[:scopes] = flatten_scopes(scope_obj)
    end

    result
  rescue StandardError => e
    {error: e.message}
  end

  def connection_declared_scopes(connection)
    meta = connection.metadata
    return {} unless meta.is_a?(Hash)

    meta.slice("scopes", "permissions", "repositories", "tools", "branches")
  end

  def connection_expired?(connection, now)
    meta = connection.metadata
    return false unless meta.is_a?(Hash)

    raw = meta["expires_at"]
    return false unless raw.is_a?(String) && !raw.strip.empty?

    Time.iso8601(raw) <= now
  rescue ArgumentError
    false
  end

  def flatten_scopes(raw)
    return [] if raw.nil?

    if raw.is_a?(Array)
      return raw.filter_map { |s| s.to_s.strip.presence }.uniq
    end

    return [] unless raw.is_a?(Hash)

    out = []
    if raw["scopes"].is_a?(Array)
      out.concat(raw["scopes"].filter_map { |s| s.to_s.strip.presence })
    end
    if raw["permissions"].is_a?(Hash)
      raw["permissions"].each do |k, v|
        out << "#{k}:#{v}" if k.present? && v.present?
      end
    end
    if raw["repositories"].is_a?(Array)
      raw["repositories"].each do |repo|
        out << "repo:#{repo}" if repo.present?
      end
    end
    if raw["tools"].is_a?(Array)
      raw["tools"].each do |tool|
        out << "tool:#{tool}" if tool.present?
      end
    end
    if raw["branches"].is_a?(Array)
      raw["branches"].each do |branch|
        out << "branch:#{branch}" if branch.present?
      end
    end
    raw.each do |k, v|
      next if %w[scopes permissions repositories tools branches].include?(k.to_s)
      if v.is_a?(Array)
        v.each { |item| out << "#{k}:#{item}" if item.present? }
      elsif v.is_a?(String) && !v.strip.empty?
        out << "#{k}:#{v}"
      end
    end
    out.uniq
  end
end
