require "base64"
require "json"
require "net/http"
require "openssl"
require "uri"

class GithubAppMinter
  DEFAULT_API_BASE_URL = "https://api.github.com".freeze
  DEFAULT_PERMISSIONS = {"contents" => "write", "pull_requests" => "write"}.freeze
  MAX_JWT_TTL_SECONDS = 540
  IAT_BACKDATE_SECONDS = 30
  API_VERSION = "2022-11-28".freeze

  class MintError < StandardError; end

  def self.mint!(connection, repository: nil, repositories: nil, permissions: nil, now: Time.now.to_i)
    new(connection).mint!(repository: repository, repositories: repositories, permissions: permissions, now: now)
  end

  def self.resolve_repository_names(repository: nil, repositories: nil)
    list = if repositories.is_a?(Array)
      repositories
    elsif repository.is_a?(String) && !repository.strip.empty?
      [repository]
    else
      []
    end

    list.filter_map do |entry|
      next unless entry.is_a?(String)

      stripped = entry.strip
      next if stripped.empty?

      stripped.include?("/") ? stripped.split("/", 2).last : stripped
    end.uniq
  end

  def self.revoke!(token:, api_base_url: DEFAULT_API_BASE_URL)
    raise MintError, "missing installation token" unless token.is_a?(String) && !token.empty?

    uri = build_uri(api_base_url, "/installation/token")
    request = Net::HTTP::Delete.new(uri)
    apply_github_headers(request, token)

    response = perform_http(uri, request)
    code = response.code.to_i
    return true if [200, 204, 401, 404].include?(code)

    raise MintError, "github token revocation failed with HTTP #{code}"
  rescue Timeout::Error, SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError => e
    raise MintError, "github token revocation network error: #{e.class}"
  end

  def self.build_jwt(app_id:, private_key_pem:, now: Time.now.to_i)
    raise MintError, "missing app_id" if app_id.nil? || app_id.to_s.strip.empty?
    raise MintError, "missing private_key_pem" unless private_key_pem.is_a?(String) && !private_key_pem.strip.empty?

    key = OpenSSL::PKey::RSA.new(private_key_pem)
    header = {"alg" => "RS256", "typ" => "JWT"}
    payload = {
      "iss" => app_id.to_s,
      "iat" => now - IAT_BACKDATE_SECONDS,
      "exp" => now + MAX_JWT_TTL_SECONDS
    }
    signing_input = [header, payload].map { |obj| base64url(JSON.generate(obj)) }.join(".")
    signature = key.sign(OpenSSL::Digest::SHA256.new, signing_input)
    "#{signing_input}.#{base64url(signature)}"
  rescue OpenSSL::PKey::PKeyError
    raise MintError, "invalid RSA private key"
  end

  def self.base64url(bytes)
    Base64.urlsafe_encode64(bytes, padding: false)
  end
  private_class_method :base64url

  def self.build_uri(base_url, path)
    uri = URI.parse(base_url.to_s)
    unless uri.is_a?(URI::HTTPS) || (uri.is_a?(URI::HTTP) && %w[127.0.0.1 ::1 localhost].include?(uri.hostname))
      raise MintError, "invalid api_base_url"
    end

    base_path = uri.path.to_s.sub(%r{/\z}, "")
    uri.path = "#{base_path}#{path}"
    uri.query = nil
    uri.fragment = nil
    uri
  rescue URI::InvalidURIError
    raise MintError, "invalid api_base_url"
  end
  private_class_method :build_uri

  def self.apply_github_headers(request, bearer_token)
    request["Authorization"] = "Bearer #{bearer_token}"
    request["Accept"] = "application/vnd.github+json"
    request["X-GitHub-Api-Version"] = API_VERSION
    request["User-Agent"] = "agent-plane-broker"
  end
  private_class_method :apply_github_headers

  def self.perform_http(uri, request)
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = uri.scheme == "https"
    http.open_timeout = 5
    http.read_timeout = 10
    http.write_timeout = 5 if http.respond_to?(:write_timeout=)
    http.request(request)
  end
  private_class_method :perform_http

  def initialize(connection)
    raise MintError, "connection must be github_app" unless connection.is_a?(Connection) && connection.kind == "github_app"

    @connection = connection
  end

  def effective_permissions(override = nil)
    resolve_permissions(override, app_config[:permissions])
  end

  def mint!(repository: nil, repositories: nil, permissions: nil, now: Time.now.to_i)
    config = app_config
    raise MintError, "missing installation_id" if config[:installation_id].to_s.strip.empty?

    jwt = self.class.build_jwt(
      app_id: config.fetch(:app_id),
      private_key_pem: config.fetch(:private_key_pem),
      now: now
    )

    installation_id = config.fetch(:installation_id).to_s
    raise MintError, "invalid installation_id" unless /\A\d+\z/.match?(installation_id)

    api_base_url = config.fetch(:api_base_url)
    uri = self.class.send(:build_uri, api_base_url, "/app/installations/#{installation_id}/access_tokens")

    effective_perms = resolve_permissions(permissions, config[:permissions])
    repo_names = self.class.resolve_repository_names(repository: repository, repositories: repositories)

    body = {"permissions" => effective_perms}
    body["repositories"] = repo_names unless repo_names.empty?

    request = Net::HTTP::Post.new(uri)
    self.class.send(:apply_github_headers, request, jwt)
    request["Content-Type"] = "application/json"
    request.body = JSON.generate(body)

    response = self.class.send(:perform_http, uri, request)
    code = response.code.to_i
    unless code == 201 || code == 200
      raise MintError, "github access_tokens failed with HTTP #{code}"
    end

    parsed = JSON.parse(response.body.to_s)
    token = parsed["token"]
    raise MintError, "github response missing token" unless token.is_a?(String) && !token.empty?

    granted_repositories = extract_granted_repositories(parsed["repositories"])
    repository_selection = parsed["repository_selection"].is_a?(String) ? parsed["repository_selection"] : nil

    {
      token: token,
      expires_at: parsed["expires_at"],
      repositories: repo_names,
      granted_repositories: granted_repositories,
      repository_selection: repository_selection,
      permissions: parsed["permissions"].is_a?(Hash) ? parsed["permissions"] : effective_perms,
      api_base_url: api_base_url
    }
  rescue JSON::ParserError
    raise MintError, "invalid JSON from github"
  rescue Timeout::Error, SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError => e
    raise MintError, "github access_tokens network error: #{e.class}"
  end

  def app_config
    meta = @connection.metadata.dup
    raw_secret = @connection.secret

    secret_hash = {}
    pem_from_secret = nil
    if raw_secret.is_a?(String) && !raw_secret.empty?
      stripped = raw_secret.strip
      if stripped.start_with?("{")
        parsed = JSON.parse(stripped)
        secret_hash = parsed if parsed.is_a?(Hash)
      elsif stripped.include?("PRIVATE KEY")
        pem_from_secret = raw_secret
      end
    end

    app_id = secret_hash["app_id"] || meta["app_id"]
    installation_id = secret_hash["installation_id"] || meta["installation_id"]
    private_key_pem = secret_hash["private_key_pem"] || pem_from_secret || meta["private_key_pem"] || secret_hash["private_key"]
    api_base_url = secret_hash["api_base_url"] || meta["api_base_url"] || DEFAULT_API_BASE_URL
    permissions = secret_hash["permissions"] || meta["permissions"]

    raise MintError, "missing app_id" if app_id.nil? || app_id.to_s.strip.empty?
    raise MintError, "missing private_key_pem" unless private_key_pem.is_a?(String) && !private_key_pem.strip.empty?

    {
      app_id: app_id,
      installation_id: installation_id,
      private_key_pem: private_key_pem,
      api_base_url: api_base_url,
      permissions: permissions
    }
  rescue JSON::ParserError
    raise MintError, "invalid connection secret JSON"
  end

  private

  def resolve_permissions(override, configured)
    chosen = override || configured || DEFAULT_PERMISSIONS
    raise MintError, "invalid permissions" unless chosen.is_a?(Hash) && !chosen.empty?

    chosen
  end

  def extract_granted_repositories(raw_repos)
    return nil unless raw_repos.is_a?(Array)

    names = raw_repos.map do |entry|
      next nil unless entry.is_a?(Hash)

      full_name = entry["full_name"]
      full_name.is_a?(String) && !full_name.strip.empty? ? full_name.strip : nil
    end
    return nil if names.any?(&:nil?)

    names
  end
end
