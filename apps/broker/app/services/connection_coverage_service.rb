# frozen_string_literal: true

require "json"
require "net/http"
require "uri"

class ConnectionCoverageService
  REPO_FORMAT = /\A[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\z/
  PERMISSION_LEVELS = {"read" => 1, "write" => 2, "admin" => 3}.freeze
  SUPPORTED_SERVICES = %w[github].freeze

  class Error < StandardError; end
  class InvalidRequest < Error; end

  def self.check(compartment:, service:, repository:, permissions: nil, settings: BrokerSettings.current)
    new(settings).check(
      compartment: compartment,
      service: service,
      repository: repository,
      permissions: permissions
    )
  end

  def initialize(settings)
    @settings = settings
  end

  def check(compartment:, service:, repository:, permissions: nil)
    validate_inputs!(compartment: compartment, service: service, repository: repository, permissions: permissions)
    requested_permissions = normalize_permissions(permissions)
    connect_url = build_connect_url(compartment: compartment, service: service, repository: repository)

    connections = Connection.active.for_compartment(compartment).where(service: service).order(:name).to_a
    if connections.empty?
      return uncovered(
        reason: "no_github_connection",
        compartment: compartment,
        repository: repository,
        connect_url: connect_url
      )
    end

    best_failure = nil
    connections.each do |conn|
      outcome = evaluate_connection(conn, repository: repository, requested_permissions: requested_permissions)
      if outcome[:covered]
        return {
          "covered" => true,
          "connection" => conn.name,
          "kind" => conn.kind,
          "compartment" => compartment,
          "repository" => repository
        }
      end
      best_failure = outcome if better_failure?(best_failure, outcome)
    end

    uncovered(
      reason: best_failure ? best_failure[:reason] : "repository_not_covered",
      detail: best_failure&.fetch(:detail, nil),
      compartment: compartment,
      repository: repository,
      connect_url: connect_url
    )
  end

  private

  def validate_inputs!(compartment:, service:, repository:, permissions:)
    unless compartment.is_a?(String) && !compartment.strip.empty? && compartment.bytesize <= Connection::MAX_COMPARTMENT_BYTES
      raise InvalidRequest, "compartment must be a non-empty string"
    end
    unless service.is_a?(String) && SUPPORTED_SERVICES.include?(service)
      raise InvalidRequest, "service must be one of: #{SUPPORTED_SERVICES.join(", ")}"
    end
    unless repository.is_a?(String) && REPO_FORMAT.match?(repository)
      raise InvalidRequest, "repository must be in owner/repo format"
    end
    if !permissions.nil?
      unless permissions.is_a?(Hash) && permissions.all? { |k, v| k.is_a?(String) && !k.strip.empty? && PERMISSION_LEVELS.key?(v.to_s) }
        raise InvalidRequest, "permissions must be a mapping of permission names to read, write, or admin"
      end
    end
  end

  def normalize_permissions(permissions)
    return GithubAppMinter::DEFAULT_PERMISSIONS if permissions.nil? || permissions.empty?

    permissions.transform_values(&:to_s)
  end

  def evaluate_connection(conn, repository:, requested_permissions:)
    case conn.kind
    when "github_app"
      evaluate_github_app(conn, repository: repository, requested_permissions: requested_permissions)
    when "static_token"
      evaluate_static_token(conn, repository: repository, requested_permissions: requested_permissions)
    else
      {covered: false, reason: "unsupported_connection_kind", priority: 1}
    end
  end

  def evaluate_github_app(conn, repository:, requested_permissions:)
    secret = parse_json_object(conn.secret_value)
    meta = conn.metadata || {}
    app_id = meta["app_id"] || secret["app_id"]
    private_key_pem = secret["private_key_pem"] || secret["private_key"]
    pinned_installation_id = (meta["installation_id"] || secret["installation_id"])&.to_s
    api_base_url = meta["api_base_url"].presence || secret["api_base_url"].presence || GithubAppMinter::DEFAULT_API_BASE_URL

    if app_id.nil? || app_id.to_s.strip.empty? || private_key_pem.nil? || private_key_pem.to_s.strip.empty?
      return {covered: false, reason: "connection_misconfigured", detail: "missing app_id or private_key_pem", priority: 2}
    end

    jwt = GithubAppMinter.build_jwt(app_id: app_id, private_key_pem: private_key_pem)
    uri = GithubAppMinter.send(:build_uri, api_base_url, "/repos/#{repository}/installation")
    request = Net::HTTP::Get.new(uri)
    GithubAppMinter.send(:apply_github_headers, request, jwt)

    response = GithubAppMinter.send(:perform_http, uri, request)
    code = response.code.to_i

    if code == 404
      return {covered: false, reason: "repository_not_installed", priority: 4}
    end
    unless code == 200
      return {covered: false, reason: "upstream_check_failed", detail: "GitHub API returned HTTP #{code}", priority: 3}
    end

    parsed = parse_json_object(response.body)
    found_installation_id = parsed["id"]&.to_s
    if pinned_installation_id.present? && found_installation_id.present? && found_installation_id != pinned_installation_id
      return {
        covered: false,
        reason: "installation_mismatch",
        detail: "repository is installed under installation #{found_installation_id}, not #{pinned_installation_id}",
        priority: 4
      }
    end

    granted_permissions = parsed["permissions"].is_a?(Hash) ? parsed["permissions"] : {}
    missing = missing_permissions(requested_permissions, granted_permissions)
    unless missing.empty?
      return {
        covered: false,
        reason: "insufficient_permissions",
        detail: "missing permissions: #{missing.join(", ")}",
        priority: 5
      }
    end

    {covered: true}
  rescue GithubAppMinter::MintError => e
    {covered: false, reason: "connection_misconfigured", detail: e.message, priority: 2}
  rescue Timeout::Error, SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError => e
    {covered: false, reason: "upstream_check_failed", detail: "network error: #{e.class}", priority: 3}
  end

  def evaluate_static_token(conn, repository:, requested_permissions:)
    meta = conn.metadata || {}
    scoped_repos = []
    scoped_repos << meta["repo"] if meta["repo"].is_a?(String) && !meta["repo"].strip.empty?
    if meta["repositories"].is_a?(Array)
      scoped_repos.concat(meta["repositories"].select { |r| r.is_a?(String) && !r.strip.empty? })
    end

    if !scoped_repos.empty? && !scoped_repos.include?(repository)
      return {covered: false, reason: "repository_not_covered", priority: 4}
    end

    token = conn.secret_value
    return {covered: false, reason: "connection_misconfigured", detail: "missing token", priority: 2} if token.blank?

    api_base_url = meta["api_base_url"].presence
    if api_base_url.nil? && !scoped_repos.empty?
      # Repo-scoped static token with no custom check endpoint: metadata match suffices.
      return {covered: true}
    end

    target_base = api_base_url || GithubAppMinter::DEFAULT_API_BASE_URL
    uri = GithubAppMinter.send(:build_uri, target_base, "/repos/#{repository}")
    request = Net::HTTP::Get.new(uri)
    GithubAppMinter.send(:apply_github_headers, request, token)

    response = GithubAppMinter.send(:perform_http, uri, request)
    code = response.code.to_i
    return {covered: false, reason: "repository_not_covered", priority: 4} if [401, 403, 404].include?(code)
    return {covered: false, reason: "upstream_check_failed", detail: "GitHub API returned HTTP #{code}", priority: 3} unless code == 200

    parsed = parse_json_object(response.body)
    needs_write = requested_permissions.any? { |k, v| %w[contents pull_requests].include?(k) && %w[write admin].include?(v) }
    if needs_write && parsed.dig("permissions", "push") != true
      return {covered: false, reason: "insufficient_permissions", detail: "token lacks push permission on #{repository}", priority: 5}
    end

    {covered: true}
  rescue Timeout::Error, SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError => e
    {covered: false, reason: "upstream_check_failed", detail: "network error: #{e.class}", priority: 3}
  end

  def missing_permissions(requested, granted)
    requested.each_with_object([]) do |(perm, need_level), missing|
      have_level = granted[perm]&.to_s
      if PERMISSION_LEVELS.fetch(have_level, 0) < PERMISSION_LEVELS.fetch(need_level, 0)
        missing << "#{perm}:#{need_level}"
      end
    end
  end

  def better_failure?(current, candidate)
    return true if current.nil?

    candidate.fetch(:priority, 0) > current.fetch(:priority, 0)
  end

  def parse_json_object(raw)
    return {} unless raw.is_a?(String) && !raw.strip.empty?

    parsed = JSON.parse(raw)
    parsed.is_a?(Hash) ? parsed : {}
  rescue JSON::ParserError
    {}
  end

  def build_connect_url(compartment:, service:, repository:)
    base = @settings&.public_url || ENV["BROKER_PUBLIC_URL"].to_s.strip.sub(%r{/\z}, "").presence
    return nil unless base

    query = URI.encode_www_form(compartment: compartment, repo: repository)
    "#{base}/connections/#{service}/add?#{query}"
  end

  def uncovered(reason:, compartment:, repository:, connect_url:, detail: nil)
    out = {
      "covered" => false,
      "reason" => reason,
      "compartment" => compartment,
      "repository" => repository
    }
    out["detail"] = detail if detail.present?
    out["connect_url"] = connect_url if connect_url.present?
    out
  end
end
