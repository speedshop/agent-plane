require "base64"
require "digest"
require "json"
require "net/http"
require "securerandom"
require "time"
require "uri"

class OauthConnectionManager
  REFRESH_WINDOW_SECONDS = 60
  PENDING_TTL_SECONDS = 900

  class OauthError < StandardError; end
  class ConfigurationError < OauthError; end
  class InvalidState < OauthError; end

  def self.start!(connection, redirect_uri: nil, scope: nil, now: Time.current)
    new(connection).start!(redirect_uri: redirect_uri, scope: scope, now: now)
  end

  def self.callback!(connection, code:, state:, redirect_uri: nil, now: Time.current)
    new(connection).callback!(code: code, state: state, redirect_uri: redirect_uri, now: now)
  end

  def self.access_token!(connection, now: Time.current)
    new(connection).access_token!(now: now)
  end

  def self.authorization_header!(connection, now: Time.current)
    new(connection).authorization_header!(now: now)
  end

  def initialize(connection)
    unless connection.is_a?(Connection) && connection.kind == "oauth" && connection.active?
      raise ConfigurationError, "connection must be an active oauth connection"
    end

    @connection = connection
  end

  def start!(redirect_uri: nil, scope: nil, now: Time.current)
    config = oauth_config(require_authorization_url: true)
    effective_redirect_uri = redirect_uri.presence || config[:redirect_uri]
    effective_scope = normalize_scope(scope.nil? ? config[:scope] : scope)

    code_verifier = Base64.urlsafe_encode64(SecureRandom.random_bytes(32), padding: false)
    code_challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(code_verifier), padding: false)
    state = SecureRandom.hex(24)

    secret_data = parse_secret_payload
    secret_data["pending_oauth"] = {
      "state" => state,
      "code_verifier" => code_verifier,
      "redirect_uri" => effective_redirect_uri,
      "created_at" => now.utc.iso8601
    }
    @connection.secret = JSON.generate(secret_data)
    @connection.save!

    auth_uri = parse_endpoint_uri(config[:authorization_url], "authorization_url")
    query_params = URI.decode_www_form(auth_uri.query.to_s)
    query_params << ["response_type", "code"]
    query_params << ["client_id", config[:client_id]]
    query_params << ["redirect_uri", effective_redirect_uri] if effective_redirect_uri.present?
    query_params << ["scope", effective_scope] if effective_scope.present?
    query_params << ["resource", config[:resource]] if config[:resource].present?
    query_params << ["state", state]
    query_params << ["code_challenge", code_challenge]
    query_params << ["code_challenge_method", "S256"]
    auth_uri.query = URI.encode_www_form(query_params)

    {
      authorization_url: auth_uri.to_s,
      state: state
    }
  end

  def callback!(code:, state:, redirect_uri: nil, now: Time.current)
    raise OauthError, "missing authorization code" unless code.is_a?(String) && !code.strip.empty?
    raise InvalidState, "missing oauth state" unless state.is_a?(String) && !state.strip.empty?

    config = oauth_config(require_authorization_url: false)
    secret_data = parse_secret_payload
    pending = secret_data["pending_oauth"]
    unless pending.is_a?(Hash) && pending["state"].is_a?(String) && pending["code_verifier"].is_a?(String)
      raise InvalidState, "no pending oauth flow"
    end

    unless ActiveSupport::SecurityUtils.secure_compare(pending["state"], state)
      raise InvalidState, "oauth state mismatch"
    end

    created_at = parse_time(pending["created_at"])
    if created_at && created_at + PENDING_TTL_SECONDS < now
      raise InvalidState, "oauth state expired"
    end

    effective_redirect_uri = redirect_uri.presence || pending["redirect_uri"].presence || config[:redirect_uri]
    form = {
      "grant_type" => "authorization_code",
      "code" => code,
      "code_verifier" => pending["code_verifier"],
      "client_id" => config[:client_id]
    }
    form["redirect_uri"] = effective_redirect_uri if effective_redirect_uri.present?
    client_secret = secret_data["client_secret"].presence || config[:client_secret]
    form["client_secret"] = client_secret if client_secret.present?
    form["resource"] = config[:resource] if config[:resource].present?

    token_response = exchange_token!(config[:token_url], form)
    token_data = build_token_record(token_response, now: now, fallback_refresh_token: nil)

    secret_data.delete("pending_oauth")
    secret_data.merge!(token_data)
    @connection.secret = JSON.generate(secret_data)
    @connection.save!

    {
      status: "connected",
      token_type: token_data["token_type"],
      expires_at: token_data["expires_at"]
    }
  end

  def access_token!(now: Time.current)
    secret_data = parse_secret_payload
    access_token = secret_data["access_token"]
    expires_at = parse_time(secret_data["expires_at"])

    if access_token.is_a?(String) && !access_token.empty? && (expires_at.nil? || expires_at > now + REFRESH_WINDOW_SECONDS)
      return access_token
    end

    refresh_token = secret_data["refresh_token"]
    unless refresh_token.is_a?(String) && !refresh_token.empty?
      raise OauthError, "oauth access token unavailable and no refresh_token configured"
    end

    config = oauth_config(require_authorization_url: false)
    form = {
      "grant_type" => "refresh_token",
      "refresh_token" => refresh_token,
      "client_id" => config[:client_id]
    }
    client_secret = secret_data["client_secret"].presence || config[:client_secret]
    form["client_secret"] = client_secret if client_secret.present?
    form["resource"] = config[:resource] if config[:resource].present?

    token_response = exchange_token!(config[:token_url], form)
    token_data = build_token_record(token_response, now: now, fallback_refresh_token: refresh_token)

    secret_data.merge!(token_data)
    @connection.secret = JSON.generate(secret_data)
    @connection.save!

    token_data.fetch("access_token")
  end

  def authorization_header!(now: Time.current)
    token = access_token!(now: now)
    token_type = parse_secret_payload["token_type"].presence || "Bearer"
    scheme = token_type.casecmp("bearer").zero? ? "Bearer" : token_type
    "#{scheme} #{token}"
  end

  private

  def oauth_config(require_authorization_url:)
    meta = @connection.metadata
    client_id = meta["client_id"]
    token_url = meta["token_url"]
    authorization_url = meta["authorization_url"]

    raise ConfigurationError, "missing client_id" unless client_id.is_a?(String) && !client_id.strip.empty?
    raise ConfigurationError, "missing token_url" unless token_url.is_a?(String) && !token_url.strip.empty?
    parse_endpoint_uri(token_url, "token_url")

    if require_authorization_url
      raise ConfigurationError, "missing authorization_url" unless authorization_url.is_a?(String) && !authorization_url.strip.empty?
      parse_endpoint_uri(authorization_url, "authorization_url")
    end

    {
      client_id: client_id,
      client_secret: meta["client_secret"],
      authorization_url: authorization_url,
      token_url: token_url,
      redirect_uri: meta["redirect_uri"],
      scope: meta["scope"] || meta["scopes"],
      resource: (meta["resource"].presence || meta["upstream_url"].presence)
    }
  end

  def normalize_scope(value)
    case value
    when String
      value.strip.presence
    when Array
      parts = value.filter_map { |item| item.is_a?(String) ? item.strip.presence : nil }
      parts.empty? ? nil : parts.join(" ")
    else
      nil
    end
  end

  def parse_endpoint_uri(url, label)
    uri = URI.parse(url.to_s)
    unless uri.is_a?(URI::HTTPS) || (uri.is_a?(URI::HTTP) && %w[127.0.0.1 ::1 localhost].include?(uri.hostname))
      raise ConfigurationError, "invalid #{label}"
    end
    raise ConfigurationError, "invalid #{label}" if uri.host.blank?

    uri
  rescue URI::InvalidURIError
    raise ConfigurationError, "invalid #{label}"
  end

  def parse_secret_payload
    raw = @connection.secret
    return {} if raw.blank?

    parsed = JSON.parse(raw)
    parsed.is_a?(Hash) ? parsed : {}
  rescue JSON::ParserError
    {}
  end

  def parse_time(value)
    return nil if value.blank?

    Time.iso8601(value.to_s)
  rescue ArgumentError
    nil
  end

  def exchange_token!(token_url, form)
    uri = parse_endpoint_uri(token_url, "token_url")
    request = Net::HTTP::Post.new(uri)
    request["Content-Type"] = "application/x-www-form-urlencoded"
    request["Accept"] = "application/json"
    request["User-Agent"] = "agent-plane-broker"
    request.body = URI.encode_www_form(form)

    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = uri.scheme == "https"
    http.open_timeout = 5
    http.read_timeout = 10
    http.write_timeout = 5 if http.respond_to?(:write_timeout=)

    response = http.request(request)
    code = response.code.to_i
    unless code >= 200 && code < 300
      raise OauthError, "oauth token endpoint returned HTTP #{code}"
    end

    parsed = JSON.parse(response.body.to_s)
    raise OauthError, "oauth token response must be a JSON object" unless parsed.is_a?(Hash)

    parsed
  rescue JSON::ParserError
    raise OauthError, "invalid JSON from oauth token endpoint"
  rescue Timeout::Error, SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError => e
    raise OauthError, "oauth token endpoint network error: #{e.class}"
  end

  def build_token_record(parsed, now:, fallback_refresh_token:)
    access_token = parsed["access_token"]
    unless access_token.is_a?(String) && !access_token.empty?
      raise OauthError, "oauth token response missing access_token"
    end

    refresh_token = parsed["refresh_token"].is_a?(String) && !parsed["refresh_token"].empty? ?
      parsed["refresh_token"] : fallback_refresh_token
    token_type = parsed["token_type"].is_a?(String) && !parsed["token_type"].strip.empty? ?
      parsed["token_type"].strip : "Bearer"

    expires_at = if parsed["expires_in"].is_a?(Numeric) && parsed["expires_in"] > 0
      (now + parsed["expires_in"].to_i).utc.iso8601
    elsif parsed["expires_at"].present?
      parsed_time = parse_time(parsed["expires_at"])
      parsed_time&.utc&.iso8601
    end

    record = {
      "access_token" => access_token,
      "token_type" => token_type,
      "expires_at" => expires_at
    }
    record["refresh_token"] = refresh_token if refresh_token.present?
    record
  end
end
