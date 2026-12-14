require "digest"
require "json"
require "net/http"
require "uri"

class GoogleVertexAuth
  DEFAULT_TOKEN_URL = "https://oauth2.googleapis.com/token"
  REFRESH_MARGIN_SECONDS = 120
  CONNECT_TIMEOUT_SECONDS = 5
  READ_TIMEOUT_SECONDS = 5
  MAX_RESPONSE_BYTES = 65_536

  @mutex = Mutex.new
  @cache = {}

  class << self
    def resolve_bearer_token(raw_credential, env: {})
      credential = raw_credential.to_s.strip
      return nil if credential.empty?

      parsed = parse_authorized_user(credential)
      return credential if parsed == :not_authorized_user
      return nil unless parsed

      token_url = resolve_token_url(env)
      return nil unless token_url

      cache_key = [token_url, Digest::SHA256.hexdigest(credential)].freeze

      @mutex.synchronize do
        now = Time.now.to_f
        entry = @cache[cache_key]
        return entry[:token] if entry && now < entry[:expires_at]

        refreshed = exchange_refresh_token(token_url, parsed)
        return nil unless refreshed

        ttl = [refreshed[:expires_in] - REFRESH_MARGIN_SECONDS, 0].max
        @cache[cache_key] = {
          token: refreshed[:token].freeze,
          expires_at: Time.now.to_f + ttl
        }.freeze
        refreshed[:token]
      end
    end

    def clear_cache!
      @mutex.synchronize { @cache.clear }
    end

    private

    def parse_authorized_user(credential)
      return :not_authorized_user unless credential.start_with?("{")

      data = JSON.parse(credential, max_nesting: 10)
      return :not_authorized_user unless data.is_a?(Hash) && data["type"] == "authorized_user"

      client_id = non_empty(data["client_id"])
      client_secret = non_empty(data["client_secret"])
      refresh_token = non_empty(data["refresh_token"])
      return nil unless client_id && client_secret && refresh_token

      {
        client_id: client_id,
        client_secret: client_secret,
        refresh_token: refresh_token
      }
    rescue JSON::ParserError
      :not_authorized_user
    end

    def resolve_token_url(env)
      raw = non_empty(env["GOOGLE_OAUTH_TOKEN_URL"]) || non_empty(ENV["GOOGLE_OAUTH_TOKEN_URL"]) || DEFAULT_TOKEN_URL
      uri = URI.parse(raw)
      secure = uri.is_a?(URI::HTTPS) || (uri.is_a?(URI::HTTP) && %w[127.0.0.1 ::1 localhost].include?(uri.hostname))
      return nil unless secure && uri.hostname.present? && !uri.userinfo && !uri.fragment && !uri.hostname.include?("%")

      uri.to_s
    rescue URI::InvalidURIError
      nil
    end

    def exchange_refresh_token(token_url, creds)
      uri = URI.parse(token_url)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.is_a?(URI::HTTPS)
      http.open_timeout = CONNECT_TIMEOUT_SECONDS
      http.read_timeout = READ_TIMEOUT_SECONDS
      http.max_retries = 0 if http.respond_to?(:max_retries=)

      request = Net::HTTP::Post.new(uri.request_uri)
      request["Accept"] = "application/json"
      request.set_form_data(
        "grant_type" => "refresh_token",
        "client_id" => creds[:client_id],
        "client_secret" => creds[:client_secret],
        "refresh_token" => creds[:refresh_token]
      )

      response = http.request(request)
      unless response.is_a?(Net::HTTPSuccess)
        Rails.logger.warn("google_vertex_auth token exchange failed status=#{response.code}")
        return nil
      end

      body = response.body.to_s
      return nil if body.empty? || body.bytesize > MAX_RESPONSE_BYTES

      payload = JSON.parse(body, max_nesting: 10)
      return nil unless payload.is_a?(Hash)

      access_token = non_empty(payload["access_token"])
      return nil unless access_token

      expires_in = payload["expires_in"].to_i
      expires_in = 3600 if expires_in <= 0

      {token: access_token, expires_in: expires_in}
    rescue SocketError, SystemCallError, IOError, Timeout::Error, OpenSSL::SSL::SSLError, Net::HTTPError, JSON::ParserError, URI::InvalidURIError
      Rails.logger.warn("google_vertex_auth token exchange error")
      nil
    end

    def non_empty(value)
      value.is_a?(String) && !value.strip.empty? ? value.strip : nil
    end
  end
end
