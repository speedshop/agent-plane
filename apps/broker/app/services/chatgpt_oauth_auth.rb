require "base64"
require "digest"
require "json"
require "net/http"
require "uri"

class ChatgptOauthAuth
  DEFAULT_TOKEN_URL = "https://auth.openai.com/oauth/token"
  DEFAULT_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
  CODEX_VERSION = HarnessProfile::ADAPTERS.fetch("codex").fetch("package_version").freeze
  CODEX_ORIGINATOR = "codex_cli_rs".freeze
  CODEX_USER_AGENT = "#{CODEX_ORIGINATOR}/#{CODEX_VERSION}".freeze
  OPENAI_AUTH_CLAIM = "https://api.openai.com/auth".freeze
  ACCOUNT_ID_PATTERN = /\A[\x21-\x7E]{1,128}\z/
  REFRESH_MARGIN_SECONDS = 300
  CONNECT_TIMEOUT_SECONDS = 5
  READ_TIMEOUT_SECONDS = 10
  MAX_RESPONSE_BYTES = 65_536

  @mutex = Mutex.new
  @cache = {}

  class << self
    def resolve_bearer_token(raw_credential, route_name: "chatgpt", env: {}, force_refresh: false)
      credential = raw_credential.to_s.strip
      return nil if credential.empty?

      parsed = parse_credential(credential)
      return nil unless parsed

      if parsed[:mode] == :raw_token
        return force_refresh ? nil : parsed[:access_token]
      end

      source_digest = Digest::SHA256.hexdigest(credential)
      token_url = resolve_token_url(env)
      client_id = parsed[:client_id] || resolve_client_id(env)
      cache_key = [route_name.to_s, source_digest].freeze

      @mutex.synchronize do
        now = Time.now.to_i
        state = current_state(route_name: route_name, source_digest: source_digest, cache_key: cache_key, parsed: parsed)

        needs_refresh = force_refresh ||
          state[:access_token].nil? ||
          (state[:expires_at] && now >= state[:expires_at] - REFRESH_MARGIN_SECONDS)

        unless needs_refresh
          @cache[cache_key] = state
          return state[:access_token]
        end

        refresh_token = state[:refresh_token]
        unless refresh_token && token_url
          return force_refresh ? nil : state[:access_token]
        end

        refreshed = exchange_refresh_token(token_url, client_id: client_id, refresh_token: refresh_token)
        unless refreshed
          record_refresh_error(route_name: route_name, source_digest: source_digest, error: "token refresh failed")
          return force_refresh ? nil : state[:access_token]
        end

        new_access = refreshed[:access_token]
        new_refresh = refreshed[:refresh_token] || refresh_token
        new_expires_at = decode_jwt_exp(new_access) || (Time.now.to_i + refreshed[:expires_in])

        new_state = {
          access_token: new_access.freeze,
          refresh_token: new_refresh.freeze,
          expires_at: new_expires_at
        }.freeze

        persist_state(
          route_name: route_name,
          source_digest: source_digest,
          access_token: new_access,
          refresh_token: new_refresh,
          expires_at: new_expires_at
        )
        @cache[cache_key] = new_state
        new_access
      end
    end

    def refreshable?(raw_credential, route_name: "chatgpt")
      credential = raw_credential.to_s.strip
      return false if credential.empty?

      parsed = parse_credential(credential)
      return false unless parsed && parsed[:mode] == :oauth_json

      return true if parsed[:refresh_token].present?

      source_digest = Digest::SHA256.hexdigest(credential)
      persisted = load_persisted(route_name, source_digest)
      persisted.present? && persisted[:refresh_token].present?
    end

    def inspect_credential(raw_credential, route_name: "chatgpt", now: Time.current)
      credential = raw_credential.to_s.strip
      return nil if credential.empty?

      parsed = parse_credential(credential)
      return nil unless parsed

      now_i = now.to_i
      if parsed[:mode] == :raw_token
        exp = decode_jwt_exp(parsed[:access_token])
        expired = exp.present? && exp <= now_i
        return {
          expired: expired,
          refreshable: false,
          expires_at: exp ? Time.at(exp).utc : nil,
          refresh_error: nil
        }
      end

      source_digest = Digest::SHA256.hexdigest(credential)
      persisted = load_persisted(route_name, source_digest)
      access_token = persisted&.dig(:access_token) || parsed[:access_token]
      refresh_token = persisted&.dig(:refresh_token) || parsed[:refresh_token]
      refresh_error = persisted&.dig(:last_refresh_error)
      exp = persisted&.dig(:expires_at) || decode_jwt_exp(access_token)
      token_expired = exp.present? && exp <= now_i
      has_refresh = refresh_token.present?

      {
        expired: token_expired && (!has_refresh || refresh_error.present?),
        refreshable: has_refresh,
        expires_at: exp ? Time.at(exp).utc : nil,
        refresh_error: refresh_error
      }
    end

    def decode_jwt_payload(token)
      return nil unless token.is_a?(String)

      parts = token.split(".", -1)
      return nil unless parts.length == 3 && parts.none?(&:empty?)

      payload_b64 = parts[1]
      padded = payload_b64 + ("=" * ((4 - (payload_b64.length % 4)) % 4))
      decoded = Base64.urlsafe_decode64(padded)
      payload = JSON.parse(decoded, max_nesting: 10)
      payload.is_a?(Hash) ? payload : nil
    rescue ArgumentError, JSON::ParserError, EncodingError
      nil
    end

    def decode_jwt_exp(token)
      payload = decode_jwt_payload(token)
      return nil unless payload && payload["exp"].is_a?(Numeric)

      payload["exp"].to_i
    end

    def extract_account_id(token)
      payload = decode_jwt_payload(token)
      return nil unless payload

      auth = payload[OPENAI_AUTH_CLAIM]
      return nil unless auth.is_a?(Hash)

      account_id = auth["chatgpt_account_id"]
      return nil unless account_id.is_a?(String) && ACCOUNT_ID_PATTERN.match?(account_id)

      account_id
    end

    def codex_attribution_headers(token)
      headers = {
        "originator" => CODEX_ORIGINATOR,
        "user-agent" => CODEX_USER_AGENT
      }
      account_id = extract_account_id(token)
      headers["chatgpt-account-id"] = account_id if account_id
      headers
    end

    def clear_cache!
      @mutex.synchronize { @cache.clear }
    end

    private

    def parse_credential(credential)
      return {mode: :raw_token, access_token: credential, refresh_token: nil, client_id: nil} unless credential.start_with?("{")

      data = JSON.parse(credential, max_nesting: 10)
      return {mode: :raw_token, access_token: credential, refresh_token: nil, client_id: nil} unless data.is_a?(Hash)

      tokens = data["tokens"].is_a?(Hash) ? data["tokens"] : nil
      access_token = non_empty(tokens&.[]("access_token")) || non_empty(data["access_token"])
      refresh_token = non_empty(tokens&.[]("refresh_token")) || non_empty(data["refresh_token"])
      client_id = non_empty(data["client_id"]) || non_empty(tokens&.[]("client_id"))

      if access_token.nil? && refresh_token.nil?
        return {mode: :raw_token, access_token: credential, refresh_token: nil, client_id: nil}
      end

      {
        mode: :oauth_json,
        access_token: access_token,
        refresh_token: refresh_token,
        client_id: client_id
      }
    rescue JSON::ParserError
      {mode: :raw_token, access_token: credential, refresh_token: nil, client_id: nil}
    end

    def current_state(route_name:, source_digest:, cache_key:, parsed:)
      cached = @cache[cache_key]
      return cached if cached

      persisted = load_persisted(route_name, source_digest)
      return persisted if persisted

      {
        access_token: parsed[:access_token]&.freeze,
        refresh_token: parsed[:refresh_token]&.freeze,
        expires_at: decode_jwt_exp(parsed[:access_token])
      }.freeze
    end

    def load_persisted(route_name, source_digest)
      return nil unless db_available?

      record = OauthRouteToken.uncached { OauthRouteToken.find_by(route_name: route_name.to_s) }
      return nil unless record && record.source_digest == source_digest

      access = record.access_token
      return nil if access.nil? || access.empty?

      {
        access_token: access.freeze,
        refresh_token: record.refresh_token&.freeze,
        expires_at: record.expires_at&.to_i || decode_jwt_exp(access),
        last_refresh_error: record.last_refresh_error
      }.freeze
    rescue Connection::DecryptionError, ActiveRecord::ActiveRecordError => e
      Rails.logger.warn("chatgpt_oauth_auth persisted token read failed route=#{route_name} error=#{e.class}")
      nil
    end

    def persist_state(route_name:, source_digest:, access_token:, refresh_token:, expires_at:)
      return unless db_available?

      record = OauthRouteToken.find_or_initialize_by(route_name: route_name.to_s)
      record.source_digest = source_digest
      record.access_token = access_token
      record.refresh_token = refresh_token
      record.expires_at = expires_at ? Time.at(expires_at).utc : nil
      record.refreshed_at = Time.current
      record.last_refresh_error = nil
      record.save!
    rescue Connection::DecryptionError, ActiveRecord::ActiveRecordError => e
      Rails.logger.warn("chatgpt_oauth_auth persisted token write failed route=#{route_name} error=#{e.class}")
    end

    def record_refresh_error(route_name:, source_digest:, error:)
      return unless db_available?

      record = OauthRouteToken.find_by(route_name: route_name.to_s, source_digest: source_digest)
      return unless record

      record.update!(last_refresh_error: error.to_s.byteslice(0, 200))
    rescue ActiveRecord::ActiveRecordError
      nil
    end

    def db_available?
      ActiveRecord::Base.connection.data_source_exists?("oauth_route_tokens")
    rescue ActiveRecord::ActiveRecordError
      false
    end

    def resolve_token_url(env)
      raw = non_empty(env["CHATGPT_OAUTH_TOKEN_URL"]) || non_empty(ENV["CHATGPT_OAUTH_TOKEN_URL"]) || DEFAULT_TOKEN_URL
      uri = URI.parse(raw)
      secure = uri.is_a?(URI::HTTPS) || (uri.is_a?(URI::HTTP) && %w[127.0.0.1 ::1 localhost].include?(uri.hostname))
      return nil unless secure && uri.hostname.present? && !uri.userinfo && !uri.fragment && !uri.hostname.include?("%")

      uri.to_s
    rescue URI::InvalidURIError
      nil
    end

    def resolve_client_id(env)
      non_empty(env["CHATGPT_OAUTH_CLIENT_ID"]) || non_empty(ENV["CHATGPT_OAUTH_CLIENT_ID"]) || DEFAULT_CLIENT_ID
    end

    def exchange_refresh_token(token_url, client_id:, refresh_token:)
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
        "client_id" => client_id,
        "refresh_token" => refresh_token
      )

      response = http.request(request)
      unless response.is_a?(Net::HTTPSuccess)
        Rails.logger.warn("chatgpt_oauth_auth token exchange failed status=#{response.code}")
        return nil
      end

      body = response.body.to_s
      return nil if body.empty? || body.bytesize > MAX_RESPONSE_BYTES

      payload = JSON.parse(body, max_nesting: 10)
      return nil unless payload.is_a?(Hash)

      access_token = non_empty(payload["access_token"])
      return nil unless access_token

      rotated_refresh = non_empty(payload["refresh_token"])
      expires_in = payload["expires_in"].to_i
      expires_in = 3600 if expires_in <= 0

      {access_token: access_token, refresh_token: rotated_refresh, expires_in: expires_in}
    rescue SocketError, SystemCallError, IOError, Timeout::Error, OpenSSL::SSL::SSLError, Net::HTTPError, JSON::ParserError, URI::InvalidURIError
      Rails.logger.warn("chatgpt_oauth_auth token exchange error")
      nil
    end

    def non_empty(value)
      value.is_a?(String) && !value.strip.empty? ? value.strip : nil
    end
  end
end
