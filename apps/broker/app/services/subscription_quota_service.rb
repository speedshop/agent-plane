require "json"
require "net/http"
require "time"
require "uri"

class SubscriptionQuotaService
  include ModelRouteEndpoints

  CLAUDE_USAGE_URL = "https://api.anthropic.com/api/oauth/usage".freeze
  CHATGPT_USAGE_URL = "https://chatgpt.com/backend-api/wham/usage".freeze
  CLAUDE_OAUTH_BETA = "oauth-2025-04-20".freeze
  CLAUDE_USER_AGENT = "claude-code/2.1.273".freeze
  CACHE_TTL_SECONDS = 300
  PROBE_COOLDOWN_SECONDS = 300
  CONNECT_TIMEOUT_SECONDS = 3
  READ_TIMEOUT_SECONDS = 8
  MAX_RESPONSE_BYTES = 256 * 1024

  SESSION_MINS = 5 * 60
  WEEK_MINS = 7 * 24 * 60
  MONTH_MINS = 30 * 24 * 60

  CLAUDE_ROUTES = %w[claude-code claude anthropic].freeze
  CHATGPT_ROUTES = %w[chatgpt].freeze

  @mutex = Mutex.new
  @snapshots = {}
  @probe_attempted_at = {}

  class << self
    def reset!
      @mutex.synchronize do
        @snapshots.clear
        @probe_attempted_at.clear
      end
    end

    def record_headers(route_name:, provider:, headers:, now: Time.current)
      return unless headers

      normalized = normalize_headers(headers)
      return if normalized.empty?

      route = route_name.to_s
      prov = provider.to_s

      if CHATGPT_ROUTES.include?(route) || CHATGPT_ROUTES.include?(prov)
        windows = parse_codex_headers(normalized, now: now)
        store_snapshot("chatgpt", label: "Codex (ChatGPT)", provider_instance_id: "ap_codex", windows: windows, now: now)
      elsif CLAUDE_ROUTES.include?(route) || CLAUDE_ROUTES.include?(prov)
        windows = parse_claude_headers(normalized)
        store_snapshot("claude-code", label: "Claude", provider_instance_id: "ap_claude", windows: windows, now: now)
      end
    end

    def fetch_snapshot(id)
      @mutex.synchronize do
        entry = @snapshots[id]
        entry ? deep_dup(entry) : nil
      end
    end

    def store_snapshot(id, label:, provider_instance_id:, windows:, now: Time.current)
      return if windows.empty?

      @mutex.synchronize do
        @snapshots[id] = {
          "id" => id,
          "label" => label,
          "providerInstanceId" => provider_instance_id,
          "windows" => windows,
          "recorded_at" => now.to_f
        }
      end
    end

    def probe_allowed?(id, now: Time.current)
      @mutex.synchronize do
        last = @probe_attempted_at[id]
        return false if last && (now.to_f - last) < PROBE_COOLDOWN_SECONDS

        @probe_attempted_at[id] = now.to_f
        true
      end
    end

    def normalize_headers(headers)
      result = {}
      if headers.respond_to?(:each)
        headers.each do |key, value|
          next if key.nil?

          v = value.is_a?(Array) ? value.first : value
          result[key.to_s.downcase] = v.to_s.strip unless v.nil?
        end
      end
      result
    end

    def parse_claude_headers(headers)
      windows = []
      five_hour = build_claude_header_window(
        headers: headers,
        util_key: "anthropic-ratelimit-unified-5h-utilization",
        reset_key: "anthropic-ratelimit-unified-5h-reset",
        id: "five_hour",
        kind: "session",
        label: "Session"
      )
      windows << five_hour if five_hour

      seven_day = build_claude_header_window(
        headers: headers,
        util_key: "anthropic-ratelimit-unified-7d-utilization",
        reset_key: "anthropic-ratelimit-unified-7d-reset",
        id: "seven_day",
        kind: "weekly",
        label: "Weekly"
      )
      windows << seven_day if seven_day
      windows
    end

    def parse_codex_headers(headers, now: Time.current)
      windows = []
      primary = build_codex_header_window(
        headers: headers,
        prefix: "x-codex-primary",
        id: "primary",
        fallback_mins: SESSION_MINS,
        now: now
      )
      windows << primary if primary

      secondary = build_codex_header_window(
        headers: headers,
        prefix: "x-codex-secondary",
        id: "secondary",
        fallback_mins: WEEK_MINS,
        now: now
      )
      windows << secondary if secondary
      windows
    end

    def clamp_percent(value)
      num = Float(value)
      return nil unless num.finite?

      num.clamp(0.0, 100.0).round(1)
    rescue ArgumentError, TypeError
      nil
    end

    def iso_from_epoch(value)
      epoch = Float(value)
      return nil unless epoch.finite? && epoch > 0

      Time.at(epoch).utc.iso8601
    rescue ArgumentError, TypeError
      nil
    end

    def iso_from_string(value)
      return nil unless value.is_a?(String) && !value.strip.empty?

      Time.iso8601(value.strip).utc.iso8601
    rescue ArgumentError
      nil
    end

    def kind_for_duration(mins)
      return "monthly" if mins >= MONTH_MINS
      return "weekly" if mins >= WEEK_MINS

      "session"
    end

    def label_for_kind(kind)
      case kind
      when "session" then "Session"
      when "weekly" then "Weekly"
      when "monthly" then "Monthly"
      else "Other"
      end
    end

    private

    def build_claude_header_window(headers:, util_key:, reset_key:, id:, kind:, label:)
      raw_util = headers[util_key]
      return nil if raw_util.nil? || raw_util.empty?

      num = Float(raw_util)
      return nil unless num.finite?

      pct = num <= 1.0 ? clamp_percent(num * 100.0) : clamp_percent(num)
      return nil unless pct

      window = {"id" => id, "kind" => kind, "label" => label, "usedPercent" => pct}
      resets_at = iso_from_epoch(headers[reset_key])
      window["resetsAt"] = resets_at if resets_at
      window
    rescue ArgumentError, TypeError
      nil
    end

    def build_codex_header_window(headers:, prefix:, id:, fallback_mins:, now:)
      raw_pct = headers["#{prefix}-used-percent"]
      return nil if raw_pct.nil? || raw_pct.empty?

      pct = clamp_percent(raw_pct)
      return nil unless pct

      raw_mins = headers["#{prefix}-window-minutes"]
      mins = raw_mins && !raw_mins.empty? ? Integer(raw_mins, 10) : fallback_mins
      mins = fallback_mins unless mins.positive?
      kind = kind_for_duration(mins)

      window = {"id" => id, "kind" => kind, "label" => label_for_kind(kind), "usedPercent" => pct}
      resets_at = iso_from_epoch(headers["#{prefix}-reset-at"])
      if resets_at.nil? && (raw_after = headers["#{prefix}-reset-after-seconds"]) && !raw_after.empty?
        after_s = Float(raw_after)
        resets_at = (now + after_s).utc.iso8601 if after_s.finite? && after_s >= 0
      end
      window["resetsAt"] = resets_at if resets_at
      window
    rescue ArgumentError, TypeError
      nil
    end

    def deep_dup(hash)
      JSON.parse(JSON.generate(hash))
    end
  end

  def initialize(settings, env: nil)
    @settings = settings
    @env = env || settings.route_env || {}
  end

  def snapshot(now: Time.current)
    accounts = []
    %w[claude-code chatgpt].each do |id|
      account = resolve_account(id, now: now)
      accounts << account if account
    end
    {"version" => 1, "accounts" => accounts}
  end

  private

  def resolve_account(id, now:)
    cached = self.class.fetch_snapshot(id)
    if cached && (now.to_f - cached["recorded_at"].to_f) < CACHE_TTL_SECONDS
      return format_account(cached)
    end

    if self.class.probe_allowed?(id, now: now)
      probed = (id == "claude-code") ? probe_claude(now: now) : probe_chatgpt(now: now)
      return format_account(probed) if probed
    end

    cached ? format_account(cached) : nil
  end

  def format_account(entry)
    {
      "id" => entry["id"],
      "label" => entry["label"],
      "providerInstanceId" => entry["providerInstanceId"],
      "windows" => entry["windows"]
    }
  end

  def probe_claude(now:)
    raw = read_oauth_secret("claude-code", "claude-code") || read_oauth_secret("claude-code", "anthropic")
    return nil unless raw

    url = non_empty(@env["BROKER_CLAUDE_USAGE_URL"]) || CLAUDE_USAGE_URL
    body = http_get_json(url, {
      "Authorization" => "Bearer #{raw}",
      "Accept" => "application/json",
      "anthropic-beta" => CLAUDE_OAUTH_BETA,
      "User-Agent" => CLAUDE_USER_AGENT
    })
    return nil unless body.is_a?(Hash)

    windows = []
    if (five = body["five_hour"]).is_a?(Hash) && (pct = self.class.clamp_percent(five["utilization"]))
      w = {"id" => "five_hour", "kind" => "session", "label" => "Session", "usedPercent" => pct}
      resets_at = self.class.iso_from_string(five["resets_at"])
      w["resetsAt"] = resets_at if resets_at
      windows << w
    end
    if (seven = body["seven_day"]).is_a?(Hash) && (pct = self.class.clamp_percent(seven["utilization"]))
      w = {"id" => "seven_day", "kind" => "weekly", "label" => "Weekly", "usedPercent" => pct}
      resets_at = self.class.iso_from_string(seven["resets_at"])
      w["resetsAt"] = resets_at if resets_at
      windows << w
    end
    return nil if windows.empty?

    self.class.store_snapshot("claude-code", label: "Claude", provider_instance_id: "ap_claude", windows: windows, now: now)
    self.class.fetch_snapshot("claude-code")
  end

  def probe_chatgpt(now:)
    raw = read_oauth_secret("chatgpt", "chatgpt") || read_oauth_secret("chatgpt", "openai")
    return nil unless raw

    token = ChatgptOauthAuth.resolve_bearer_token(raw, route_name: "chatgpt", env: @env)
    return nil unless token

    url = non_empty(@env["BROKER_CHATGPT_USAGE_URL"]) || CHATGPT_USAGE_URL
    headers = {
      "Authorization" => "Bearer #{token}",
      "Accept" => "application/json",
      "OpenAI-Beta" => "codex-1",
      "Originator" => "Codex Desktop"
    }
    account_id = ChatgptOauthAuth.extract_account_id(token)
    headers["Chatgpt-Account-Id"] = account_id if account_id

    body = http_get_json(url, headers)
    return nil unless body.is_a?(Hash)

    rate_limit = body["rate_limit"]
    return nil unless rate_limit.is_a?(Hash)

    is_monthly = %w[free go].include?(body["plan_type"].to_s.downcase)
    windows = []
    [
      ["primary", rate_limit["primary_window"], is_monthly ? MONTH_MINS : SESSION_MINS],
      ["secondary", rate_limit["secondary_window"], WEEK_MINS]
    ].each do |win_id, raw_win, fallback_mins|
      next unless raw_win.is_a?(Hash)

      pct = self.class.clamp_percent(raw_win["used_percent"])
      next unless pct

      secs = raw_win["limit_window_seconds"]
      mins = (secs.is_a?(Numeric) && secs.positive?) ? (secs / 60.0) : fallback_mins
      kind = self.class.kind_for_duration(mins)
      w = {"id" => win_id, "kind" => kind, "label" => self.class.label_for_kind(kind), "usedPercent" => pct}
      resets_at = self.class.iso_from_epoch(raw_win["reset_at"])
      w["resetsAt"] = resets_at if resets_at
      windows << w
    end
    return nil if windows.empty?

    self.class.store_snapshot("chatgpt", label: "Codex (ChatGPT)", provider_instance_id: "ap_codex", windows: windows, now: now)
    self.class.fetch_snapshot("chatgpt")
  end

  def read_oauth_secret(name, provider)
    read_secret_value(
      file_keys: ["BROKER_ROUTE_#{env_slug(name)}_OAUTH_TOKEN_FILE", "BROKER_#{env_slug(provider)}_OAUTH_TOKEN_FILE"],
      value_keys: ["BROKER_ROUTE_#{env_slug(name)}_OAUTH_TOKEN", "BROKER_#{env_slug(provider)}_OAUTH_TOKEN"]
    )
  end

  def http_get_json(url, headers)
    uri = URI.parse(url)
    return nil unless %w[http https].include?(uri.scheme) && uri.host

    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = uri.scheme == "https"
    http.open_timeout = CONNECT_TIMEOUT_SECONDS
    http.read_timeout = READ_TIMEOUT_SECONDS
    http.write_timeout = READ_TIMEOUT_SECONDS if http.respond_to?(:write_timeout=)

    request = Net::HTTP::Get.new(uri.request_uri)
    headers.each { |k, v| request[k] = v }

    body = +"".b
    http.start do |conn|
      conn.request(request) do |response|
        return nil unless response.code.to_i == 200

        response.read_body do |chunk|
          body << chunk
          return nil if body.bytesize > MAX_RESPONSE_BYTES
        end
      end
    end

    JSON.parse(body.force_encoding(Encoding::UTF_8), max_nesting: 12)
  rescue StandardError => e
    if defined?(Rails) && Rails.respond_to?(:logger) && Rails.logger
      Rails.logger.warn("subscription quota probe failed url=#{url} error=#{e.class}")
    end
    nil
  end
end
