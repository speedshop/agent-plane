require "json"
require "net/http"
require "uri"

# Optional cached metadata enrichment from models.dev/api.json.
# Joins live discovered models by (inference_provider, model_id) to attach
# family, release_date, reasoning, reasoning_options, tool_call, modalities,
# limit, and cost. Fails open to {} when offline or unreachable and NEVER hides
# newly released (day-0) models absent from models.dev.
class ModelsDevCatalog
  DEFAULT_API_URL = "https://models.dev/api.json".freeze
  DEFAULT_TTL_SECONDS = 3600
  CONNECT_TIMEOUT_SECONDS = 2
  READ_TIMEOUT_SECONDS = 3
  MAX_RESPONSE_BYTES = 16 * 1024 * 1024

  PROVIDER_ALIASES = {
    "claude" => %w[anthropic],
    "claude-code" => %w[anthropic],
    "chatgpt" => %w[openai],
    "google-api" => %w[google],
    "google-vertex" => %w[google-vertex google],
    "vercel-ai-gateway" => %w[vercel]
  }.freeze

  ENRICHMENT_KEYS = %w[
    family
    release_date
    reasoning
    reasoning_options
    tool_call
    modalities
    limit
    cost
  ].freeze

  @mutex = Mutex.new
  @default = nil

  def self.default
    @mutex.synchronize do
      @default ||= new
    end
  end

  def self.reset!
    @mutex.synchronize do
      @default = nil
    end
  end

  def initialize(api_url: nil, cache_path: nil, ttl_seconds: nil, data: nil, env: ENV)
    default_url = (defined?(Rails) && Rails.respond_to?(:env) && Rails.env.test?) ? "disabled" : DEFAULT_API_URL
    @api_url = api_url.nil? ? env.fetch("MODELS_DEV_API_URL", default_url) : api_url
    @cache_path = cache_path.nil? ? env["MODELS_DEV_CACHE_PATH"] : cache_path
    @ttl_seconds = parse_ttl(ttl_seconds.nil? ? env.fetch("MODELS_DEV_TTL_SECONDS", DEFAULT_TTL_SECONDS) : ttl_seconds)
    @mutex = Mutex.new
    @static_data = data.is_a?(Hash) ? data : nil
    @cached_data = nil
    @cached_at = nil
  end

  def lookup(provider:, model_id:)
    return nil if model_id.nil? || model_id.to_s.empty?

    catalog = load_catalog
    return nil unless catalog.is_a?(Hash) && !catalog.empty?

    model_candidates = [model_id.to_s]
    if model_id.to_s.include?("/")
      model_candidates << model_id.to_s.split("/", 2).last
    end

    provider_candidates = provider_keys_for(provider)
    provider_candidates.each do |prov_key|
      prov_entry = catalog[prov_key]
      next unless prov_entry.is_a?(Hash)

      models_map = prov_entry["models"]
      next unless models_map.is_a?(Hash)

      model_candidates.each do |candidate_id|
        raw = models_map[candidate_id]
        next unless raw.is_a?(Hash)

        return normalize_metadata(raw)
      end
    end

    nil
  end

  def models_for_provider(provider)
    catalog = load_catalog
    return [] unless catalog.is_a?(Hash) && !catalog.empty?

    ids = []
    provider_keys_for(provider).each do |prov_key|
      prov_entry = catalog[prov_key]
      next unless prov_entry.is_a?(Hash)

      models_map = prov_entry["models"]
      next unless models_map.is_a?(Hash)

      models_map.each do |model_id, meta|
        next unless model_id.is_a?(String) && !model_id.empty?
        if meta.is_a?(Hash)
          modalities = meta["modalities"]
          if modalities.is_a?(Hash) && modalities["output"].is_a?(Array) && !modalities["output"].include?("text")
            next
          end
        end
        ids << model_id
      end
      break unless ids.empty?
    end

    ids.uniq
  end

  def clear_cache!
    @mutex.synchronize do
      @cached_data = nil
      @cached_at = nil
    end
  end

  private

  def provider_keys_for(provider)
    return [] if provider.nil? || provider.to_s.strip.empty?

    slug = provider.to_s.strip.downcase
    ([slug] + Array(PROVIDER_ALIASES[slug])).uniq
  end

  def normalize_metadata(raw)
    out = {}
    out["family"] = raw["family"].to_s if raw["family"].is_a?(String) && !raw["family"].empty?
    out["release_date"] = raw["release_date"].to_s if raw["release_date"].is_a?(String) && !raw["release_date"].empty?
    out["reasoning"] = raw["reasoning"] if raw["reasoning"] == true || raw["reasoning"] == false
    if raw["reasoning_options"].is_a?(Array) && !raw["reasoning_options"].empty?
      opts = extract_reasoning_options(raw["reasoning_options"])
      out["reasoning_options"] = opts unless opts.empty?
    end
    out["tool_call"] = raw["tool_call"] if raw["tool_call"] == true || raw["tool_call"] == false
    out["modalities"] = raw["modalities"] if raw["modalities"].is_a?(Hash) && !raw["modalities"].empty?
    out["limit"] = raw["limit"] if raw["limit"].is_a?(Hash) && !raw["limit"].empty?
    out["cost"] = raw["cost"] if raw["cost"].is_a?(Hash) && !raw["cost"].empty?
    out.empty? ? nil : out
  end

  def extract_reasoning_options(raw_options)
    values = []
    raw_options.each do |entry|
      if entry.is_a?(String)
        cleaned = entry.strip
        values << cleaned unless cleaned.empty?
      elsif entry.is_a?(Hash)
        next unless entry["type"].nil? || entry["type"].to_s == "effort"

        raw_vals = entry["values"]
        next unless raw_vals.is_a?(Array)

        raw_vals.each do |v|
          next unless v.is_a?(String)

          cleaned = v.strip
          values << cleaned unless cleaned.empty?
        end
      end
    end
    values.uniq
  end

  def load_catalog
    return @static_data if @static_data

    now = monotonic_now
    @mutex.synchronize do
      if !@cached_data.nil? && !@cached_at.nil? && (now - @cached_at) < @ttl_seconds
        return @cached_data
      end
    end

    fresh = read_disk_cache_if_fresh || fetch_remote_catalog || read_disk_cache_stale || {}

    @mutex.synchronize do
      @cached_data = fresh
      @cached_at = monotonic_now
    end

    fresh
  end

  def read_disk_cache_if_fresh
    return nil unless @cache_path.is_a?(String) && !@cache_path.strip.empty? && File.file?(@cache_path)

    mtime = File.mtime(@cache_path)
    return nil if (Time.now - mtime) >= @ttl_seconds && remote_fetch_enabled?

    parse_json_file(@cache_path)
  rescue StandardError
    nil
  end

  def read_disk_cache_stale
    return nil unless @cache_path.is_a?(String) && !@cache_path.strip.empty? && File.file?(@cache_path)

    parse_json_file(@cache_path)
  rescue StandardError
    nil
  end

  def parse_json_file(path)
    content = File.read(path)
    parsed = JSON.parse(content, allow_comments: false, max_nesting: 32)
    parsed.is_a?(Hash) ? parsed : nil
  rescue StandardError
    nil
  end

  def remote_fetch_enabled?
    return false unless @api_url.is_a?(String)

    stripped = @api_url.strip
    return false if stripped.empty? || %w[disabled none off false].include?(stripped.downcase)

    true
  end

  def fetch_remote_catalog
    return nil unless remote_fetch_enabled?

    uri = URI.parse(@api_url.strip)
    return nil unless uri.is_a?(URI::HTTP) || uri.is_a?(URI::HTTPS)

    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = uri.scheme == "https"
    http.open_timeout = CONNECT_TIMEOUT_SECONDS
    http.read_timeout = READ_TIMEOUT_SECONDS
    http.write_timeout = READ_TIMEOUT_SECONDS if http.respond_to?(:write_timeout=)

    request = Net::HTTP::Get.new(uri.request_uri)
    request["Accept"] = "application/json"

    body = +"".b
    http.start do |conn|
      conn.request(request) do |response|
        return nil unless response.code.to_i == 200

        response.read_body do |chunk|
          return nil if body.bytesize + chunk.bytesize > MAX_RESPONSE_BYTES
          body << chunk
        end
      end
    end

    return nil unless body.force_encoding(Encoding::UTF_8).valid_encoding?

    parsed = JSON.parse(body, allow_comments: false, max_nesting: 32)
    return nil unless parsed.is_a?(Hash)

    write_disk_cache(body)
    parsed
  rescue StandardError => error
    Rails.logger.warn("models.dev catalog unavailable, continuing without enrichment: #{error.class}") if defined?(Rails) && Rails.respond_to?(:logger) && Rails.logger
    nil
  end

  def write_disk_cache(body)
    return unless @cache_path.is_a?(String) && !@cache_path.strip.empty?

    tmp = "#{@cache_path}.tmp.#{Process.pid}.#{Thread.current.object_id}"
    File.write(tmp, body)
    File.rename(tmp, @cache_path)
  rescue StandardError
    nil
  end

  def parse_ttl(raw)
    val = Float(raw)
    val.finite? && val > 0 ? val : DEFAULT_TTL_SECONDS
  rescue ArgumentError, TypeError
    DEFAULT_TTL_SECONDS
  end

  def monotonic_now
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
end
