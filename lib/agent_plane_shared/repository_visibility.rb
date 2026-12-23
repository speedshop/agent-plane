require "json"

class RepositoryVisibility
  CACHE_SECONDS = 30
  CACHE_SIZE = 256

  def initialize
    @cache = {}
    @lock = Mutex.new
  end

  def lookup(slug)
    slug = slug.downcase
    if (configured = ENV["AP_REPOSITORY_VISIBILITIES_JSON"])
      map = JSON.parse(configured, allow_duplicate_key: false, max_nesting: 2)
      return unless map.is_a?(Hash)

      if map.key?(slug)
        return map[slug] if TemplateCatalog::ALLOWED_VISIBILITIES.include?(map[slug])
        return
      end
    end

    now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    cached = @lock.synchronize { @cache[slug] }
    return cached.last if cached && cached.first > now

    visibility = github_visibility(slug)
    return unless visibility

    @lock.synchronize do
      @cache.shift if @cache.size >= CACHE_SIZE
      @cache[slug] = [now + CACHE_SECONDS, visibility]
    end
    visibility
  rescue JSON::ParserError
    nil
  end

  private

  def github_visibility(slug)
    require_relative "http_client"
    client = AgentPlaneShared::HttpClient.new(
      base_url: "https://api.github.com", connect_timeout: 2, total_timeout: 4,
      max_response_bytes: 256 * 1024, retry_delays: [],
      default_headers: {"User-Agent" => "agent-plane", "Accept" => "application/vnd.github+json"}
    )
    response = client.json_request(:get, "/repos/#{slug}")
    return unless response.status == 200

    data = response.json(max_nesting: 16)
    return unless data.is_a?(Hash) && data["full_name"].is_a?(String) && data["full_name"].casecmp?(slug)
    return "public" if data["visibility"] == "public" && data["private"] == false
    return "private" if data["visibility"] == "private" && data["private"] == true
  rescue AgentPlaneShared::HttpClient::Error
    nil
  end
end
