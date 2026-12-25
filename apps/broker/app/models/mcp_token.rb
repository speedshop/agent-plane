require "digest"
require "ipaddr"
require "json"
require "securerandom"
require "uri"

class McpToken < ActiveRecord::Base
  TOKEN_PREFIX = "ap_mcp_".freeze
  SANDBOX_TOOLKIT = "sandbox".freeze
  CATALOG_TOOLKIT = "catalog".freeze
  DISPATCHER_TOOLKIT = "dispatcher".freeze
  CLIENT_TOOLKIT = "client".freeze
  PLANE_TOOLKITS = [SANDBOX_TOOLKIT, CATALOG_TOOLKIT, DISPATCHER_TOOLKIT, CLIENT_TOOLKIT].freeze
  TOKEN_DIGEST_FORMAT = /\A[0-9a-f]{64}\z/
  SESSION_ID_FORMAT = /\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\z/
  TOOLKIT_FORMAT = /\A[a-z0-9]+(?:[._-][a-z0-9]+)*\z/
  MAX_TOOLKIT_LENGTH = 128
  MAX_COMPARTMENT_BYTES = 256
  MAX_TOOLS_JSON_BYTES = 16_384
  MAX_METADATA_JSON_BYTES = 16_384
  DEFAULT_TTL_SECONDS = 3600
  MIN_TTL_SECONDS = 1
  MAX_TTL_SECONDS = 30 * 86_400

  scope :active, ->(at: Time.current) { where(revoked_at: nil).where("expires_at > ?", at) }
  scope :for_session, ->(session_id) { where(session_id: session_id) }
  scope :for_compartment, ->(compartment) { where(compartment: compartment) }

  validates :token_digest, presence: true, uniqueness: true, format: {with: TOKEN_DIGEST_FORMAT}
  validates :session_id, presence: true, format: {with: SESSION_ID_FORMAT}
  validates :compartment, presence: true
  validates :toolkit, presence: true, length: {maximum: MAX_TOOLKIT_LENGTH}, format: {with: TOOLKIT_FORMAT}
  validates :connection_name, presence: true, unless: :plane_provided?
  validates :connection_name, length: {maximum: Connection::MAX_NAME_LENGTH}, format: {with: Connection::NAME_SLUG}, allow_blank: true
  validates :upstream_url, presence: true
  validates :expires_at, presence: true

  validate :validate_compartment
  validate :validate_upstream_url
  validate :validate_tool_lists
  validate :validate_metadata_json

  def self.digest(token)
    return nil unless token.is_a?(String) && !token.empty? && token.valid_encoding?

    Digest::SHA256.hexdigest(token)
  end

  def self.default_sandbox_upstream_url(settings = nil)
    env_url = ENV["BROKER_SANDBOX_MCP_URL"].presence
    return env_url if env_url

    uri = settings&.provisioner_uri
    uri ||= begin
      BrokerSettings.current.provisioner_uri
    rescue StandardError
      nil
    end
    if uri
      return "http://127.0.0.1/mcp/sandbox" if uri.scheme == "unix"
      return uri.to_s.sub(%r{/v1/sandboxes\z}, "/mcp/sandbox")
    end
    "http://127.0.0.1:4001/mcp/sandbox"
  end

  def self.default_catalog_upstream_url(_settings = nil)
    ENV["BROKER_CATALOG_MCP_URL"].presence || "http://127.0.0.1:4000/mcp/catalog"
  end

  def self.default_dispatcher_upstream_url(settings = nil)
    env_url = ENV["BROKER_DISPATCHER_MCP_URL"].presence
    return env_url if env_url

    uri = settings&.dispatcher_uri
    uri ||= begin
      BrokerSettings.current.dispatcher_uri
    rescue StandardError
      nil
    end
    if uri
      return "http://127.0.0.1/mcp/dispatcher" if uri.scheme == "unix"
      return uri.merge("/mcp/dispatcher").to_s
    end
    "http://127.0.0.1:4002/mcp/dispatcher"
  end

  def self.default_client_upstream_url(settings = nil)
    env_url = ENV["BROKER_CLIENT_MCP_URL"].presence
    return env_url if env_url

    default_dispatcher_upstream_url(settings).sub(%r{/mcp/dispatcher\z}, "/mcp/client")
  end

  def self.default_plane_upstream_url(toolkit, settings = nil)
    case toolkit
    when SANDBOX_TOOLKIT then default_sandbox_upstream_url(settings)
    when CATALOG_TOOLKIT then default_catalog_upstream_url(settings)
    when DISPATCHER_TOOLKIT then default_dispatcher_upstream_url(settings)
    when CLIENT_TOOLKIT then default_client_upstream_url(settings)
    end
  end

  def self.issue!(session_id:, compartment:, toolkit:, connection_name: nil, upstream_url: nil, allowed_tools: nil, forbidden_tools: nil, sandbox_grant: nil, metadata: nil, renewal_operation_id: nil, ttl_seconds: nil, max_ttl_seconds: MAX_TTL_SECONDS, settings: nil)
    plane_provided = PLANE_TOOLKITS.include?(toolkit)
    unless plane_provided
      Connection.resolve!(name: connection_name, compartment: compartment)
    end

    ttl = ttl_seconds.nil? ? [DEFAULT_TTL_SECONDS, max_ttl_seconds].min : ttl_seconds
    unless ttl.is_a?(Integer) && ttl.between?(MIN_TTL_SECONDS, max_ttl_seconds)
      record = new
      record.errors.add(:expires_at, "ttl_seconds must be an integer between #{MIN_TTL_SECONDS} and #{max_ttl_seconds}")
      raise ActiveRecord::RecordInvalid, record
    end

    resolved_upstream = if toolkit == SANDBOX_TOOLKIT
      upstream_url.presence || default_sandbox_upstream_url(settings)
    elsif toolkit == CATALOG_TOOLKIT
      upstream_url.presence || default_catalog_upstream_url(settings)
    elsif toolkit == DISPATCHER_TOOLKIT
      upstream_url.presence || default_dispatcher_upstream_url(settings)
    elsif toolkit == CLIENT_TOOLKIT
      upstream_url.presence || default_client_upstream_url(settings)
    else
      upstream_url
    end
    resolved_connection = plane_provided ? connection_name.presence : connection_name
    effective_allowed = if allowed_tools.nil?
      if toolkit == SANDBOX_TOOLKIT
        ["*"]
      elsif toolkit == CATALOG_TOOLKIT
        ["get_catalog_config", "propose_catalog_change"]
      elsif toolkit == CLIENT_TOOLKIT
        ["*"]
      end
    else
      allowed_tools
    end

    grant_hash = if sandbox_grant.is_a?(Hash) && metadata.is_a?(Hash)
      metadata.merge(sandbox_grant)
    elsif sandbox_grant.nil?
      metadata
    else
      sandbox_grant
    end
    serialized_metadata = nil
    unless grant_hash.nil?
      unless grant_hash.is_a?(Hash)
        record = new
        record.errors.add(:metadata_json, "must be a JSON object")
        raise ActiveRecord::RecordInvalid, record
      end
      serialized_metadata = JSON.generate(grant_hash)
    end

    allowed_list = normalize_tool_list(effective_allowed, field: :allowed_tools_json)
    forbidden_list = normalize_tool_list(forbidden_tools, field: :forbidden_tools_json)

    raw_token = "#{TOKEN_PREFIX}#{SecureRandom.hex(32)}"
    mcp_token = create!(
      token_digest: digest(raw_token),
      session_id: session_id,
      compartment: compartment,
      toolkit: toolkit,
      connection_name: resolved_connection,
      upstream_url: resolved_upstream,
      allowed_tools_json: JSON.generate(allowed_list),
      forbidden_tools_json: JSON.generate(forbidden_list),
      metadata_json: serialized_metadata,
      renewal_operation_id: renewal_operation_id,
      expires_at: Time.current + ttl.seconds
    )

    [mcp_token, raw_token]
  end

  def self.env_upstream_url(toolkit)
    slug = toolkit.to_s.strip.upcase.gsub(/[^A-Z0-9]+/, "_")
    return nil if slug.empty?

    ENV["BROKER_MCP_UPSTREAM_#{slug}"]&.strip.presence
  end

  def self.authenticate(token)
    return nil unless token.is_a?(String) && token.start_with?(TOKEN_PREFIX)

    token_hash = digest(token)
    return nil unless token_hash

    find_by(token_digest: token_hash)
  end

  def self.revoke_session!(session_id:, compartment:)
    now = Time.current
    where(session_id: session_id, compartment: compartment, revoked_at: nil)
      .update_all(revoked_at: now, updated_at: now)
  end

  def self.normalize_tool_list(list, field:)
    return [] if list.nil?

    unless list.is_a?(Array) && list.all? { |item| item.is_a?(String) && !item.strip.empty? && item.valid_encoding? }
      record = new
      record.errors.add(field, "must be an array of non-empty strings")
      raise ActiveRecord::RecordInvalid, record
    end

    list.map(&:strip).uniq
  end
  private_class_method :normalize_tool_list

  def plane_provided?
    PLANE_TOOLKITS.include?(toolkit)
  end

  def metadata
    return {} if metadata_json.blank?

    JSON.parse(metadata_json)
  end

  def upstream_headers
    Connection.extract_static_upstream_headers(metadata["upstream_headers"])
  end

  def sandbox_limits(settings)
    pinned = if toolkit == SANDBOX_TOOLKIT && ActiveRecord::Base.connection.data_source_exists?("pinned_session_policies")
      PinnedSessionPolicy.find_by(session_id: session_id, compartment: compartment)
    end
    SandboxGrant.limits(settings, sandbox_grant, pinned&.sandbox_grants&.dig("sandbox", "granted"))
  end

  def sandbox_grant
    metadata
  end

  def allowed_tools
    return [] if allowed_tools_json.blank?

    JSON.parse(allowed_tools_json)
  end

  def forbidden_tools
    return [] if forbidden_tools_json.blank?

    JSON.parse(forbidden_tools_json)
  end

  def tool_forbidden?(tool_name)
    return false unless tool_name.is_a?(String) && !tool_name.empty?

    forbidden_tools.any? { |pattern| matches_tool_pattern?(pattern, tool_name) }
  end

  def tool_allowed?(tool_name)
    return false unless tool_name.is_a?(String) && !tool_name.empty?

    allowed_tools.any? { |pattern| matches_tool_pattern?(pattern, tool_name) }
  end

  def revoked?
    revoked_at.present?
  end

  def expired?(at: Time.current)
    expires_at <= at
  end

  def active?(at: Time.current)
    !revoked? && !expired?(at: at)
  end

  def resolve_connection!
    Connection.resolve!(name: connection_name, compartment: compartment)
  end

  def to_api_hash
    hash = {
      "session_id" => session_id,
      "compartment" => compartment,
      "toolkit" => toolkit,
      "connection_name" => connection_name,
      "upstream_url" => upstream_url,
      "allowed_tools" => allowed_tools,
      "forbidden_tools" => forbidden_tools,
      "status" => revoked? ? "revoked" : (expired? ? "expired" : "active"),
      "expires_at" => expires_at&.utc&.iso8601,
      "revoked_at" => revoked_at&.utc&.iso8601,
      "created_at" => created_at&.utc&.iso8601
    }
    hash["sandbox_grant"] = sandbox_grant if plane_provided? && metadata_json.present?
    hash
  end

  def as_json(_options = nil)
    to_api_hash
  end

  private

  def matches_tool_pattern?(pattern, tool_name)
    return true if pattern == "*"
    return true if pattern == tool_name

    File.fnmatch?(pattern, tool_name, File::FNM_DOTMATCH)
  end

  def validate_compartment
    return if compartment.blank?

    if !compartment.is_a?(String) || !compartment.valid_encoding? || compartment.bytesize > MAX_COMPARTMENT_BYTES || compartment.strip.empty?
      errors.add(:compartment, "is invalid")
    end
  end

  TAILSCALE_CGNAT = IPAddr.new("100.64.0.0/10").freeze

  def validate_upstream_url
    return if upstream_url.blank?

    uri = URI.parse(upstream_url)
    host_allowed_http = if uri.is_a?(URI::HTTP) && uri.hostname.present?
      %w[127.0.0.1 ::1 localhost].include?(uri.hostname) ||
        (begin
          TAILSCALE_CGNAT.include?(IPAddr.new(uri.hostname))
        rescue IPAddr::InvalidAddressError
          false
        end)
    else
      false
    end
    valid = (uri.is_a?(URI::HTTPS) || host_allowed_http) &&
      uri.host.present? && !uri.userinfo && !uri.fragment
    errors.add(:upstream_url, "must be an HTTPS or loopback/tailnet HTTP URL") unless valid
  rescue URI::InvalidURIError
    errors.add(:upstream_url, "is invalid")
  end

  def validate_tool_lists
    {allowed_tools_json: allowed_tools_json, forbidden_tools_json: forbidden_tools_json}.each do |attr, raw|
      if !raw.is_a?(String) || !raw.valid_encoding? || raw.bytesize > MAX_TOOLS_JSON_BYTES
        errors.add(attr, "is invalid")
        next
      end

      parsed = JSON.parse(raw, allow_duplicate_key: false, max_nesting: 4)
      unless parsed.is_a?(Array) && parsed.all? { |item| item.is_a?(String) && !item.strip.empty? }
        errors.add(attr, "must be a JSON array of non-empty strings")
      end
    rescue JSON::ParserError
      errors.add(attr, "must be valid JSON")
    end
  end

  def validate_metadata_json
    return if metadata_json.nil?

    if !metadata_json.is_a?(String) || !metadata_json.valid_encoding? || metadata_json.bytesize > MAX_METADATA_JSON_BYTES
      errors.add(:metadata_json, "is invalid")
      return
    end

    parsed = JSON.parse(metadata_json, allow_duplicate_key: false, max_nesting: 8)
    unless parsed.is_a?(Hash)
      errors.add(:metadata_json, "must be a JSON object")
      return
    end
    if parsed.key?("upstream_headers") && !parsed["upstream_headers"].nil?
      if (err = Connection.validate_static_upstream_headers_hash(parsed["upstream_headers"]))
        errors.add(:metadata_json, err)
      end
    end
  rescue JSON::ParserError
    errors.add(:metadata_json, "must be valid JSON")
  end
end
