require "json"
require "securerandom"

class CapabilityGrant < ActiveRecord::Base
  class GrantAlreadyConsumed < StandardError; end

  IDENTITY_TYPES = %w[session sandbox].freeze
  CAPABILITIES = %w[git mcp inference database upstream_api dynamic_secret channel].freeze
  SANDBOX_CAPABILITIES = %w[git upstream_api dynamic_secret database].freeze
  SESSION_ONLY_CAPABILITIES = %w[inference].freeze
  SOURCES = %w[template approved_access_request].freeze
  ID_FORMAT = /\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\z/

  scope :active, ->(at: Time.current) { where(revoked_at: nil, consumed_at: nil).where("expires_at IS NULL OR expires_at > ?", at) }
  scope :for_identity, ->(identity_type, identity_id) { where(identity_type: identity_type.to_s, identity_id: identity_id.to_s) }
  scope :for_session, ->(session_id) { where(session_id: session_id.to_s) }
  scope :for_capability, ->(capability) { where(capability: capability.to_s) }

  validates :grant_id, presence: true, uniqueness: true, format: {with: ID_FORMAT}
  validates :identity_type, presence: true, inclusion: {in: IDENTITY_TYPES}
  validates :identity_id, presence: true, format: {with: ID_FORMAT}
  validates :session_id, format: {with: ID_FORMAT}, allow_nil: true
  validates :compartment, presence: true
  validates :capability, presence: true, inclusion: {in: CAPABILITIES}
  validates :source, presence: true, inclusion: {in: SOURCES}
  validates :scope_json, presence: true

  def scope
    parsed = JSON.parse(scope_json.to_s)
    parsed.is_a?(Hash) ? parsed : {}
  rescue JSON::ParserError
    {}
  end

  def revoked?
    revoked_at.present?
  end

  def consumed?
    consumed_at.present?
  end

  def expired?(at: Time.current)
    expires_at.present? && expires_at <= at
  end

  def active?(at: Time.current)
    !revoked? && !consumed? && !expired?(at: at)
  end

  def consume_single_use!(at: Time.current)
    return self unless single_use?

    rows = self.class.where(id: id, single_use: true, consumed_at: nil, revoked_at: nil)
      .where("expires_at IS NULL OR expires_at > ?", at)
      .update_all(consumed_at: at, updated_at: at)
    raise GrantAlreadyConsumed, "Single-use grant #{grant_id} has already been consumed" unless rows == 1

    reload
    if access_request_id.present? && ActiveRecord::Base.connection.data_source_exists?("access_requests")
      AccessRequest.where(request_id: access_request_id, status: "approved")
        .update_all(status: "consumed", consumed_at: at, updated_at: at)
    end
    if access_request_id.present? && session_id.present? && ActiveRecord::Base.connection.data_source_exists?("pinned_session_policies")
      pinned = PinnedSessionPolicy.find_by(session_id: session_id)
      if pinned && !pinned.approval_spent?(access_request_id)
        pinned.record_spent_approval!(access_request_id, metadata: {grant_id: grant_id, tool_name: tool_name})
      end
    end
    self
  end

  def revoke!(at: Time.current)
    return self if revoked?

    update!(revoked_at: at)
    self
  end

  def matches_request?(raw_target)
    return false unless raw_target.is_a?(Hash)

    target = raw_target.transform_keys(&:to_s)
    if single_use?
      return false unless matches_single_use_binding?(target)
    end

    s = scope
    return false if s.empty?

    case capability
    when "git"
      match_git?(s, target)
    when "mcp"
      match_mcp?(s, target)
    when "inference"
      match_inference?(s, target)
    when "database", "dynamic_secret"
      match_database?(s, target)
    when "channel"
      match_channel?(s, target)
    when "upstream_api"
      match_upstream_api?(s, target)
    else
      false
    end
  end

  def to_api_hash(at: Time.current)
    {
      "grant_id" => grant_id,
      "identity_type" => identity_type,
      "identity_id" => identity_id,
      "session_id" => session_id,
      "compartment" => compartment,
      "capability" => capability,
      "scope" => scope,
      "source" => source,
      "single_use" => single_use?,
      "tool_name" => tool_name,
      "arguments_sha256" => arguments_sha256,
      "access_request_id" => access_request_id,
      "status" => revoked? ? "revoked" : (consumed? ? "consumed" : (expired?(at: at) ? "expired" : "active")),
      "transferred_from_identity_id" => transferred_from_identity_id,
      "expires_at" => expires_at&.utc&.iso8601(6),
      "consumed_at" => consumed_at&.utc&.iso8601(6),
      "revoked_at" => revoked_at&.utc&.iso8601(6),
      "created_at" => created_at&.utc&.iso8601(6)
    }
  end

  def as_json(_options = nil)
    to_api_hash
  end

  private

  def matches_single_use_binding?(target)
    if tool_name.present?
      req_tool = target["tool"].presence || target["tool_name"].presence
      return false unless req_tool == tool_name
    end

    if arguments_sha256.present?
      req_digest = if target["arguments_sha256"].is_a?(String) && !target["arguments_sha256"].empty?
        target["arguments_sha256"]
      elsif target.key?("arguments")
        AccessRequest.compute_arguments_sha256(AccessRequest.canonical_arguments_json(target["arguments"]))
      else
        return false
      end
      return false unless ActiveSupport::SecurityUtils.secure_compare(req_digest, arguments_sha256)
    end

    true
  end

  def match_git?(s, target)
    repos = s["repositories"]
    return false unless repos.is_a?(Array) && !repos.empty?
    return false unless target["repository"].is_a?(String) && repos.include?(target["repository"])

    if s["branches"].is_a?(Array) && !s["branches"].empty?
      return false unless target["branch"].is_a?(String) && s["branches"].include?(target["branch"])
    end

    if s["permissions"].is_a?(Hash) && !s["permissions"].empty?
      if target["permissions"].is_a?(Hash)
        return false unless permissions_covered?(s["permissions"], target["permissions"])
      elsif target["permission"].is_a?(String)
        return false unless single_permission_covered?(s["permissions"], target["permission"], target["level"])
      end
    end

    true
  end

  def permissions_covered?(granted_perms, requested_perms)
    return false if requested_perms.empty?

    requested_perms.all? do |perm, req_level|
      granted_level = granted_perms[perm.to_s]
      next false unless granted_level

      level_allowed?(granted_level, req_level.to_s)
    end
  end

  def single_permission_covered?(granted_perms, permission_str, explicit_level)
    if permission_str.include?(":")
      perm, req_level = permission_str.split(":", 2)
    else
      perm = permission_str
      req_level = explicit_level.presence || "read"
    end
    granted_level = granted_perms[perm]
    return false unless granted_level

    level_allowed?(granted_level, req_level.to_s)
  end

  def level_allowed?(granted_level, requested_level)
    levels = NativeScopeValidator::PERMISSION_LEVELS
    if levels.key?(granted_level) && levels.key?(requested_level)
      levels[requested_level] <= levels[granted_level]
    else
      granted_level == requested_level
    end
  end

  def match_mcp?(s, target)
    if s["server"].present?
      return false unless target["server"] == s["server"]
    end

    tools = s["tools"]
    return false unless tools.is_a?(Array) && !tools.empty?
    return false unless target["tool"].is_a?(String) && tools.include?(target["tool"])

    if s["resources"].is_a?(Array) && !s["resources"].empty? && target["resource"].present?
      return false unless s["resources"].include?(target["resource"])
    end

    true
  end

  def match_inference?(s, target)
    return false unless s["providers"].is_a?(Array) || s["models"].is_a?(Array) || s["routes"].is_a?(Array)

    if s["providers"].is_a?(Array) && !s["providers"].empty?
      return false unless target["provider"].is_a?(String) && s["providers"].include?(target["provider"])
    end

    if s["models"].is_a?(Array) && !s["models"].empty?
      return false unless target["model"].is_a?(String) && s["models"].include?(target["model"])
    end

    if s["routes"].is_a?(Array) && !s["routes"].empty? && target["route"].present?
      return false unless s["routes"].include?(target["route"])
    end

    true
  end

  def match_database?(s, target)
    return false unless s["engine"].present? || s["database"].present? || s["role"].present?

    if s["engine"].present?
      return false unless target["engine"] == s["engine"]
    end
    if s["database"].present?
      return false unless target["database"] == s["database"]
    end
    if s["role"].present?
      return false unless target["role"] == s["role"]
    end

    true
  end

  def match_channel?(s, target)
    return false unless s["channel"].present? || s["host"].present?

    if s["provider"].present?
      return false unless target["provider"] == s["provider"]
    end
    if s["channel"].present?
      return false unless target["channel"] == s["channel"]
    end
    if s["actions"].is_a?(Array) && !s["actions"].empty? && target["action"].present?
      return false unless s["actions"].include?(target["action"])
    end
    if s["host"].present?
      return false unless target["host"] == s["host"]
    end
    if s["paths"].is_a?(Array) && !s["paths"].empty? && target["path"].present?
      return false unless s["paths"].include?(target["path"])
    end
    if s["methods"].is_a?(Array) && !s["methods"].empty? && target["method"].present?
      allowed_methods = s["methods"].map(&:upcase)
      return false unless allowed_methods.include?(target["method"].to_s.upcase)
    end

    true
  end

  def match_upstream_api?(s, target)
    return false unless s["host"].present?

    return false unless target["host"] == s["host"]

    if s["paths"].is_a?(Array) && !s["paths"].empty?
      return false unless target["path"].is_a?(String) && s["paths"].include?(target["path"])
    end
    if s["methods"].is_a?(Array) && !s["methods"].empty?
      allowed_methods = s["methods"].map(&:upcase)
      return false unless target["method"].is_a?(String) && allowed_methods.include?(target["method"].upcase)
    end
    if s["connection"].present? && target["connection"].present?
      return false unless target["connection"] == s["connection"]
    end
    if s["env_var"].present? && target["env_var"].present?
      return false unless target["env_var"] == s["env_var"]
    end

    true
  end
end
