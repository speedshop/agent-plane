require "json"

class PinnedSessionPolicy < ActiveRecord::Base
  class GrantEscalation < StandardError; end
  class ApprovalAlreadySpent < StandardError; end

  IMMUTABLE_COLUMNS = %w[
    session_id compartment project repository policy_revision
    template_name resolved_grants_json sandbox_grants_json pinned_at
  ].freeze

  validates :session_id, presence: true, uniqueness: true
  validates :compartment, :project, :repository, :policy_revision, :pinned_at, presence: true
  validate :pinned_fields_immutable, on: :update
  validate :spent_approvals_monotonic, on: :update

  def self.pin!(session_id:, compartment:, project:, repository:, policy_revision:, template_name: nil, resolved_grants: {}, sandbox_grants: nil)
    existing = find_by(session_id: session_id)
    return existing if existing

    grants_hash = resolved_grants.is_a?(Hash) ? deep_stringify(resolved_grants) : {}
    sb_grants = sandbox_grants.is_a?(Hash) ? deep_stringify(sandbox_grants) : extract_sandbox_grants(grants_hash)

    create!(
      session_id: session_id,
      compartment: compartment,
      project: project,
      repository: repository,
      policy_revision: policy_revision,
      template_name: template_name,
      resolved_grants_json: JSON.generate(grants_hash),
      sandbox_grants_json: JSON.generate(sb_grants),
      spent_approvals_json: "[]",
      reservations_json: "{}",
      pinned_at: Time.current
    )
  rescue ActiveRecord::RecordNotUnique
    find_by!(session_id: session_id)
  end

  def self.extract_sandbox_grants(grants)
    return {} unless grants.is_a?(Hash)

    extracted = {}

    if grants["sandbox"].is_a?(Hash)
      sandbox_granted = grants.dig("sandbox", "granted")
      extracted["sandbox"] = {"granted" => deep_dup_json(sandbox_granted)} if sandbox_granted.is_a?(Hash) || sandbox_granted.is_a?(Array)
    end

    if grants["env"].is_a?(Hash)
      env_sandbox = grants["env"].each_with_object({}) do |(env_var, entry), acc|
        next unless entry.is_a?(Hash)
        next if entry["sandbox"] == false
        acc[env_var.to_s] = deep_dup_json(entry.except("requestable"))
      end
      extracted["env"] = env_sandbox unless env_sandbox.empty?
    end

    if grants["mcp"].is_a?(Hash)
      parent_sandbox = grants.dig("mcp", "sandbox") == true
      mcp_sandbox = grants["mcp"].each_with_object({}) do |(toolkit, entry), acc|
        next if toolkit.to_s == "sandbox"
        next unless entry.is_a?(Hash) && (parent_sandbox || entry["sandbox"] == true)
        next unless entry["granted"].is_a?(Array)
        acc[toolkit.to_s] = {
          "sandbox" => true,
          "connection" => entry["connection"],
          "granted" => deep_dup_json(entry["granted"])
        }.compact
      end
      extracted["mcp"] = mcp_sandbox unless mcp_sandbox.empty?
    end

    grants.each do |capability, config|
      next if %w[sandbox env mcp].include?(capability.to_s)
      next unless config.is_a?(Hash) && config["sandbox"] == true
      next unless config.key?("granted")

      extracted[capability.to_s] = {
        "sandbox" => true,
        "granted" => deep_dup_json(config["granted"])
      }
    end

    extracted
  end

  def resolved_grants
    parse_json_hash(resolved_grants_json)
  end

  def sandbox_grants
    parse_json_hash(sandbox_grants_json)
  end

  def spent_approvals
    parsed = JSON.parse(spent_approvals_json.to_s)
    parsed.is_a?(Array) ? parsed : []
  rescue JSON::ParserError
    []
  end

  def reservations
    parse_json_hash(reservations_json)
  end

  def granted_scope
    grants = resolved_grants
    scope = {}
    grants.each do |capability, config|
      next unless config.is_a?(Hash)

      case capability
      when "env"
        scope["env"] = config.transform_values { |entry| entry.is_a?(Hash) ? entry.except("requestable") : entry }
      when "mcp"
        mcp_scope = config.each_with_object({}) do |(toolkit, entry), acc|
          next if toolkit == "sandbox"
          next unless entry.is_a?(Hash) && entry["granted"].is_a?(Array)
          acc[toolkit] = entry["granted"]
        end
        scope["mcp"] = mcp_scope unless mcp_scope.empty?
      else
        if config.key?("granted")
          scope[capability] = config["granted"]
        end
      end
    end
    scope
  end

  def sandbox_network_policy
    sandbox_grants.dig("sandbox", "granted", "network") ||
      resolved_grants.dig("sandbox", "granted", "network") ||
      SandboxNetworkPolicy.default
  end

  def narrow_sandbox_grants(requested_subset)
    allowed = sandbox_grants
    return allowed if requested_subset.nil? || (requested_subset.is_a?(Hash) && requested_subset.empty?)
    raise GrantEscalation, "sandbox_grants must be a mapping" unless requested_subset.is_a?(Hash)

    req = self.class.deep_stringify(requested_subset)
    narrowed = {}

    req.each do |capability, req_config|
      raise GrantEscalation, "Capability #{capability} is not in template sandbox grants" unless allowed.key?(capability)

      allowed_config = allowed[capability]
      case capability
      when "sandbox"
        narrowed["sandbox"] = narrow_sandbox_section!(allowed_config, req_config)
      when "env"
        narrowed["env"] = narrow_env_section!(allowed_config, req_config)
      when "mcp"
        narrowed["mcp"] = narrow_mcp_section!(allowed_config, req_config)
      else
        narrowed[capability] = narrow_generic_section!(capability, allowed_config, req_config)
      end
    end

    narrowed
  end

  def approval_spent?(approval_id)
    spent_approvals.any? { |entry| entry.is_a?(Hash) && entry["id"] == approval_id.to_s }
  end

  def record_spent_approval!(approval_id, metadata: {})
    id = approval_id.to_s.strip
    raise ArgumentError, "approval_id must be non-empty" if id.empty?

    with_lock do
      reload
      raise ApprovalAlreadySpent, "Approval #{id} has already been spent" if approval_spent?(id)

      updated = spent_approvals + [{
        "id" => id,
        "spent_at" => Time.now.utc.iso8601(6),
        "metadata" => metadata.is_a?(Hash) ? AuditLog.scrub(metadata) : {}
      }]
      update!(spent_approvals_json: JSON.generate(updated))
      updated.last
    end
  end

  def update_reservations!(new_reservations)
    raise ArgumentError, "reservations must be a mapping" unless new_reservations.is_a?(Hash)

    with_lock do
      reload
      merged = reservations.merge(self.class.deep_stringify(new_reservations))
      update!(reservations_json: JSON.generate(merged))
      merged
    end
  end

  def to_api_hash
    {
      "session_id" => session_id,
      "compartment" => compartment,
      "project" => project,
      "repository" => repository,
      "policy_revision" => policy_revision,
      "template_name" => template_name,
      "granted_scope" => granted_scope,
      "resolved_grants" => resolved_grants,
      "sandbox_grants" => sandbox_grants,
      "spent_approvals" => spent_approvals,
      "reservations" => reservations,
      "pinned_at" => pinned_at&.utc&.iso8601(6)
    }
  end

  def self.deep_stringify(obj)
    case obj
    when Hash
      obj.each_with_object({}) { |(k, v), acc| acc[k.to_s] = deep_stringify(v) }
    when Array
      obj.map { |item| deep_stringify(item) }
    else
      obj
    end
  end

  def self.deep_dup_json(obj)
    JSON.parse(JSON.generate(obj))
  end

  private

  def pinned_fields_immutable
    IMMUTABLE_COLUMNS.each do |col|
      if will_save_change_to_attribute?(col)
        errors.add(col.to_sym, "is immutable once pinned to a session")
      end
    end
  end

  def spent_approvals_monotonic
    return unless will_save_change_to_spent_approvals_json?

    prior = begin
      JSON.parse(spent_approvals_json_was.to_s)
    rescue JSON::ParserError
      []
    end
    current = spent_approvals
    prior_ids = prior.filter_map { |e| e.is_a?(Hash) ? e["id"] : nil }
    current_ids = current.filter_map { |e| e.is_a?(Hash) ? e["id"] : nil }

    unless (prior_ids - current_ids).empty?
      errors.add(:spent_approvals_json, "cannot restore or remove previously spent approvals")
    end
  end

  def narrow_sandbox_section!(allowed_config, req_config)
    raise GrantEscalation, "sandbox grant must be a mapping" unless req_config.is_a?(Hash)
    raise GrantEscalation, "sandbox requestable grants cannot be assigned" if req_config.key?("requestable")

    allowed_granted = allowed_config.is_a?(Hash) ? allowed_config["granted"] : nil
    req_granted = req_config.key?("granted") ? req_config["granted"] : req_config
    raise GrantEscalation, "sandbox granted scope missing" unless allowed_granted.is_a?(Hash) && req_granted.is_a?(Hash)

    req_granted.each do |dim, req_val|
      raise GrantEscalation, "sandbox dimension #{dim} is not granted" unless allowed_granted.key?(dim)

      limit = allowed_granted[dim]
      case dim
      when "memory"
        req_bytes = parse_bytes(req_val)
        lim_bytes = parse_bytes(limit)
        raise GrantEscalation, "sandbox memory exceeds pinned limit" unless req_bytes && lim_bytes && req_bytes <= lim_bytes
      when "network"
        narrow_network_policy!(limit, req_val)
      else
        if limit.is_a?(Numeric)
          raise GrantEscalation, "sandbox #{dim} exceeds pinned limit" unless req_val.is_a?(Numeric) && req_val >= 0 && req_val <= limit
        elsif limit.is_a?(Array)
          raise GrantEscalation, "sandbox #{dim} must be a subset of pinned list" unless req_val.is_a?(Array) && (req_val - limit).empty?
        elsif limit.is_a?(String)
          raise GrantEscalation, "sandbox #{dim} does not match pinned grant" unless req_val == limit
        else
          raise GrantEscalation, "sandbox #{dim} cannot be widened" unless req_val == limit
        end
      end
    end

    {"granted" => req_granted}
  end

  def narrow_network_policy!(allowed_net, req_net)
    return if allowed_net == req_net

    allowed = normalize_network_for_compare(allowed_net)
    req = normalize_network_for_compare(req_net)

    mode_rank = {"none" => 0, "allowlist" => 1, "public" => 2, "unrestricted" => 2}
    raise GrantEscalation, "sandbox network mode cannot be widened" unless mode_rank[req["mode"]] && mode_rank[allowed["mode"]] && mode_rank[req["mode"]] <= mode_rank[allowed["mode"]]

    if req["mode"] == "allowlist" && allowed["mode"] == "allowlist"
      unless (Array(req["allow_hosts"]) - Array(allowed["allow_hosts"])).empty? &&
          (Array(req["allow_patterns"]) - Array(allowed["allow_patterns"])).empty? &&
          (Array(req["allow_private"]) - Array(allowed["allow_private"])).empty?
        raise GrantEscalation, "sandbox network allowlist cannot be widened"
      end
    end
  end

  def normalize_network_for_compare(net)
    if net.is_a?(Hash) && net.key?("mode")
      net
    else
      SandboxNetworkPolicy.parse(net)
    end
  rescue ArgumentError => e
    raise GrantEscalation, "invalid sandbox network policy: #{e.message}"
  end

  def narrow_env_section!(allowed_env, req_env)
    raise GrantEscalation, "env sandbox grants must be a mapping" unless req_env.is_a?(Hash) && allowed_env.is_a?(Hash)

    req_env.each do |env_var, entry|
      raise GrantEscalation, "env var #{env_var} is not granted to sandbox" unless allowed_env.key?(env_var)
      raise GrantEscalation, "env var #{env_var} entry must be a mapping" unless entry.is_a?(Hash)
      raise GrantEscalation, "env var #{env_var} cannot be widened" unless entry["connection"].nil? || entry["connection"] == allowed_env[env_var]["connection"]

      if entry["repositories"]
        allowed_repos = Array(allowed_env[env_var]["repositories"])
        raise GrantEscalation, "env var #{env_var} repositories cannot be widened" unless (Array(entry["repositories"]) - allowed_repos).empty?
      end
    end

    req_env
  end

  def narrow_mcp_section!(allowed_mcp, req_mcp)
    raise GrantEscalation, "mcp sandbox grants must be a mapping" unless req_mcp.is_a?(Hash) && allowed_mcp.is_a?(Hash)

    req_mcp.each do |toolkit, entry|
      raise GrantEscalation, "mcp toolkit #{toolkit} is not granted to sandbox" unless allowed_mcp.key?(toolkit)
      raise GrantEscalation, "mcp toolkit #{toolkit} entry must be a mapping" unless entry.is_a?(Hash)
      raise GrantEscalation, "mcp toolkit #{toolkit} cannot include requestable" if entry.key?("requestable")

      allowed_tools = Array(allowed_mcp[toolkit]["granted"])
      req_tools = entry["granted"]
      raise GrantEscalation, "mcp toolkit #{toolkit} tools must be a subset of granted" unless req_tools.is_a?(Array) && (req_tools - allowed_tools).empty?
    end

    req_mcp
  end

  def narrow_generic_section!(capability, allowed_config, req_config)
    raise GrantEscalation, "#{capability} must be a mapping" unless req_config.is_a?(Hash) && allowed_config.is_a?(Hash)
    raise GrantEscalation, "#{capability} cannot include requestable" if req_config.key?("requestable")

    allowed_granted = allowed_config["granted"]
    req_granted = req_config["granted"]
    if allowed_granted.is_a?(Array)
      raise GrantEscalation, "#{capability} granted tools must be a subset" unless req_granted.is_a?(Array) && (req_granted - allowed_granted).empty?
    elsif allowed_granted.is_a?(Hash)
      raise GrantEscalation, "#{capability} granted scope must be a mapping" unless req_granted.is_a?(Hash)
      req_granted.each do |k, v|
        raise GrantEscalation, "#{capability}.#{k} is not granted" unless allowed_granted.key?(k)
        limit = allowed_granted[k]
        if limit.is_a?(Numeric)
          raise GrantEscalation, "#{capability}.#{k} exceeds pinned limit" unless v.is_a?(Numeric) && v >= 0 && v <= limit
        elsif limit.is_a?(Array)
          raise GrantEscalation, "#{capability}.#{k} must be a subset" unless v.is_a?(Array) && (v - limit).empty?
        else
          raise GrantEscalation, "#{capability}.#{k} does not match pinned grant" unless v == limit
        end
      end
    end

    req_config
  end

  BYTE_UNITS = {
    "b" => 1,
    "kib" => 1024,
    "mib" => 1024**2,
    "gib" => 1024**3,
    "tib" => 1024**4,
    "kb" => 1000,
    "mb" => 1000**2,
    "gb" => 1000**3,
    "tb" => 1000**4
  }.freeze

  def parse_bytes(value)
    return nil unless value.is_a?(String)
    match = /\A(\d+(?:\.\d+)?)\s*(b|kib|mib|gib|tib|kb|mb|gb|tb)\z/i.match(value.strip)
    return nil unless match
    (match[1].to_f * BYTE_UNITS.fetch(match[2].downcase)).to_i
  end

  def parse_json_hash(raw)
    parsed = JSON.parse(raw.to_s)
    parsed.is_a?(Hash) ? parsed : {}
  rescue JSON::ParserError
    {}
  end
end
