class GrantPolicy
  class InvalidPolicy < StandardError
    attr_reader :error_code

    def initialize(message, error_code: "invalid_policy")
      super(message)
      @error_code = error_code
    end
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

  PERMISSION_LEVELS = {
    "none" => 0,
    "read" => 1,
    "write" => 2,
    "admin" => 3
  }.freeze

  def initialize(grants)
    raise InvalidPolicy, "grants must be a mapping" unless grants.is_a?(Hash)

    @grants = deep_dup_and_validate(grants)
  end

  def evaluate(use, reservations: nil)
    raise ArgumentError, "use must be a mapping" unless use.is_a?(Hash)
    raise ArgumentError, "reservations must be a mapping" unless reservations.nil? || reservations.is_a?(Hash)

    capability = use["capability"]
    return forbidden unless capability.is_a?(String) && !capability.empty?

    config = @grants[capability]
    return forbidden unless config.is_a?(Hash)

    case capability
    when "env"
      evaluate_env(config, use)
    when "mcp"
      evaluate_mcp(config, use)
    else
      evaluate_capability(config, use, reservations)
    end
  end

  private

  def deep_dup_and_validate(grants)
    validated = {}
    grants.each do |capability, config|
      raise InvalidPolicy, "capability name must be a non-empty string" unless non_empty_string?(capability)
      raise InvalidPolicy, "capability #{capability} must be a mapping" unless config.is_a?(Hash)

      validated[capability] =
        case capability
        when "env"
          validate_env_section(config)
        when "mcp"
          validate_mcp_section(config)
        else
          validate_generic_capability(capability, config)
        end
    end
    validated
  end

  def validate_env_section(config)
    if config.key?("requestable")
      raise InvalidPolicy.new("requestable is not allowed on grants.env", error_code: "sandbox_requestable_forbidden")
    end

    validated = {}
    config.each do |env_var, entry|
      raise InvalidPolicy, "env variable name must be a non-empty string" unless non_empty_string?(env_var)
      raise InvalidPolicy, "grants.env.#{env_var} must be a mapping" unless entry.is_a?(Hash)

      if entry.key?("requestable")
        raise InvalidPolicy.new("requestable is not allowed on grants.env entries", error_code: "sandbox_requestable_forbidden")
      end

      validate_boolean_flag(entry, "sandbox") if entry.key?("sandbox")
      if entry.key?("connection") && !non_empty_string?(entry["connection"])
        raise InvalidPolicy, "grants.env.#{env_var}.connection must be a non-empty string"
      end
      if entry.key?("repositories")
        validate_string_list(entry["repositories"], "grants.env.#{env_var}.repositories")
      end
      if entry.key?("permissions")
        validate_permissions_map(entry["permissions"], "grants.env.#{env_var}.permissions")
      end

      validated[env_var] = entry.dup
    end
    validated
  end

  def validate_mcp_section(config)
    parent_sandbox = validate_boolean_flag(config, "sandbox") if config.key?("sandbox")
    if parent_sandbox && config.key?("requestable")
      raise InvalidPolicy.new("requestable is not allowed on sandbox entries", error_code: "sandbox_requestable_forbidden")
    end

    validated = {}
    config.each do |toolkit, entry|
      if toolkit == "sandbox"
        validated[toolkit] = entry
        next
      end

      raise InvalidPolicy, "mcp toolkit name must be a non-empty string" unless non_empty_string?(toolkit)
      raise InvalidPolicy, "grants.mcp.#{toolkit} must be a mapping" unless entry.is_a?(Hash)

      entry_sandbox = validate_boolean_flag(entry, "sandbox") if entry.key?("sandbox")
      if (parent_sandbox || entry_sandbox) && entry.key?("requestable")
        raise InvalidPolicy.new("requestable is not allowed on sandbox entries", error_code: "sandbox_requestable_forbidden")
      end

      if entry.key?("connection") && !non_empty_string?(entry["connection"])
        raise InvalidPolicy, "grants.mcp.#{toolkit}.connection must be a non-empty string"
      end
      validate_string_list(entry["granted"], "grants.mcp.#{toolkit}.granted") if entry.key?("granted")
      validate_string_list(entry["requestable"], "grants.mcp.#{toolkit}.requestable") if entry.key?("requestable")

      validated[toolkit] = entry.dup
    end
    validated
  end

  def validate_generic_capability(capability, config)
    sandbox_flag = validate_boolean_flag(config, "sandbox") if config.key?("sandbox")
    if sandbox_flag && config.key?("requestable")
      raise InvalidPolicy.new("requestable is not allowed on sandbox entries", error_code: "sandbox_requestable_forbidden")
    end

    validate_scope(config["granted"], "grants.#{capability}.granted") if config.key?("granted")
    validate_scope(config["requestable"], "grants.#{capability}.requestable") if config.key?("requestable")

    config.each do |key, value|
      next if %w[granted requestable sandbox connection].include?(key)
      next unless value.is_a?(Hash)

      nested_sandbox = validate_boolean_flag(value, "sandbox") if value.key?("sandbox")
      if (sandbox_flag || nested_sandbox) && value.key?("requestable")
        raise InvalidPolicy.new("requestable is not allowed on sandbox entries", error_code: "sandbox_requestable_forbidden")
      end
      validate_scope(value["granted"], "grants.#{capability}.#{key}.granted") if value.key?("granted")
      validate_scope(value["requestable"], "grants.#{capability}.#{key}.requestable") if value.key?("requestable")
    end

    config.dup
  end

  def validate_scope(scope, path)
    if scope.is_a?(Array)
      validate_string_list(scope, path)
    elsif scope.is_a?(Hash)
      scope.each do |dim, val|
        raise InvalidPolicy, "#{path} dimension key must be a string" unless non_empty_string?(dim)
        if dim == "memory"
          raise InvalidPolicy, "#{path}.memory is invalid" if parse_bytes(val).nil?
        elsif dim == "memory_mib"
          raise InvalidPolicy, "#{path}.memory_mib must be a positive number" unless positive_number?(val)
        elsif dim == "network" && val.is_a?(Hash)
          next
        elsif val.is_a?(Array)
          validate_string_list(val, "#{path}.#{dim}")
        elsif val.is_a?(Numeric)
          raise InvalidPolicy, "#{path}.#{dim} must be non-negative" if val.negative?
        elsif val.is_a?(String)
          raise InvalidPolicy, "#{path}.#{dim} must be non-empty" if val.empty?
        else
          raise InvalidPolicy, "#{path}.#{dim} has unsupported value type"
        end
      end
    else
      raise InvalidPolicy, "#{path} must be a list or mapping"
    end
  end

  def validate_boolean_flag(hash, key)
    value = hash[key]
    unless value == true || value == false
      raise InvalidPolicy, "#{key} must be a boolean"
    end
    value
  end

  def validate_string_list(list, path)
    unless list.is_a?(Array) && list.all? { |item| non_empty_string?(item) }
      raise InvalidPolicy, "#{path} must be a list of non-empty strings"
    end
  end

  def validate_permissions_map(map, path)
    unless map.is_a?(Hash) && map.all? { |k, v| non_empty_string?(k) && non_empty_string?(v) }
      raise InvalidPolicy, "#{path} must be a mapping of permission names to levels"
    end
  end

  def evaluate_env(env_config, use)
    env_var = use["env_var"] || use["name"]
    return forbidden unless non_empty_string?(env_var)

    entry = env_config[env_var]
    return forbidden unless entry.is_a?(Hash)

    if entry.key?("repositories")
      repo = use["repository"]
      return forbidden unless non_empty_string?(repo) && entry["repositories"].include?(repo)
    end

    if use.key?("permissions")
      return forbidden unless entry.key?("permissions") && permissions_cover?(entry["permissions"], use["permissions"])
    end

    allow_granted
  end

  def evaluate_mcp(mcp_config, use)
    toolkit = use["toolkit"] || use["resource"]
    tool = use["tool"] || use["action"]
    return forbidden unless non_empty_string?(toolkit) && non_empty_string?(tool)

    entry = mcp_config[toolkit]
    return forbidden unless entry.is_a?(Hash)

    evaluate_scopes(entry["granted"], entry["requestable"], tool)
  end

  def evaluate_capability(config, use, reservations)
    if config.key?("granted") || config.key?("requestable")
      if config["granted"].is_a?(Array) || config["requestable"].is_a?(Array)
        action = use["tool"] || use["action"]
        return forbidden unless non_empty_string?(action)

        return evaluate_scopes(config["granted"], config["requestable"], action)
      end

      requested = normalize_dimension_use(use.except("capability"))
      return forbidden if requested.nil? || requested.empty?

      reserved = normalize_dimension_use(reservations || {})
      return forbidden if reserved.nil?

      return allow_granted if dimension_scope_covers?(config["granted"], requested, reserved)
      return refuse_requestable if dimension_scope_covers?(config["requestable"], requested, reserved)

      return forbidden
    end

    resource = use["resource"] || use["toolkit"]
    action = use["tool"] || use["action"]
    return forbidden unless non_empty_string?(resource) && non_empty_string?(action)

    sub_entry = config[resource]
    return forbidden unless sub_entry.is_a?(Hash)

    evaluate_scopes(sub_entry["granted"], sub_entry["requestable"], action)
  end

  def evaluate_scopes(granted_scope, requestable_scope, action)
    return allow_granted if granted_scope.is_a?(Array) && granted_scope.include?(action)
    return refuse_requestable if requestable_scope.is_a?(Array) && requestable_scope.include?(action)

    forbidden
  end

  def normalize_dimension_use(raw)
    normalized = {}
    raw.each do |key, value|
      case key
      when "memory"
        bytes = parse_bytes(value)
        return nil if bytes.nil?
        normalized["memory_bytes"] = bytes
      when "memory_mib"
        return nil unless positive_number?(value) || value == 0
        normalized["memory_bytes"] = value * 1024 * 1024
      when "surface"
        return nil unless non_empty_string?(value)
        normalized["surfaces"] = [value]
      when "surfaces"
        return nil unless value.is_a?(Array) && value.all? { |item| non_empty_string?(item) }
        normalized["surfaces"] = value
      else
        if value.is_a?(Numeric)
          return nil if value.negative?
          normalized[key] = value
        elsif value.is_a?(Array)
          return nil unless value.all? { |item| non_empty_string?(item) }
          normalized[key] = value
        elsif non_empty_string?(value)
          normalized[key] = value
        else
          return nil
        end
      end
    end
    normalized
  end

  def normalize_dimension_scope(scope)
    return nil unless scope.is_a?(Hash)

    normalized = {}
    scope.each do |key, value|
      case key
      when "memory"
        bytes = parse_bytes(value)
        return nil if bytes.nil?
        normalized["memory_bytes"] = bytes
      when "memory_mib"
        normalized["memory_bytes"] = value * 1024 * 1024
      else
        normalized[key] = value
      end
    end
    normalized
  end

  def dimension_scope_covers?(raw_scope, requested, reserved)
    scope = normalize_dimension_scope(raw_scope)
    return false if scope.nil?

    requested.each do |dim, req_val|
      return false unless scope.key?(dim)

      limit = scope[dim]
      if limit.is_a?(Numeric)
        return false unless req_val.is_a?(Numeric)

        res_val = reserved.fetch(dim, 0)
        return false unless res_val.is_a?(Numeric)
        return false if (req_val + res_val) > limit
      elsif limit.is_a?(Array)
        req_list = req_val.is_a?(Array) ? req_val : [req_val]
        return false unless (req_list - limit).empty?
      elsif limit.is_a?(String)
        return false unless req_val == limit
      else
        return false
      end
    end

    true
  end

  def permissions_cover?(granted_perms, requested_perms)
    return false unless requested_perms.is_a?(Hash) && !requested_perms.empty?

    requested_perms.all? do |perm, req_level|
      granted_level = granted_perms[perm]
      next false unless non_empty_string?(granted_level) && non_empty_string?(req_level)

      if PERMISSION_LEVELS.key?(granted_level) && PERMISSION_LEVELS.key?(req_level)
        PERMISSION_LEVELS[granted_level] >= PERMISSION_LEVELS[req_level]
      else
        granted_level == req_level
      end
    end
  end

  def parse_bytes(value)
    return nil unless value.is_a?(String)

    match = /\A(\d+(?:\.\d+)?)\s*(b|kib|mib|gib|tib|kb|mb|gb|tb)\z/i.match(value.strip)
    return nil unless match

    amount = match[1].to_f
    unit = BYTE_UNITS.fetch(match[2].downcase)
    (amount * unit).to_i
  end

  def positive_number?(value)
    value.is_a?(Numeric) && value.positive?
  end

  def non_empty_string?(value)
    value.is_a?(String) && !value.empty? && value.valid_encoding?
  end

  def allow_granted
    {
      "decision" => "allow",
      "classification" => "granted",
      "offer_access_request" => false
    }
  end

  def refuse_requestable
    {
      "decision" => "refuse",
      "classification" => "requestable",
      "offer_access_request" => true
    }
  end

  def forbidden
    {
      "decision" => "refuse",
      "classification" => "forbidden",
      "offer_access_request" => false
    }
  end
end
