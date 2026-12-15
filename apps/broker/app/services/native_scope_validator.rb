require "set"

class NativeScopeValidator
  class Error < StandardError
    attr_reader :error_code

    def initialize(message, error_code:)
      super(message)
      @error_code = error_code
    end
  end

  class UnsupportedScopeConstraintError < Error
    def initialize(message)
      super(message, error_code: "unsupported_scope_constraint")
    end
  end

  class CrossScopeMixingError < Error
    def initialize(message)
      super(message, error_code: "cross_scope_mixing")
    end
  end

  class CoarseCredentialError < Error
    def initialize(message)
      super(message, error_code: "coarse_credential")
    end
  end

  class InvalidScopeError < Error
    def initialize(message)
      super(message, error_code: "invalid_scope")
    end
  end

  CANONICAL_DIMENSIONS = {
    "mcp" => %w[server tools resources].freeze,
    "git" => %w[repositories permissions branches].freeze,
    "compute" => %w[runtime cpus memory_mib disk_gb network surfaces].freeze,
    "sandbox" => %w[runtime cpus memory_mib disk_gb network surfaces].freeze,
    "inference" => %w[providers models routes budgets].freeze,
    "database" => %w[engine database role ttl_seconds].freeze,
    "dynamic_secret" => %w[engine database role ttl_seconds].freeze,
    "upstream_api" => %w[host paths methods connection env_var].freeze,
    "channel" => %w[provider channel actions host paths methods].freeze
  }.freeze

  PERMISSION_LEVELS = {
    "none" => 0,
    "read" => 1,
    "write" => 2,
    "admin" => 3
  }.freeze

  DIMENSION_OWNERS = CANONICAL_DIMENSIONS.each_with_object({}) do |(cap, dims), map|
    dims.each do |dim|
      (map[dim] ||= []) << cap
    end
  end.transform_values(&:freeze).freeze

  def self.canonical_dimensions_for(capability)
    CANONICAL_DIMENSIONS[capability.to_s]
  end

  def self.validate!(capability:, scope:, action_scope: nil, resource_scope: nil, underlying_credential: nil, delivery: "stand_in")
    new.validate!(
      capability: capability,
      scope: scope,
      action_scope: action_scope,
      resource_scope: resource_scope,
      underlying_credential: underlying_credential,
      delivery: delivery
    )
  end

  def validate!(capability:, scope:, action_scope: nil, resource_scope: nil, underlying_credential: nil, delivery: "stand_in")
    cap = capability.to_s
    allowed_dims = CANONICAL_DIMENSIONS[cap]
    unless allowed_dims
      raise UnsupportedScopeConstraintError, "unsupported capability kind: #{cap.inspect}"
    end

    unless scope.is_a?(Hash)
      raise InvalidScopeError, "scope must be a JSON object"
    end

    normalized = {}
    scope.each do |raw_key, value|
      key = raw_key.to_s
      unless allowed_dims.include?(key)
        other_owners = DIMENSION_OWNERS[key]
        if other_owners && !other_owners.empty?
          raise CrossScopeMixingError,
            "cannot mix #{other_owners.first} dimension '#{key}' into '#{cap}' scope"
        end
        raise UnsupportedScopeConstraintError,
          "unsupported constraint '#{key}' for capability '#{cap}' (allowed: #{allowed_dims.join(", ")})"
      end

      normalized[key] = validate_dimension_value!(cap, key, value)
    end

    validate_no_cross_scope_mixing!(
      capability: cap,
      scope: normalized,
      action_scope: action_scope,
      resource_scope: resource_scope
    )

    if underlying_credential
      validate_against_credential!(
        capability: cap,
        promised_scope: normalized,
        credential: underlying_credential,
        delivery: delivery
      )
    end

    normalized
  end

  private

  def validate_dimension_value!(cap, key, value)
    case key
    when "server", "runtime", "network", "engine", "database", "role", "host", "connection", "env_var", "provider", "channel"
      unless non_empty_string?(value)
        raise InvalidScopeError, "#{cap}.#{key} must be a non-empty string"
      end
      value
    when "cpus", "memory_mib", "disk_gb", "ttl_seconds"
      unless value.is_a?(Numeric) && value.positive?
        raise InvalidScopeError, "#{cap}.#{key} must be a positive number"
      end
      value
    when "tools", "resources", "repositories", "branches", "surfaces", "providers", "models", "routes", "paths", "methods", "actions"
      unless value.is_a?(Array) && !value.empty? && value.all? { |v| non_empty_string?(v) }
        raise InvalidScopeError, "#{cap}.#{key} must be a non-empty list of strings"
      end
      value
    when "permissions"
      unless value.is_a?(Hash) && !value.empty? && value.all? { |k, v| non_empty_string?(k.to_s) && non_empty_string?(v) }
        raise InvalidScopeError, "#{cap}.permissions must be a non-empty mapping of permission names to levels"
      end
      value.transform_keys(&:to_s)
    when "budgets"
      unless value.is_a?(Hash) && !value.empty?
        raise InvalidScopeError, "#{cap}.budgets must be a non-empty mapping"
      end
      allowed_budget_keys = %w[requests tokens usd]
      value.each do |bk, bv|
        unless allowed_budget_keys.include?(bk.to_s)
          raise UnsupportedScopeConstraintError,
            "unsupported budget constraint '#{bk}' for inference (allowed: #{allowed_budget_keys.join(", ")})"
        end
        unless bv.is_a?(Numeric) && bv.positive?
          raise InvalidScopeError, "inference.budgets.#{bk} must be a positive number"
        end
      end
      value.transform_keys(&:to_s)
    else
      raise UnsupportedScopeConstraintError, "unsupported constraint '#{key}' for capability '#{cap}'"
    end
  end

  def validate_no_cross_scope_mixing!(capability:, scope:, action_scope:, resource_scope:)
    if action_scope.present? && resource_scope.present?
      if action_scope.to_s != resource_scope.to_s
        raise CrossScopeMixingError,
          "cannot combine action from scope '#{action_scope}' with resource from scope '#{resource_scope}'"
      end
    end

    if capability == "mcp" && scope["server"].present?
      server = scope["server"]
      %w[tools resources].each do |dim|
        next unless scope[dim].is_a?(Array)

        scope[dim].each do |item|
          prefix = extract_namespace_prefix(item)
          next unless prefix

          if prefix != server
            raise CrossScopeMixingError,
              "MCP #{dim} entry '#{item}' belongs to scope '#{prefix}', not server '#{server}'"
          end
        end
      end
    end
  end

  def validate_against_credential!(capability:, promised_scope:, credential:, delivery:)
    cred_kind, cred_scopes, enforces_downscoping = extract_credential_descriptor(credential)
    return if cred_kind == "dynamic" || enforces_downscoping

    # Static credentials cannot enforce finer control than the underlying credential allows
    # when delivered via a stand-in or direct disclosure.
    return unless %w[stand_in disclosed].include?(delivery.to_s)

    if cred_scopes.nil? || (cred_scopes.is_a?(Hash) && cred_scopes.empty?) || (cred_scopes.is_a?(Array) && cred_scopes.empty?)
      unless promised_scope.empty?
        raise CoarseCredentialError,
          "static credential has no enforceable narrow scope and cannot promise #{promised_scope.keys.join(", ")}"
      end
      return
    end

    unless cred_scopes.is_a?(Hash)
      raise CoarseCredentialError,
        "underlying static credential scopes cannot enforce structured #{capability} constraints"
    end

    promised_scope.each do |dim, promised_val|
      unless cred_scopes.key?(dim)
        raise CoarseCredentialError,
          "underlying static credential does not constrain '#{dim}'; stand-in/disclosed secret cannot promise finer control"
      end

      cred_val = cred_scopes[dim]
      if promised_val.is_a?(Array) && cred_val.is_a?(Array)
        promised_set = Set.new(promised_val)
        cred_set = Set.new(cred_val)
        if cred_set.include?("*") || cred_set.include?("all")
          raise CoarseCredentialError,
            "underlying static credential grants wildcard '#{dim}' and cannot enforce narrower #{promised_val.inspect}"
        end
        if promised_set < cred_set
          raise CoarseCredentialError,
            "static credential grants #{dim}=#{cred_val.inspect}; cannot promise narrower #{dim}=#{promised_val.inspect}"
        end
        unless (promised_set - cred_set).empty?
          raise CoarseCredentialError,
            "promised #{dim}=#{promised_val.inspect} exceeds underlying credential #{dim}=#{cred_val.inspect}"
        end
      elsif promised_val.is_a?(Hash) && cred_val.is_a?(Hash)
        promised_val.each do |perm, p_level|
          c_level = cred_val[perm]
          if c_level.nil?
            raise CoarseCredentialError,
              "promised permission '#{perm}' is not declared on underlying static credential"
          end
          if PERMISSION_LEVELS.key?(p_level) && PERMISSION_LEVELS.key?(c_level)
            if PERMISSION_LEVELS[p_level] < PERMISSION_LEVELS[c_level]
              raise CoarseCredentialError,
                "static credential grants #{perm}:#{c_level}; cannot promise finer #{perm}:#{p_level}"
            elsif PERMISSION_LEVELS[p_level] > PERMISSION_LEVELS[c_level]
              raise CoarseCredentialError,
                "promised #{perm}:#{p_level} exceeds static credential #{perm}:#{c_level}"
            end
          elsif p_level != c_level
            raise CoarseCredentialError,
              "static credential grants #{perm}:#{c_level}; cannot promise #{perm}:#{p_level}"
          end
        end
        extra_cred_perms = cred_val.keys - promised_val.keys
        unless extra_cred_perms.empty?
          raise CoarseCredentialError,
            "static credential also grants #{extra_cred_perms.join(", ")}; stand-in/disclosed secret cannot promise finer control"
        end
      elsif promised_val != cred_val
        raise CoarseCredentialError,
          "static credential grants #{dim}=#{cred_val.inspect}; cannot promise #{dim}=#{promised_val.inspect}"
      end
    end
  end

  def extract_credential_descriptor(credential)
    if credential.is_a?(RegisteredCredential)
      [credential.kind, credential.declared_scopes, credential.kind == "dynamic"]
    elsif credential.is_a?(Hash)
      kind = (credential["kind"] || credential[:kind] || "static").to_s
      scopes = credential["declared_scopes"] || credential[:declared_scopes] || credential["scopes"] || credential[:scopes]
      enforces = credential["enforces_downscoping"] == true || credential[:enforces_downscoping] == true
      [kind, scopes, enforces]
    else
      raise InvalidScopeError, "underlying_credential must be a RegisteredCredential or mapping"
    end
  end

  def extract_namespace_prefix(value)
    return nil unless value.is_a?(String)

    if value.include?(":")
      prefix = value.split(":", 2).first
      return prefix if /\A[a-z0-9][a-z0-9._-]*\z/.match?(prefix)
    elsif value.include?("/") && !value.start_with?("/")
      prefix = value.split("/", 2).first
      return prefix if /\A[a-z0-9][a-z0-9._-]*\z/.match?(prefix)
    end
    nil
  end

  def non_empty_string?(value)
    value.is_a?(String) && !value.strip.empty? && value.valid_encoding?
  end
end
