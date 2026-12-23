require "digest"

class SandboxLaunch
  COMMON_CLAIMS = %w[aud compartment cpus exp iat jti lease_seconds memory_mib policy_revision project repository].freeze
  COMMAND_CLAIMS = (COMMON_CLAIMS + %w[command]).sort.freeze
  SNAPSHOT_CLAIMS = (COMMON_CLAIMS + %w[snapshot]).sort.freeze
  WORKSPACE_CLAIMS = (COMMON_CLAIMS + %w[workspace]).sort.freeze
  OPTIONAL_CLAIMS = %w[template].freeze
  WORKSPACE_FIELDS = %w[resume_from session_id].freeze

  attr_reader :operation_id, :digest, :session_id, :resume_from, :snapshot_build, :placement

  def initialize(token, configuration)
    claims = OperatorJws.verify(token, configuration.operator_public_key, type: "JWT")
    @operation_id, @issued_at, @expires_at = claims.values_at("jti", "iat", "exp")
    cpus, memory, lifetime = claims.values_at("cpus", "memory_mib", "lease_seconds")
    if claims.key?("template")
      unless claims["template"].is_a?(String) && !claims["template"].strip.empty?
        raise OperatorJws::Invalid
      end
    end

    is_workspace_wake = claims["workspace"].is_a?(Hash) && claims.dig("workspace", "resume_from").present?
    bindings_valid = if configuration.catalog
      claims["aud"] == configuration.launch_bindings.fetch("aud") &&
        configuration.catalog.current_revision?(claims["policy_revision"]) &&
        (is_workspace_wake ?
          %w[project compartment repository].all? { |k| claims[k].is_a?(String) && !claims[k].strip.empty? } :
          catalog_binding_valid?(claims, configuration.catalog))
    else
      claims.slice(*configuration.launch_bindings.keys) == configuration.launch_bindings
    end
    cpu_range = configuration.catalog ? SandboxGrant::CPU_RANGE : SandboxGrant::LEGACY_CPUS
    memory_range = configuration.catalog ? SandboxGrant::MEMORY_RANGE : SandboxGrant::LEGACY_MEMORY
    unless bindings_valid &&
        valid_id?(@operation_id) && OperatorJws.valid_window?(@issued_at, @expires_at, max_seconds: 300) &&
        integer_in?(cpus, cpu_range) && integer_in?(memory, memory_range) && integer_in?(lifetime, 1..3600)
      raise OperatorJws::Invalid
    end
    @placement = claims.slice(*SandboxOperation::PLACEMENT_BINDINGS).freeze

    @snapshot_build = false
    case (claims.keys - OPTIONAL_CLAIMS).sort
    when COMMAND_CLAIMS
      command = claims.fetch("command")
      unless command.is_a?(String) && command.valid_encoding? && command.bytesize <= 4096 && command.present? && !command.include?("\0")
        raise OperatorJws::Invalid
      end
    when SNAPSHOT_CLAIMS
      raise OperatorJws::Invalid unless claims.fetch("snapshot") == "build"

      @snapshot_build = true
    when WORKSPACE_CLAIMS
      workspace = claims.fetch("workspace")
      raise OperatorJws::Invalid unless workspace.is_a?(Hash) && workspace.keys.sort == WORKSPACE_FIELDS

      @session_id, @resume_from = workspace.values_at("session_id", "resume_from")
      raise OperatorJws::Invalid unless valid_id?(session_id) && (resume_from.nil? || valid_id?(resume_from))
    else
      raise OperatorJws::Invalid
    end

    @digest = Digest::SHA256.hexdigest(token)
  end

  def fresh?(now = Time.now.to_i)
    @issued_at <= now && now < @expires_at
  end

  private

  def valid_id?(value)
    value.is_a?(String) && OperatorJws::ID.match?(value)
  end

  def catalog_binding_valid?(claims, catalog)
    catalog.verify_binding!(
      project: claims["project"],
      compartment: claims["compartment"],
      repository: claims["repository"],
      template: claims["template"]
    )
    true
  rescue TemplateCatalog::InvalidBinding
    false
  end

  def integer_in?(value, range)
    value.is_a?(Integer) && range.cover?(value)
  end
end
