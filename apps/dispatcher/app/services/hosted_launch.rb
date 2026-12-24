require "digest"

class HostedLaunch
  CLAIMS = %w[aud compartment exp harness iat interface jti lease_seconds model_id policy_revision project repository resume_from sandbox_id session_id].freeze
  DEMAND_CLAIMS = (CLAIMS + %w[workspace_seconds]).sort.freeze
  OPTIONAL_CLAIMS = %w[args git_ref handoff template thinking_level].freeze
  SCRATCH_REF = /\Arefs\/scratch\/[A-Za-z0-9._-]{1,128}\z/
  SUSPEND_CLAIMS = %w[aud compartment exp iat policy_revision project repository session_id sub].freeze
  MODEL_ID = %r{\A[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,199}\z}
  PLACEMENT_FIELDS = %w[harness interface model_id sandbox_id resume_from session_id workspace_seconds].freeze
  SCOPE_FIELDS = %w[project compartment policy_revision repository].freeze

  attr_reader :operation_id, :digest, :placement, :scope_bindings, :model_resolution, :handoff

  def initialize(token, configuration)
    claims = OperatorJws.verify_session!(
      token,
      configuration,
      "ap-host+jwt",
      CLAIMS,
      300,
      alternate_keys: DEMAND_CLAIMS,
      optional_keys: OPTIONAL_CLAIMS
    )
    @operation_id, @issued_at, @expires_at = claims.values_at("jti", "iat", "exp")
    harness, interface, model, seconds = claims.values_at("harness", "interface", "model_id", "lease_seconds")
    HarnessAdapterRegistry.require_supported!(harness)
    unless HarnessAdapterRegistry.supports_interface?(harness, interface) && model.is_a?(String) && MODEL_ID.match?(model) && OperatorJws.id?(operation_id) &&
        claims.values_at("resume_from", "sandbox_id").all? { |value| value.nil? || OperatorJws.id?(value) } &&
        seconds.is_a?(Integer) && seconds.between?(1, 3600)
      raise OperatorJws::Invalid
    end

    if claims.key?("args")
      unless claims["args"].is_a?(Array) && claims["args"].all? { |item| item.is_a?(String) }
        raise OperatorJws::Invalid
      end
    end

    if claims.key?("template")
      unless claims["template"].is_a?(String) && !claims["template"].strip.empty?
        raise OperatorJws::Invalid
      end
    end

    if claims.key?("thinking_level")
      unless claims["thinking_level"].is_a?(String) && !claims["thinking_level"].strip.empty?
        raise OperatorJws::Invalid
      end
    end

    if claims.key?("git_ref")
      unless claims["git_ref"].is_a?(String) && SCRATCH_REF.match?(claims["git_ref"])
        raise OperatorJws::Invalid
      end
    end

    if claims.key?("handoff")
      unless (claims["handoff"] == true || claims["handoff"] == false) && (!claims["handoff"] || claims["resume_from"].present?)
        raise OperatorJws::Invalid
      end
    end
    @handoff = claims["handoff"] == true

    if claims.key?("workspace_seconds")
      duration = claims.fetch("workspace_seconds")
      raise OperatorJws::Invalid unless claims["sandbox_id"].nil? && duration.is_a?(Integer) && duration.between?(1, 3600)
    end

    if configuration.catalog
      resolved = begin
        configuration.catalog.verify_binding!(
          project: claims["project"],
          compartment: claims["compartment"],
          repository: claims["repository"],
          template: claims["template"]
        )
      rescue TemplateCatalog::InvalidBinding
        raise OperatorJws::Invalid
      end

      @model_resolution = begin
        configuration.catalog.validate_model_selection(
          resolved: resolved,
          harness: harness,
          model_id: model,
          thinking_level: claims["thinking_level"],
          models_dev: ModelsDevCatalog.default
        )
      rescue TemplateCatalog::InvalidModelSelection => error
        retryable = error.code == "unknown_model" ||
          (error.code == "invalid_thinking_level" && configuration.catalog.models.empty?)
        raise unless retryable

        discovery = BrokerClient.new(configuration).discover_models(compartment: resolved.compartment)
        raise unless discovery

        configuration.catalog.validate_model_selection(
          resolved: resolved,
          harness: harness,
          model_id: model,
          thinking_level: claims["thinking_level"],
          active_routes: discovery["routes"],
          discovered_models: discovery["models"],
          models_dev: ModelsDevCatalog.default
        )
      end
    elsif claims.key?("thinking_level") && !TemplateCatalog::DEFAULT_THINKING_LEVELS.include?(claims["thinking_level"])
      raise TemplateCatalog::InvalidModelSelection.new(
        "Thinking level #{claims["thinking_level"].inspect} is not supported",
        code: "invalid_thinking_level"
      )
    end

    @placement = claims.slice(*PLACEMENT_FIELDS)
    @placement["template_name"] = resolved.template.name if resolved && (!claims["resume_from"] || claims["template"])
    if resolved && !claims["resume_from"]
      @placement["sandbox_permissions_json"] = JSON.generate(SandboxGrant.permissions(resolved.template.grants))
    end
    @scope_bindings = claims.slice(*SCOPE_FIELDS)
    @digest = Digest::SHA256.hexdigest(token)
  end

  def fresh?(now = Time.now.to_i)
    @issued_at <= now && now < @expires_at
  end

  def self.verify_suspend!(token, configuration, placement, now: Time.now.to_i)
    claims = OperatorJws.verify_session!(token, configuration, "ap-host-suspend+jwt", SUSPEND_CLAIMS, 60)
    revision_ok = claims["policy_revision"] == placement.policy_revision ||
      (configuration.catalog && configuration.catalog.current_revision?(claims["policy_revision"]))
    unless claims.values_at("session_id", "sub", "project", "compartment", "repository") ==
        [placement.session_id, placement.harness_id, placement.project, placement.compartment, placement.repository] &&
        revision_ok && claims["iat"] <= now && now < claims["exp"]
      raise OperatorJws::Invalid
    end
  end

  def self.start_with_rollback!(launch:, launch_token:, bindings:, registry:, broker:, allow_harness_change: false)
    placement = HostedPlacement.reserve!(launch, bindings, registry: registry, allow_harness_change: allow_harness_change)
    begin
      placement.record_result!(broker.launch_harness(launch_token))
    rescue BrokerClient::Unconfirmed, BrokerClient::RequestRejected, HostedPlacement::Conflict => error
      if placement.harness_id.blank?
        SessionLifecycleService.rollback_startup!(
          placement: placement,
          broker: broker,
          reason: "harness_startup_failed:#{error.class.name.demodulize.underscore}"
        )
      end
      raise
    end
  end
end
