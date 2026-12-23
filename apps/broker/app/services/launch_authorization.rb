require "digest"

class LaunchAuthorization
  COMMON_CLAIMS = %w[aud jti project compartment policy_revision iat exp repository cpus memory_mib lease_seconds].freeze
  COMMAND_CLAIMS = (COMMON_CLAIMS + %w[command]).sort.freeze
  SNAPSHOT_CLAIMS = (COMMON_CLAIMS + %w[snapshot]).sort.freeze
  WORKSPACE_CLAIMS = (COMMON_CLAIMS + %w[workspace]).sort.freeze
  OPERATION_ID = /\A[0-9a-f]{32}\z/
  MAX_LIFETIME = 300
  MAX_COMMAND_BYTES = 4096

  class Invalid < StandardError; end

  attr_reader :digest, :resolved, :pinned_policy

  def initialize(token, settings)
    @claims = CompactJws.verify(token, settings.operator_key)
    claim_keys = @claims.is_a?(Hash) ? (@claims.keys - %w[template]).sort : nil
    unless @claims.is_a?(Hash) && [COMMAND_CLAIMS, SNAPSHOT_CLAIMS, WORKSPACE_CLAIMS].include?(claim_keys) &&
        (!@claims.key?("template") || (@claims["template"].is_a?(String) && !@claims["template"].strip.empty?)) &&
        @claims["jti"].is_a?(String) && OPERATION_ID.match?(@claims["jti"]) && @claims["aud"] == settings.broker_id
      raise Invalid
    end
    @digest = Digest::SHA256.hexdigest(token)
  rescue CompactJws::Invalid
    raise Invalid
  end

  def operation_id = @claims.fetch("jti")
  def project = @claims.fetch("project")
  def compartment = @claims.fetch("compartment")
  def policy_revision = @claims.fetch("policy_revision")
  def repository = @claims.fetch("repository")
  def template = @claims["template"]
  def session_id = @claims.dig("workspace", "session_id")
  def resume_from = @claims.dig("workspace", "resume_from")
  def cpus = @claims.fetch("cpus")
  def memory_mib = @claims.fetch("memory_mib")
  def lease_seconds = @claims.fetch("lease_seconds")
  def snapshot_build? = @claims["snapshot"] == "build"

  def authorize!(settings, now)
    issued_at, expires_at = @claims.values_at("iat", "exp")
    unless issued_at.is_a?(Integer) && expires_at.is_a?(Integer) && issued_at <= now && now < expires_at && (1..MAX_LIFETIME).cover?(expires_at - issued_at)
      raise Invalid
    end

    pinned = if session_id.present? && resume_from.present? && ActiveRecord::Base.connection.data_source_exists?("pinned_session_policies")
      PinnedSessionPolicy.find_by(session_id: session_id)
    end
    if pinned
      bindings_ok = if settings.catalog
        (policy_revision == pinned.policy_revision || settings.catalog.current_revision?(policy_revision)) &&
          %w[project compartment repository].all? { |k| @claims[k].is_a?(String) && !@claims[k].strip.empty? }
      else
        [project, compartment, repository, policy_revision] == [pinned.project, pinned.compartment, pinned.repository, pinned.policy_revision]
      end
      unless bindings_ok && (template.nil? || template == pinned.template_name)
        raise Invalid
      end
      @pinned_policy = pinned
    elsif settings.catalog && session_id.present? && resume_from.present?
      unless settings.catalog.current_revision?(policy_revision) &&
          %w[project compartment repository].all? { |k| @claims[k].is_a?(String) && !@claims[k].strip.empty? }
        raise Invalid
      end
    else
      @resolved = settings.authorize_catalog_binding!(
        project: project,
        compartment: compartment,
        policy_revision: policy_revision,
        repository: repository,
        template: template
      )
      if snapshot_build? && template.nil? && @resolved&.snapshot_template
        @resolved = settings.authorize_catalog_binding!(
          project: project,
          compartment: compartment,
          policy_revision: policy_revision,
          repository: repository,
          template: @resolved.snapshot_template
        )
      end
    end

    if @claims.key?("workspace")
      workspace = @claims["workspace"]
      unless workspace.is_a?(Hash) && workspace.keys.sort == %w[resume_from session_id] &&
          session_id.is_a?(String) && OPERATION_ID.match?(session_id) &&
          (resume_from.nil? || (resume_from.is_a?(String) && OPERATION_ID.match?(resume_from)))
        raise Invalid
      end
    elsif @claims.key?("snapshot")
      raise Invalid unless snapshot_build?
    else
      command = @claims.fetch("command")
      unless command.is_a?(String) && command.bytesize <= MAX_COMMAND_BYTES && command.valid_encoding? && command.present? && !command.include?("\0")
        raise Invalid
      end
    end
    unless integer_in?(cpus, BrokerSettings::CPU_RANGE.begin, BrokerSettings::CPU_RANGE.end) &&
        integer_in?(memory_mib, BrokerSettings::MEMORY_RANGE.begin, BrokerSettings::MEMORY_RANGE.end) &&
        integer_in?(lease_seconds, BrokerSettings::LEASE_RANGE.begin, settings.max_lease_seconds)
      raise Invalid
    end
  end

  def command = @claims["command"]

  private

  def integer_in?(value, minimum, maximum)
    value.is_a?(Integer) && value.between?(minimum, maximum)
  end
end
