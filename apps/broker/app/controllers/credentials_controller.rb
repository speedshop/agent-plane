require "json"
require "time"

class CredentialsController < ApplicationController
  MAX_BODY_BYTES = 65_536
  CREATE_KEYS = %w[
    name compartment provider kind secret declared_scopes
    introspection_url expires_at operator_disclosed_only capability
  ].freeze
  DISCLOSE_KEYS = %w[compartment capability promised_scope].freeze
  INTROSPECT_KEYS = %w[compartment names expected_scopes].freeze
  PLAN_KEYS = %w[template template_data].freeze
  DYNAMIC_SECRET_KEYS = %w[
    session_id sandbox_id compartment credential_name provider
    engine database role ttl_seconds
  ].freeze

  before_action :set_no_store
  before_action :authenticate_operator_or_dispatcher, only: %i[index introspect plan create_dynamic_secret revoke_dynamic_secret]
  before_action :authenticate_operator_only, only: %i[create disclose]

  def index
    compartment = @settings.compartment
    if request.query_string.present?
      params_hash = Rack::Utils.parse_nested_query(request.query_string)
      return refuse("invalid_request", 400) unless (params_hash.keys - ["compartment"]).empty?
      if params_hash.key?("compartment")
        compartment = params_hash["compartment"]
        return refuse("invalid_request", 400) unless compartment.is_a?(String)
        return refuse("compartment_not_authorized", 403) unless @settings.authorized_compartment?(compartment)
      end
    end

    credentials = RegisteredCredential.for_compartment(compartment).order(:name)
    render json: {credentials: credentials.map(&:to_api_hash)}
  end

  def create
    payload = read_json
    return unless payload

    return refuse("invalid_request", 400) unless (payload.keys - CREATE_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless @settings.authorized_compartment?(compartment)

    %w[name provider kind].each do |field|
      return refuse("invalid_request", 400) if payload.key?(field) && !payload[field].is_a?(String)
    end
    if payload.key?("introspection_url") && !payload["introspection_url"].nil? && !payload["introspection_url"].is_a?(String)
      return refuse("invalid_request", 400)
    end
    if payload.key?("operator_disclosed_only") && ![true, false].include?(payload["operator_disclosed_only"])
      return refuse("invalid_request", 400)
    end

    expires_at = nil
    if payload["expires_at"].present?
      begin
        expires_at = Time.iso8601(payload["expires_at"].to_s)
      rescue ArgumentError
        return refuse("invalid_request", 400)
      end
    end

    if payload["capability"].present? && payload["declared_scopes"].is_a?(Hash)
      NativeScopeValidator.validate!(
        capability: payload["capability"],
        scope: payload["declared_scopes"]
      )
    end

    kind = payload["kind"].presence || "static"
    operator_only = if payload.key?("operator_disclosed_only")
      payload["operator_disclosed_only"]
    else
      kind == "static"
    end

    credential = RegisteredCredential.new(
      name: payload["name"],
      compartment: compartment,
      provider: payload["provider"],
      kind: kind,
      introspection_url: payload["introspection_url"],
      expires_at: expires_at,
      operator_disclosed_only: operator_only
    )
    credential.declared_scopes = payload["declared_scopes"] if payload.key?("declared_scopes")
    credential.secret = payload["secret"] if payload.key?("secret")

    if credential.save
      Rails.logger.info(
        "credential registered name=#{credential.name} provider=#{credential.provider} kind=#{credential.kind} compartment=#{credential.compartment}"
      )
      render json: credential.to_api_hash, status: :created
    elsif credential.errors.of_kind?(:name, :taken)
      refuse("credential_exists", 409)
    else
      refuse("invalid_credential", 422, detail: credential.errors.full_messages.join(", "))
    end
  rescue NativeScopeValidator::Error => e
    refuse(e.error_code, 422, detail: e.message)
  rescue ActiveRecord::RecordNotUnique
    refuse("credential_exists", 409)
  end

  def disclose
    payload = read_json(allow_empty: true)
    return unless payload

    return refuse("invalid_request", 400) unless (payload.keys - DISCLOSE_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless @settings.authorized_compartment?(compartment)

    name = request.path_parameters.fetch(:name)
    credential = RegisteredCredential.for_compartment(compartment).find_by(name: name)
    return refuse("unknown_credential", 404) unless credential
    return refuse("credential_revoked", 403) if credential.revoked?

    if payload["capability"].present? && payload["promised_scope"].is_a?(Hash)
      NativeScopeValidator.validate!(
        capability: payload["capability"],
        scope: payload["promised_scope"],
        underlying_credential: credential,
        delivery: "disclosed"
      )
    end

    Rails.logger.info(
      "credential disclosed name=#{credential.name} provider=#{credential.provider} kind=#{credential.kind} compartment=#{credential.compartment} actor=operator"
    )
    render json: {
      "name" => credential.name,
      "compartment" => credential.compartment,
      "provider" => credential.provider,
      "kind" => credential.kind,
      "secret" => credential.secret,
      "declared_scopes" => credential.declared_scopes,
      "expires_at" => credential.expires_at&.utc&.iso8601
    }
  rescue NativeScopeValidator::Error => e
    refuse(e.error_code, 422, detail: e.message)
  rescue Connection::DecryptionError
    refuse("secret_decryption_failed", 500)
  end

  def introspect
    payload = read_json(allow_empty: true)
    return unless payload

    return refuse("invalid_request", 400) unless (payload.keys - INTROSPECT_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless @settings.authorized_compartment?(compartment)

    if payload.key?("names") && (!payload["names"].is_a?(Array) || !payload["names"].all? { |n| n.is_a?(String) })
      return refuse("invalid_request", 400)
    end
    if payload.key?("expected_scopes") && !payload["expected_scopes"].is_a?(Hash)
      return refuse("invalid_request", 400)
    end

    scope = RegisteredCredential.active.for_compartment(compartment).order(:name)
    scope = scope.where(name: payload["names"]) if payload["names"].present?
    registered = scope.to_a
    registered_names = registered.map(&:name).to_set

    connection_scope = Connection.active.for_compartment(compartment).order(:name)
    connection_scope = connection_scope.where(name: payload["names"]) if payload["names"].present?
    connections = connection_scope.to_a.reject { |c| registered_names.include?(c.name) }

    report = CredentialIntrospector.introspect(
      credentials: registered + connections,
      expected_scopes_by_name: payload["expected_scopes"] || {}
    )

    route_entries = ModelRouteResolver.new(@settings).inspect_oauth_route_credentials(
      compartment: compartment,
      names: payload["names"]
    )
    unless route_entries.empty?
      report["credentials"].concat(route_entries)
      report["checked"] = report["credentials"].size
      report["healthy"] = report["credentials"].all? { |entry| entry["status"] == "ok" }
    end

    Rails.logger.info(
      "credentials introspected compartment=#{compartment} checked=#{report["checked"]} healthy=#{report["healthy"]}"
    )
    render json: report
  end

  def plan
    template_name = nil
    template_data = nil

    if request.get?
      params_hash = Rack::Utils.parse_nested_query(request.query_string)
      return refuse("invalid_request", 400) unless (params_hash.keys - ["template"]).empty?
      template_name = params_hash["template"]
    else
      payload = read_json
      return unless payload
      return refuse("invalid_request", 400) unless (payload.keys - PLAN_KEYS).empty?
      template_name = payload["template"]
      template_data = payload["template_data"]
      if !template_data.nil? && !template_data.is_a?(Hash)
        return refuse("invalid_request", 400)
      end
    end

    unless template_name.is_a?(String) && !template_name.strip.empty?
      return refuse("invalid_request", 400)
    end

    result = CredentialPlanner.plan(
      template_name: template_name,
      settings: @settings,
      template_data: template_data
    )
    render json: result
  rescue CredentialPlanner::TemplateNotFound => e
    refuse("template_not_found", 404, detail: e.message)
  end

  def create_dynamic_secret
    payload = read_json
    return unless payload

    return refuse("invalid_request", 400) unless (payload.keys - DYNAMIC_SECRET_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless @settings.authorized_compartment?(compartment)

    %w[session_id credential_name provider role].each do |field|
      return refuse("invalid_request", 400) unless payload[field].is_a?(String) && !payload[field].strip.empty?
    end
    %w[sandbox_id engine database].each do |field|
      if payload.key?(field) && !payload[field].nil? && !payload[field].is_a?(String)
        return refuse("invalid_request", 400)
      end
    end
    if payload.key?("ttl_seconds") && !payload["ttl_seconds"].nil? && !payload["ttl_seconds"].is_a?(Integer)
      return refuse("invalid_request", 400)
    end

    unless operator_authenticated?
      sandbox_id = payload["sandbox_id"].to_s.strip
      lease = sandbox_id.empty? ? nil : SandboxLease.find_by(sandbox_id: sandbox_id, compartment: compartment)
      lease_matches_session = lease &&
        SandboxLease::ACTIVE.include?(lease.status) &&
        lease.expires_at > Time.now.to_i &&
        [lease.session_id, lease.parent_session_id].compact.include?(payload["session_id"])
      unless lease_matches_session
        return refuse("sandbox_lease_required", 403, detail: "dynamic secrets require an active operator-authorized sandbox lease for the session")
      end
    end

    record, password = DynamicSecret.issue!(
      session_id: payload["session_id"],
      sandbox_id: payload["sandbox_id"],
      compartment: compartment,
      credential_name: payload["credential_name"],
      provider: payload["provider"],
      engine: payload["engine"],
      database_name: payload["database"],
      role: payload["role"],
      ttl_seconds: payload["ttl_seconds"]
    )

    Rails.logger.info(
      "dynamic_secret issued secret_id=#{record.secret_id} session_id=#{record.session_id} provider=#{record.provider} role=#{record.role}"
    )
    render json: record.to_api_hash.merge("password" => password), status: :created
  rescue NativeScopeValidator::Error => e
    refuse(e.error_code, 422, detail: e.message)
  rescue ActiveRecord::RecordInvalid => e
    refuse("invalid_dynamic_secret", 422, detail: e.message)
  end

  def revoke_dynamic_secret
    return refuse("invalid_request", 400) unless request.query_string.empty?

    secret_id = request.path_parameters.fetch(:id)
    record = DynamicSecret.find_by(secret_id: secret_id)
    return refuse("unknown_dynamic_secret", 404) unless record

    record.revoke!(cleanup_status: "deleted")
    Rails.logger.info(
      "dynamic_secret revoked secret_id=#{record.secret_id} session_id=#{record.session_id} cleanup_status=#{record.cleanup_status}"
    )
    render json: record.to_api_hash
  end

  private

  def operator_authenticated?
    candidate = bearer_token
    valid_operator_token?(candidate) || valid_operator_assertion?(candidate)
  end

  def authenticate_operator_or_dispatcher
    candidate = bearer_token
    return if valid_operator_token?(candidate) || valid_operator_assertion?(candidate)
    return if candidate && ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def authenticate_operator_only
    candidate = bearer_token || request.headers["X-Operator-Token"].presence
    assertion = request.headers["X-Operator-Assertion"].presence

    return if valid_operator_token?(candidate)
    return if valid_operator_assertion?(assertion || candidate)

    if candidate.nil? && assertion.nil?
      response.headers["WWW-Authenticate"] = "Bearer"
      return refuse("unauthorized", 401)
    end

    if non_operator_principal_token?(candidate)
      return refuse("operator_only_disclosure", 403, detail: "static credentials may only be disclosed by an operator working directly in the broker")
    end

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def valid_operator_token?(candidate)
    return false unless candidate.is_a?(String) && !candidate.empty?
    return false unless @settings.operator_token.present?

    ActiveSupport::SecurityUtils.secure_compare(@settings.operator_token, candidate)
  end

  def valid_operator_assertion?(candidate)
    return false unless candidate.is_a?(String) && candidate.count(".") == 2

    payload = CompactJws.verify(candidate, @settings.operator_key)
    return false unless payload.is_a?(Hash) && payload["typ"] == "operator_disclosure"
    return false if payload["exp"].is_a?(Numeric) && payload["exp"] <= Time.now.to_i

    true
  rescue CompactJws::Invalid
    false
  end

  def non_operator_principal_token?(candidate)
    return false unless candidate.is_a?(String) && !candidate.empty?

    service_tokens = [
      @settings.dispatcher_token,
      @settings.provisioner_token,
      @settings.gateway_token,
      @settings.egress_token,
      @settings.preview_token
    ].compact

    return true if service_tokens.any? { |tok| ActiveSupport::SecurityUtils.secure_compare(tok, candidate) }
    return true if McpToken.authenticate(candidate).present?
    return true if StandIn.authenticate(candidate).present?
    return true if SandboxCapabilityToken.verify(candidate).present?

    false
  end
end
