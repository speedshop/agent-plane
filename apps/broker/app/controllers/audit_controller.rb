class AuditController < ActionController::API
  QUERY_KEYS = %w[session_id event_type outcome capability limit after_sequence].freeze
  DEFAULT_LIMIT = 100
  MAX_LIMIT = 1000

  before_action :set_no_store
  before_action :authenticate_dispatcher, only: %i[index verify]

  def index
    params_hash = request.query_string.present? ? Rack::Utils.parse_nested_query(request.query_string) : {}
    return refuse("invalid_request", 400) unless (params_hash.keys - QUERY_KEYS).empty?

    limit = DEFAULT_LIMIT
    if params_hash.key?("limit")
      parsed_limit = Integer(params_hash["limit"].to_s, 10, exception: false)
      return refuse("invalid_request", 400) unless parsed_limit && parsed_limit.between?(1, MAX_LIMIT)
      limit = parsed_limit
    end

    after_seq = nil
    if params_hash.key?("after_sequence")
      after_seq = Integer(params_hash["after_sequence"].to_s, 10, exception: false)
      return refuse("invalid_request", 400) unless after_seq && after_seq >= 0
    end

    scope = AuditEntry.order(sequence: :asc)
    scope = scope.where(session_id: params_hash["session_id"]) if params_hash["session_id"].present?
    scope = scope.where(event_type: params_hash["event_type"]) if params_hash["event_type"].present?
    scope = scope.where(outcome: params_hash["outcome"]) if params_hash["outcome"].present?
    scope = scope.where(capability: params_hash["capability"]) if params_hash["capability"].present?
    scope = scope.where("sequence > ?", after_seq) if after_seq

    entries = scope.limit(limit).map(&:to_api_hash)
    render json: {entries: entries, count: entries.size}
  end

  def verify
    return refuse("invalid_request", 400) unless request.query_string.empty?

    render json: AuditLog.verify_chain!
  end

  def method_not_allowed
    actor, session_id = identify_caller
    AuditLog.record!(
      event_type: "refusal",
      session_id: session_id,
      actor: actor,
      capability: "audit",
      action: request.request_method.downcase,
      outcome: "refused",
      details: {error: "audit_log_immutable", path: request.path}
    )
    render json: {error: "audit_log_immutable"}, status: 403
  end

  private

  def set_no_store
    response.headers["Cache-Control"] = "no-store"
    @settings = BrokerSettings.current
  end

  def authenticate_dispatcher
    candidate = bearer_token
    if candidate && ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)
      return
    end

    actor, session_id = identify_caller
    AuditLog.record!(
      event_type: "refusal",
      session_id: session_id,
      actor: actor,
      capability: "audit",
      action: action_name,
      outcome: "refused",
      details: {error: "unauthorized", path: request.path}
    )
    response.headers["WWW-Authenticate"] = "Bearer"
    render json: {error: "unauthorized"}, status: 401
  end

  def identify_caller
    candidate = bearer_token
    return ["unknown", nil] unless candidate

    return ["dispatcher", nil] if ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)
    return ["gateway", nil] if @settings.gateway_token && ActiveSupport::SecurityUtils.secure_compare(@settings.gateway_token, candidate)
    return ["provisioner", nil] if ActiveSupport::SecurityUtils.secure_compare(@settings.provisioner_token, candidate)

    if ActiveRecord::Base.connection.data_source_exists?("mcp_tokens")
      mcp_token = McpToken.authenticate(candidate)
      return ["session", mcp_token.session_id] if mcp_token
    end

    cap = SandboxCapabilityToken.verify(candidate)
    return ["session", cap["session_id"]] if cap && cap["session_id"].is_a?(String)

    ["unknown", nil]
  end

  def bearer_token
    /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
  end

  def refuse(error, status)
    AuditLog.record!(
      event_type: "refusal",
      actor: "dispatcher",
      capability: "audit",
      action: action_name,
      outcome: "refused",
      details: {error: error}
    )
    render json: {error: error}, status: status
  end
end
