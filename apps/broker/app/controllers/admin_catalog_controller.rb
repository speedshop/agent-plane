class AdminCatalogController < ActionController::API
  MAX_BODY_BYTES = 4096
  ALLOWED_KEYS = %w[policy_revision].freeze

  before_action :authenticate_dispatcher

  def reload
    return refuse("catalog_not_configured", 503) unless @settings.catalog_path

    revision = parse_revision
    return if performed?

    previous = @settings.catalog
    catalog = @settings.reload_catalog!(revision: revision)
    setup_changed = setup_changed_projects(previous, catalog)
    Rails.logger.info("broker catalog reloaded policy_revision=#{catalog.resolved_revision} setup_changed_projects=#{setup_changed.join(",")}")
    payload = {reloaded: true, policy_revision: catalog.resolved_revision}
    payload[:setup_changed_projects] = setup_changed unless setup_changed.empty?
    render json: payload, status: :ok
  rescue TemplateCatalog::Error => error
    Rails.logger.warn("broker catalog reload rejected error=#{error.class} message=#{error.message}")
    render json: {error: "invalid_catalog", detail: error.message}, status: 422
  end

  private

  def authenticate_dispatcher
    response.headers["Cache-Control"] = "no-store"
    @settings = BrokerSettings.current
    candidate = /\ABearer (\S+)\z/i.match(request.authorization.to_s)&.[](1)
    return if candidate && ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def parse_revision
    return nil unless request.query_string.empty? || (refuse("invalid_request", 400) && false)

    raw = request.body.read(MAX_BODY_BYTES + 1)
    return nil if raw.nil? || raw.strip.empty?
    if raw.bytesize > MAX_BODY_BYTES
      refuse("invalid_request", 400)
      return nil
    end
    unless request.media_type == "application/json"
      refuse("invalid_request", 400)
      return nil
    end

    payload = CompactJws.parse_json(raw, allow_comments: false)
    unless payload.is_a?(Hash) && (payload.keys - ALLOWED_KEYS).empty?
      refuse("invalid_request", 400)
      return nil
    end

    revision = payload["policy_revision"]
    if !revision.nil? && (!revision.is_a?(String) || revision.strip.empty?)
      refuse("invalid_request", 400)
      return nil
    end

    revision&.strip
  rescue JSON::ParserError
    refuse("invalid_request", 400)
    nil
  end

  def setup_changed_projects(previous, current)
    prev_projects = previous&.projects || {}
    current.projects.each_with_object([]) do |(name, project), changed|
      next if project.setup_script.nil?
      prev_script = prev_projects[name]&.setup_script
      changed << name if prev_script != project.setup_script
    end.sort
  end

  def refuse(error, status)
    render json: {error: error}, status: status
  end
end
