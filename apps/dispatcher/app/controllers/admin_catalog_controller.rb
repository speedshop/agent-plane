class AdminCatalogController < OperatorController
  MAX_RELOAD_BODY_BYTES = 4096
  ALLOWED_KEYS = %w[policy_revision].freeze

  def reload
    return render_error("catalog_not_configured", 503) unless configuration.catalog_path

    revision = parse_revision
    return if performed?

    previous = configuration.catalog
    catalog = configuration.reload_catalog!(revision: revision)
    setup_changed = setup_changed_projects(previous, catalog)
    Rails.logger.info("dispatcher catalog reloaded policy_revision=#{catalog.resolved_revision} setup_changed_projects=#{setup_changed.join(",")}")
    payload = {reloaded: true, policy_revision: catalog.resolved_revision}
    payload[:setup_changed_projects] = setup_changed unless setup_changed.empty?
    render json: payload, status: :ok
  rescue TemplateCatalog::Error => error
    Rails.logger.warn("dispatcher catalog reload rejected error=#{error.class} message=#{error.message}")
    render json: {error: "invalid_catalog", detail: error.message}, status: 422
  end

  private

  def setup_changed_projects(previous, current)
    prev_projects = previous&.projects || {}
    current.projects.each_with_object([]) do |(name, project), changed|
      next if project.setup_script.nil?
      prev_script = prev_projects[name]&.setup_script
      changed << name if prev_script != project.setup_script
    end.sort
  end

  def parse_revision
    unless request.query_string.empty?
      render_error("invalid_request", 400)
      return nil
    end

    raw = request.body.read(MAX_RELOAD_BODY_BYTES + 1)
    return nil if raw.nil? || raw.strip.empty?
    if raw.bytesize > MAX_RELOAD_BODY_BYTES
      render_error("invalid_request", 400)
      return nil
    end
    unless request.media_type == "application/json"
      render_error("invalid_request", 400)
      return nil
    end

    payload = JSON.parse(raw, allow_comments: false, allow_duplicate_key: false, max_nesting: 4)
    unless payload.is_a?(Hash) && (payload.keys - ALLOWED_KEYS).empty?
      render_error("invalid_request", 400)
      return nil
    end

    revision = payload["policy_revision"]
    if !revision.nil? && (!revision.is_a?(String) || revision.strip.empty?)
      render_error("invalid_request", 400)
      return nil
    end

    revision&.strip
  rescue JSON::ParserError
    render_error("invalid_request", 400)
    nil
  end
end
