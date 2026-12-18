require "json"

class ModelsController < OperatorController
  MAX_VALIDATE_BYTES = 16 * 1024
  QUERY_KEYS = %w[project repository visibility template harness].freeze
  PREVIEW_KEYS = %w[project repository visibility template harness explain].freeze
  VALIDATE_KEYS = %w[project repository visibility template harness model model_id thinking_level].freeze

  def index
    catalog = configuration.catalog
    return render_error("catalog_not_configured", 503) unless catalog

    query = parse_query_params
    return render_error("invalid_request", 400) unless query

    resolved = catalog.resolve_project(
      repository: query["repository"],
      project: query["project"],
      visibility: query["visibility"],
      template: query["template"]
    )

    discovery = fetch_broker_discovery(resolved.compartment)
    payload = catalog.discover_models(
      resolved: resolved,
      harness: query["harness"],
      active_routes: discovery&.fetch("routes", nil),
      discovered_models: discovery&.fetch("models", nil),
      models_dev: ModelsDevCatalog.default
    )
    payload["skills"] = SystemContextSnapshot.discover_skills(catalog, resolved)
    render json: payload
  rescue TemplateCatalog::InvalidRepository
    render_error("invalid_repository", 422)
  rescue TemplateCatalog::UnmatchedRepository
    render_error("repository_not_allowed", 403)
  rescue TemplateCatalog::UnknownProject
    render_error("project_not_allowed", 403)
  rescue TemplateCatalog::TemplateNotAllowed
    render_error("template_not_allowed", 403)
  end

  def preview
    catalog = configuration.catalog
    return render_error("catalog_not_configured", 503) unless catalog

    query = parse_query_params(allowed_keys: PREVIEW_KEYS)
    return render_error("invalid_request", 400) unless query

    template_name = query["template"]
    return render_error("invalid_request", 400) if template_name.nil? || template_name.empty?

    unless catalog.templates.key?(template_name)
      return render json: {error: "template_not_found", message: "template #{template_name.inspect} not found"}, status: 404
    end

    explain = %w[true 1 yes].include?(query["explain"].to_s.downcase)

    resolved = if query["project"] || query["repository"]
      catalog.resolve_project(
        repository: query["repository"],
        project: query["project"],
        visibility: query["visibility"],
        template: template_name
      )
    end

    compartment = resolved ? resolved.compartment : catalog.templates[template_name]&.allowed_compartments&.first
    discovery = fetch_broker_discovery(compartment)

    render json: catalog.preview_models(
      template_name: template_name,
      resolved: resolved,
      harness: query["harness"],
      active_routes: discovery&.fetch("routes", nil),
      discovered_models: discovery&.fetch("models", nil),
      models_dev: ModelsDevCatalog.default,
      explain: explain
    )
  rescue TemplateCatalog::InvalidRepository
    render_error("invalid_repository", 422)
  rescue TemplateCatalog::UnmatchedRepository
    render_error("repository_not_allowed", 403)
  rescue TemplateCatalog::UnknownProject
    render_error("project_not_allowed", 403)
  rescue TemplateCatalog::TemplateNotAllowed
    render_error("template_not_allowed", 403)
  end

  def validate
    catalog = configuration.catalog
    return render_error("catalog_not_configured", 503) unless catalog
    return render_error("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?

    body = parse_validate_body
    return render_error("invalid_request", 400) unless body

    if body["model"] && body["model_id"] && body["model"] != body["model_id"]
      return render_error("invalid_request", 400)
    end

    resolved = catalog.resolve_project(
      repository: body["repository"],
      project: body["project"],
      visibility: body["visibility"],
      template: body["template"]
    )

    discovery = fetch_broker_discovery(resolved.compartment)
    result = catalog.validate_model_selection(
      resolved: resolved,
      harness: body["harness"],
      model_id: body["model"] || body["model_id"],
      thinking_level: body["thinking_level"],
      active_routes: discovery&.fetch("routes", nil),
      discovered_models: discovery&.fetch("models", nil),
      models_dev: ModelsDevCatalog.default
    )
    render json: result
  rescue TemplateCatalog::InvalidRepository
    render_error("invalid_repository", 422)
  rescue TemplateCatalog::UnmatchedRepository
    render_error("repository_not_allowed", 403)
  rescue TemplateCatalog::UnknownProject
    render_error("project_not_allowed", 403)
  rescue TemplateCatalog::TemplateNotAllowed
    render_error("template_not_allowed", 403)
  rescue TemplateCatalog::InvalidModelSelection => error
    render json: {error: error.code, reason: error.message}, status: 422
  end

  private

  def fetch_broker_discovery(compartment)
    broker.discover_models(compartment: compartment)
  rescue StandardError => error
    Rails.logger.warn("Broker model discovery unavailable, falling back to catalog models.yml: #{error.class}")
    nil
  end

  def parse_query_params(allowed_keys: QUERY_KEYS)
    return {} if request.query_string.empty?

    parsed = Rack::Utils.parse_nested_query(request.query_string)
    return nil unless parsed.is_a?(Hash)
    return nil unless (parsed.keys - allowed_keys).empty?
    return nil unless parsed.values.all? { |value| value.is_a?(String) }

    parsed.each_with_object({}) do |(key, value), out|
      out[key] = value unless value.strip.empty?
    end
  end

  def parse_validate_body
    bytes = request.body.read(MAX_VALIDATE_BYTES + 1)
    return nil if bytes.nil? || bytes.bytesize > MAX_VALIDATE_BYTES

    parsed = JSON.parse(bytes, allow_comments: false, allow_duplicate_key: false, max_nesting: 4)
    return nil unless parsed.is_a?(Hash)
    return nil unless (parsed.keys - VALIDATE_KEYS).empty?
    return nil unless parsed.values.all? { |value| value.nil? || value.is_a?(String) }

    parsed
  rescue JSON::ParserError
    nil
  end
end
