class SystemContextSnapshot
  SANDBOX_INSTRUCTIONS = "You are running a hosted Agent Plane session. Use the sandbox MCP tools (mcp__sandbox) for shell and filesystem operations. Repository files live under /workspace/repo in the remote sandbox, not in /work.".freeze

  def self.build(placement:, configuration: nil, require_catalog: false)
    new(placement: placement, configuration: configuration, require_catalog: require_catalog).build
  end

  def initialize(placement:, configuration:, require_catalog:)
    @placement = placement
    @configuration = configuration
    @require_catalog = require_catalog
  end

  def build
    return nil unless @placement

    catalog = @configuration&.catalog
    resolved = resolve_from_catalog(catalog)
    return nil if @require_catalog && resolved.nil?

    raw_template = resolved ? catalog_template_hash(catalog, resolved) : nil
    agents_md = load_agents_md(catalog, raw_template)
    skills = extract_skills(raw_template)
    grants = summarize_grants(raw_template&.dig("grants") || resolved&.template&.grants)

    instructions_parts = []
    if @placement.sandbox_id.present? || grants&.key?("sandbox")
      instructions_parts << SANDBOX_INSTRUCTIONS
    end
    workspace_lines = []
    workspace_lines << "Project: #{@placement.project}" if @placement.project.present?
    workspace_lines << "Repository: #{@placement.repository}" if @placement.repository.present?
    if workspace_lines.any?
      instructions_parts << "<workspace_context>\n#{workspace_lines.join("\n")}\n</workspace_context>"
    end

    {
      "harness_instructions" => instructions_parts.join("\n\n").presence,
      "template" => build_template_summary(resolved, raw_template),
      "agents_md" => agents_md,
      "skills" => skills.presence,
      "grants" => grants.presence
    }.compact
  end

  private

  def resolve_from_catalog(catalog)
    return nil unless catalog

    catalog.resolve_project(
      project: @placement.project.presence,
      repository: @placement.repository.presence
    )
  rescue StandardError
    nil
  end

  def catalog_template_hash(catalog, resolved)
    snap = catalog.instance_variable_get(:@snapshot)
    return nil unless snap.is_a?(Hash)

    templates = snap["templates"]
    templates.is_a?(Hash) ? templates[resolved.template.name] : nil
  end

  def load_agents_md(catalog, raw_template)
    return nil unless catalog && raw_template.is_a?(Hash)

    rel = raw_template["agents_md"]
    return nil unless rel.is_a?(String) && !rel.strip.empty?

    root = catalog.instance_variable_get(:@path)
    return nil unless root.is_a?(String) && !root.empty?

    full = File.expand_path(rel, root)
    root_expanded = File.expand_path(root)
    return nil unless full.start_with?("#{root_expanded}/") && File.file?(full)

    content = File.read(full, encoding: "UTF-8").strip
    content.empty? ? nil : content
  rescue StandardError
    nil
  end

  def extract_skills(raw_template)
    return [] unless raw_template.is_a?(Hash)

    raw_skills = raw_template["skills"]
    return [] unless raw_skills.is_a?(Array)

    raw_skills.flat_map do |entry|
      if entry.is_a?(String)
        [entry]
      elsif entry.is_a?(Hash)
        inc = entry["include"]
        if inc.is_a?(Array)
          inc.map(&:to_s)
        elsif entry["path"].is_a?(String)
          [entry["path"]]
        else
          []
        end
      else
        []
      end
    end.uniq
  end

  def build_template_summary(resolved, raw_template)
    return nil unless resolved

    tpl = resolved.template
    {
      "name" => tpl.name,
      "scope" => tpl.scope,
      "compartment" => resolved.compartment,
      "description" => tpl.description.presence || raw_template&.dig("description"),
      "inference_policy" => tpl.inference_policy
    }.compact
  end

  def summarize_grants(raw_grants)
    return {} unless raw_grants.is_a?(Hash)

    summary = {}
    if raw_grants["sandbox"].is_a?(Hash)
      sb = {}
      sb["granted"] = raw_grants["sandbox"]["granted"] if raw_grants["sandbox"]["granted"].is_a?(Hash)
      sb["requestable"] = raw_grants["sandbox"]["requestable"] if raw_grants["sandbox"]["requestable"].is_a?(Hash)
      summary["sandbox"] = sb if sb.any?
    end
    if raw_grants["env"].is_a?(Hash) && raw_grants["env"].any?
      summary["env"] = raw_grants["env"].transform_values do |v|
        next {} unless v.is_a?(Hash)

        v.slice("connection", "repositories", "permissions").compact
      end
    end
    if raw_grants["mcp"].is_a?(Hash) && raw_grants["mcp"].any?
      summary["mcp"] = raw_grants["mcp"].transform_values do |v|
        next {} unless v.is_a?(Hash)

        v.slice("connection", "granted", "requestable").compact
      end
    end
    summary["propose_catalog_change"] = true if raw_grants["propose_catalog_change"] == true
    summary["share_transcript"] = true if raw_grants["share_transcript"] == true
    summary
  end
end
