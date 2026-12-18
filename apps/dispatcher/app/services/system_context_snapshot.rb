require "digest"
require "fileutils"
require "open3"
require "yaml"

class SystemContextSnapshot
  SANDBOX_INSTRUCTIONS = "You are running a hosted Agent Plane session. Use the sandbox MCP tools (mcp__sandbox) for shell and filesystem operations. Repository files live under /workspace/repo in the remote sandbox, not in /work.".freeze
  SKILL_SLUG_RE = /\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\z/
  MAX_SKILLS_BYTES = 256 * 1024
  GIT_REFRESH_TTL_SECONDS = 900

  SANDBOX_TOOLS = [
    {"name" => "bash", "description" => "Run a shell command in the remote sandbox."},
    {"name" => "read", "description" => "Read a text file in the remote sandbox."},
    {"name" => "write", "description" => "Write text to a file in the remote sandbox."},
    {"name" => "edit", "description" => "Replace exact text in a file in the remote sandbox."}
  ].freeze

  GUI_TOOLS = [
    {"name" => "html_render", "description" => "Render inline HTML in the client UI."},
    {"name" => "html_preview", "description" => "Preview inline HTML before html_render and inspect its rendered PNG and height."},
    {"name" => "send_to_user", "description" => "Send a message or file to the user."}
  ].freeze

  @mutex = Mutex.new
  @git_refreshed_at = {}

  def self.build(placement:, configuration: nil, require_catalog: false)
    new(placement: placement, configuration: configuration, require_catalog: require_catalog).build
  end

  def self.discover_skills(catalog, resolved)
    return [] unless catalog && resolved

    instance = new(placement: nil, configuration: nil, require_catalog: false)
    raw_template = instance.send(:catalog_template_hash, catalog, resolved)
    skills_content = instance.send(:resolve_skills_content, catalog, resolved, raw_template)
    skills_content.keys.sort.map do |name|
      entry = {"name" => name}
      desc = parse_skill_description(skills_content[name])
      entry["description"] = desc if desc && !desc.empty?
      entry
    end
  rescue StandardError
    []
  end

  def self.parse_skill_description(markdown)
    return nil unless markdown.is_a?(String)
    return nil unless markdown.start_with?("---")

    rest = markdown.byteslice(3..)
    end_idx = rest&.index(/\r?\n---(?:\r?\n|\z)/)
    return nil unless end_idx

    frontmatter = rest.byteslice(0, end_idx)
    parsed = YAML.safe_load(frontmatter, permitted_classes: [], aliases: false)
    return nil unless parsed.is_a?(Hash)

    desc = parsed["description"]
    desc.is_a?(String) ? desc.strip.gsub(/\s+/, " ") : nil
  rescue StandardError
    nil
  end

  def self.git_cache_mutex = @mutex
  def self.git_refreshed_at = @git_refreshed_at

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
    agents_md = load_agents_md(catalog, resolved, raw_template)
    skills_content = resolve_skills_content(catalog, resolved, raw_template)
    skill_names = skills_content.any? ? skills_content.keys.sort : extract_skill_names(raw_template)
    grants = summarize_grants(raw_template&.dig("grants") || resolved&.template&.grants)
    tools = build_tools_list(grants)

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
      "skills" => skill_names.presence,
      "skills_content" => skills_content.presence,
      "tools" => tools.presence,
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

  def catalog_root(catalog)
    return nil unless catalog

    root = catalog.instance_variable_get(:@path)
    root.is_a?(String) && !root.empty? ? File.expand_path(root) : nil
  end

  def load_agents_md(catalog, resolved, raw_template)
    root = catalog_root(catalog)
    return nil unless root

    candidates = []
    if raw_template.is_a?(Hash) && raw_template["agents_md"].is_a?(String) && !raw_template["agents_md"].strip.empty?
      candidates << raw_template["agents_md"].strip
    end
    if resolved&.template&.name.present?
      candidates << File.join("templates", resolved.template.name.to_s, "AGENTS.md")
    end
    if resolved&.name.present?
      slug = resolved.name.to_s.split("/").last
      candidates << File.join("projects", slug, "AGENTS.md") if slug.present?
    end

    parts = []
    candidates.uniq.each do |rel|
      full = File.expand_path(rel, root)
      next unless full.start_with?("#{root}/") && File.file?(full)

      content = File.read(full, encoding: "UTF-8").scrub("").strip
      parts << content unless content.empty?
    end
    parts.empty? ? nil : parts.uniq.join("\n\n")
  rescue StandardError
    nil
  end

  def network_fetch_enabled?
    return false if ENV["DISPATCHER_SKILLS_FETCH"] == "0"

    Rails.env.production? || ENV["DISPATCHER_SKILLS_FETCH"] == "1"
  end

  def skills_cache_dir
    ENV["DISPATCHER_SKILLS_CACHE_DIR"].presence ||
      File.join(ENV["DISPATCHER_DATA_DIR"].presence || "/tmp", "skill-sources")
  end

  def resolve_skills_content(catalog, resolved, raw_template)
    root = catalog_root(catalog)
    return {} unless root && raw_template.is_a?(Hash)

    result = {}
    total_bytes = 0

    local_dirs = []
    if resolved&.template&.name.present?
      local_dirs << File.join(root, "templates", resolved.template.name.to_s, "skills")
    end
    if resolved&.name.present?
      slug = resolved.name.to_s.split("/").last
      local_dirs << File.join(root, "projects", slug, "skills") if slug.present?
    end
    local_dirs.uniq.each do |dir|
      if File.directory?(dir)
        total_bytes = collect_skills_from_dir(dir, nil, result, total_bytes)
      end
    end

    Array(raw_template["skills"]).each do |entry|
      next unless entry.is_a?(Hash)

      source = entry["source"].to_s.strip
      subpath = entry["path"].to_s.strip
      include_list = entry["include"].is_a?(Array) ? entry["include"].map(&:to_s) : nil

      if source.empty? && !subpath.empty?
        dir = File.expand_path(subpath, root)
        next unless dir.start_with?("#{root}/") && File.directory?(dir)

        total_bytes = collect_skills_from_dir(dir, include_list, result, total_bytes)
      elsif source.start_with?("https://") && network_fetch_enabled?
        repo_dir = sync_git_skill_source(source)
        next unless repo_dir

        dir = subpath.empty? ? repo_dir : File.expand_path(subpath, repo_dir)
        next unless (dir == repo_dir || dir.start_with?("#{repo_dir}/")) && File.directory?(dir)

        total_bytes = collect_skills_from_dir(dir, include_list, result, total_bytes)
      end
    end

    result
  rescue StandardError
    {}
  end

  def collect_skills_from_dir(dir, include_list, result, total_bytes)
    Dir.children(dir).sort.each do |name|
      next unless SKILL_SLUG_RE.match?(name)
      next if include_list && !include_list.any? { |pat| pat == name || File.fnmatch?(pat, name) }

      skill_dir = File.join(dir, name)
      skill_md = File.join(skill_dir, "SKILL.md")
      next unless File.file?(skill_md)

      content = File.read(skill_md, encoding: "UTF-8").scrub("")
      next if content.bytesize == 0

      refs_dir = File.join(skill_dir, "references")
      if File.directory?(refs_dir)
        Dir.glob(File.join(refs_dir, "**", "*")).sort.each do |ref_path|
          next unless File.file?(ref_path)

          rel = ref_path.delete_prefix("#{skill_dir}/")
          ref_body = File.read(ref_path, encoding: "UTF-8").scrub("")
          next if ref_body.strip.empty?

          section = "\n\n## Reference: #{rel}\n\n#{ref_body}"
          break if (total_bytes + content.bytesize + section.bytesize) > MAX_SKILLS_BYTES

          content += section
        end
      end

      next if (total_bytes + content.bytesize) > MAX_SKILLS_BYTES

      result[name] = content
      total_bytes += content.bytesize
    end
    total_bytes
  end

  def sync_git_skill_source(source_url)
    return nil unless /\Ahttps:\/\/[a-zA-Z0-9._-]+\/[a-zA-Z0-9._\/-]+\z/.match?(source_url)

    digest = Digest::SHA256.hexdigest(source_url)[0, 16]
    target = File.join(skills_cache_dir, digest)
    now = Time.now.to_i

    self.class.git_cache_mutex.synchronize do
      last = self.class.git_refreshed_at[digest]
      return (File.directory?(target) ? target : nil) if last && (now - last) < GIT_REFRESH_TTL_SECONDS

      FileUtils.mkdir_p(skills_cache_dir)
      env = {"GIT_TERMINAL_PROMPT" => "0"}
      if File.directory?(File.join(target, ".git"))
        _, status = Open3.capture2e(env, "git", "-C", target, "pull", "--ff-only", "--quiet")
        self.class.git_refreshed_at[digest] = now if status.success?
      else
        FileUtils.rm_rf(target)
        _, status = Open3.capture2e(env, "git", "clone", "--depth", "1", "--quiet", source_url, target)
        self.class.git_refreshed_at[digest] = now if status.success?
      end
      File.directory?(target) ? target : nil
    end
  rescue StandardError
    nil
  end

  def extract_skill_names(raw_template)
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

  def build_tools_list(grants)
    tools = []
    if @placement.sandbox_id.present? || grants&.key?("sandbox")
      tools.concat(SANDBOX_TOOLS)
    end
    tools.concat(GUI_TOOLS)
    if grants&.dig("propose_catalog_change") == true
      tools << {"name" => "get_catalog_config", "description" => "Read the current catalog configuration for this session's project and template."}
      tools << {"name" => "propose_catalog_change", "description" => "Submit a catalog change proposal for operator approval."}
    end
    if grants&.dig("mcp").is_a?(Hash)
      grants["mcp"].each do |toolkit, spec|
        next unless spec.is_a?(Hash)

        Array(spec["granted"]).each do |tool_name|
          tools << {"name" => "#{toolkit}/#{tool_name}", "description" => "Granted MCP tool from toolkit #{toolkit}."}
        end
      end
    end
    tools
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
