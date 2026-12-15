require "bigdecimal"
require "open3"
require "pathname"
require "yaml"

class TemplateCatalog
  REVISION_PATTERN = /\A[A-Za-z0-9][A-Za-z0-9._\/-]{0,127}\z/
  GITHUB_OWNER = /\A[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*\z/
  GITHUB_REPO = /\A[A-Za-z0-9_.-]{1,100}\z/
  ALLOWED_SCOPES = %w[reusable project-pinned compartment-pinned].freeze
  ALLOWED_VISIBILITIES = %w[public private].freeze
  SUPPORTED_HARNESSES = %w[pi claude codex agy].freeze
  DEFAULT_THINKING_LEVELS = %w[low medium high xhigh].freeze
  DEFAULT_THINKING_LEVEL = "medium".freeze
  MAX_SCRIPT_BYTES = 65_536

  GIT_IDENTITY = /\A([^<>\r\n\0]+?)\s*<([^<>\s\r\n\0]+@[^<>\s\r\n\0]+)>\z/

  class Error < StandardError; end
  class UnknownRevision < Error; end
  class SupersededRevision < Error; end
  class InvalidCatalog < Error; end
  class IncludeCycleError < InvalidCatalog; end

  class PolicyViolation < InvalidCatalog
    attr_reader :rule, :template, :field

    def initialize(message, rule:, template:, field: nil)
      super(message)
      @rule = rule
      @template = template
      @field = field
    end
  end

  class InvalidRepository < Error; end
  class UnmatchedRepository < Error; end
  class UnknownProject < Error; end
  class TemplateNotAllowed < Error; end
  class InvalidBinding < Error; end

  class InvalidModelSelection < Error
    attr_reader :code

    def initialize(message, code: "invalid_model_selection")
      super(message)
      @code = code
    end
  end

  DeclaredProject = Data.define(
    :name, :title, :compartment, :inference_policy, :default_template,
    :snapshot_template, :repositories, :setup_script, :resume_script, :git_author, :pinned
  )

  ProjectRule = Data.define(
    :owner, :visibility, :compartment, :inference_policy, :default_template, :snapshot_template, :git_author
  )

  Template = Data.define(
    :name, :scope, :description, :inference_policy, :harness, :harnesses,
    :default_model, :default_thinking_level, :model_set, :model_route,
    :allowed_routes, :allowed_projects, :allowed_compartments, :grants,
    :token_budget, :spend_budget_usd_micros, :request_limit, :skills, :agents_md
  ) do
    def allowed_for?(project:, compartment:)
      return false if !allowed_projects.empty? && !allowed_projects.include?(project)
      return false if !allowed_compartments.empty? && !allowed_compartments.include?(compartment)

      true
    end

    def allows_model?(model_id)
      return false unless model_id.is_a?(String) && !model_id.empty?

      model_set.any? { |pattern| pattern == model_id || File.fnmatch?(pattern, model_id) }
    end

    def allows_harness?(candidate)
      return true if harnesses.empty?

      harnesses.include?(candidate)
    end

    def allows_route?(route_name)
      return true if allowed_routes.empty?

      allowed_routes.include?(route_name)
    end

    def route_rank(route_name)
      return nil if allowed_routes.empty?

      allowed_routes.index(route_name)
    end

    def sandbox_network_policy
      grants.dig("sandbox", "granted", "network") || SandboxNetworkPolicy.default
    end

    def sandbox_cpus
      raw = grants.dig("sandbox", "granted", "cpu")
      return raw if raw.is_a?(Integer) && raw >= 1

      nil
    end

    def sandbox_memory_mib
      raw = grants.dig("sandbox", "granted", "memory")
      return raw if raw.is_a?(Integer) && raw >= 1
      return nil unless raw.is_a?(String)

      match = /\A\s*(\d+)\s*(GiB|G|MiB|M)\s*\z/i.match(raw)
      return nil unless match

      amount = match[1].to_i
      return nil unless amount >= 1

      unit = match[2].downcase
      unit.start_with?("g") ? amount * 1024 : amount
    end

    def propose_catalog_change_granted?
      return true if grants["propose_catalog_change"] == true

      catalog_granted = grants.dig("catalog", "granted")
      catalog_granted.is_a?(Array) && catalog_granted.include?("propose_catalog_change")
    end

    def propose_new_project_granted?
      catalog_granted = grants.dig("catalog", "granted")
      catalog_granted.is_a?(Array) && catalog_granted.include?("propose_new_project")
    end

    def check_connection_coverage_granted?
      catalog_granted = grants.dig("catalog", "granted")
      catalog_granted.is_a?(Array) && catalog_granted.include?("check_connection_coverage")
    end

    def catalog_mcp_tools
      tools = []
      tools << "propose_catalog_change" if propose_catalog_change_granted?
      tools << "propose_new_project" if propose_new_project_granted?
      tools << "check_connection_coverage" if check_connection_coverage_granted?
      return [] if tools.empty?

      ["get_catalog_config"] + tools
    end

    def dispatcher_mcp_tools
      granted = grants.dig("dispatcher", "granted")
      return [] unless granted.is_a?(Array)

      granted.select { |item| item.is_a?(String) && !item.strip.empty? }.map(&:strip).uniq
    end
  end

  ResolvedProject = Data.define(
    :name, :title, :compartment, :inference_policy, :default_template,
    :snapshot_template, :repositories, :setup_script, :resume_script,
    :git_author, :source, :template, :policy_revision
  )

  attr_reader :path, :revision, :resolved_revision, :projects, :project_rules, :templates, :routes, :models, :rules, :raw_templates

  def self.load(path, revision:)
    new(path, revision: revision)
  end

  def self.parse_git_identity(raw)
    return nil if raw.nil?
    unless raw.is_a?(String) && raw.valid_encoding?
      raise InvalidCatalog, "Invalid git identity: must be a string"
    end

    stripped = raw.strip
    return nil if stripped.empty?

    match = GIT_IDENTITY.match(stripped)
    unless match && match[1].bytesize <= 256 && match[2].bytesize <= 256
      raise InvalidCatalog, "Invalid git identity (expected 'Name <email>'): #{raw}"
    end

    {"name" => match[1].strip, "email" => match[2].strip}
  end

  def self.normalize_repository(raw)
    raise InvalidRepository, "Repository must be a string" unless raw.is_a?(String)

    cleaned = raw.strip
    cleaned = cleaned.sub(%r{\A(?:https?://)?github\.com/}, "").sub(/\Agit@github\.com:/, "").sub(/\.git\z/, "")
    parts = cleaned.split("/", -1)
    unless parts.length == 2
      raise InvalidRepository, "Invalid repository slug: #{raw}"
    end

    owner, repo = parts
    unless owner.bytesize <= 39 && GITHUB_OWNER.match?(owner) && GITHUB_REPO.match?(repo) && !%w[. ..].include?(repo)
      raise InvalidRepository, "Invalid repository slug: #{raw}"
    end

    "#{owner}/#{repo}"
  end

  def initialize(path, revision:)
    raise InvalidCatalog, "Catalog path must be an existing directory" unless path.is_a?(String) && File.directory?(path)
    raise UnknownRevision, "Catalog revision is invalid" unless valid_revision_string?(revision)

    @path = File.expand_path(path).freeze
    @canonical_root = File.realpath(@path).freeze
    @revision = revision.dup.freeze
    @git = git_repository?(@path)
    @resolved_revision = @git ? resolve_git_commit!(@revision) : @revision
    @routes = load_optional_routes
    @models = load_optional_models
    @rules = load_optional_rules
    @raw_templates = {}
    @templates = load_templates
    @raw_templates.freeze
    @projects, @project_rules = load_projects
    validate!
    freeze
  end

  def git?
    @git
  end

  def accepted_revisions
    [@revision, @resolved_revision].uniq.freeze
  end

  def current_revision?(candidate)
    candidate.is_a?(String) && accepted_revisions.include?(candidate)
  end

  def superseded_revision?(candidate)
    return false unless @git && valid_revision_string?(candidate)
    return false if current_revision?(candidate)

    commit_exists?(candidate)
  end

  def resolve_project(repository: nil, project: nil, visibility: nil, template: nil)
    if visibility && !ALLOWED_VISIBILITIES.include?(visibility)
      raise InvalidRepository, "Visibility must be public or private"
    end

    if scratch_request?(repository: repository, project: project)
      declared = @projects["scratch"]
      raise UnknownProject, "Scratch project is not declared in catalog" unless declared

      return build_resolved(declared, source: "declared", requested_template: template)
    end

    if project && !project.empty?
      declared = @projects[project]
      if declared
        if repository && !repository.empty?
          if declared.repositories.empty?
            unless repository == declared.name
              raise UnmatchedRepository, "Project #{project} declares no repositories"
            end
          else
            slug = self.class.normalize_repository(repository)
            unless declared.repositories.include?(slug)
              raise UnmatchedRepository, "Repository #{slug} does not belong to project #{project}"
            end
          end
        end
        return build_resolved(declared, source: "declared", requested_template: template)
      end

      if repository.nil? || repository.empty?
        if project.include?("/")
          repository = project
        else
          raise UnknownProject, "Unknown project: #{project}"
        end
      else
        slug = self.class.normalize_repository(repository)
        normalized_project = project.include?("/") ? self.class.normalize_repository(project) : project
        unless normalized_project == slug
          raise UnknownProject, "Unknown project: #{project}"
        end
      end
    end

    slug = self.class.normalize_repository(repository)
    declared = @projects.values.find { |entry| entry.repositories.include?(slug) || entry.name == slug }
    return build_resolved(declared, source: "declared", requested_template: template) if declared

    owner = slug.split("/", 2).first
    rule = match_rule(owner, visibility: visibility)
    raise UnmatchedRepository, "Repository #{slug} matched no declared project or project rule" unless rule

    tpl = select_template!(rule.default_template, requested_template: template, project: slug, compartment: rule.compartment)
    ResolvedProject.new(
      name: slug,
      title: slug,
      compartment: rule.compartment,
      inference_policy: rule.inference_policy,
      default_template: rule.default_template,
      snapshot_template: rule.snapshot_template,
      repositories: [slug].freeze,
      setup_script: nil,
      resume_script: nil,
      git_author: rule.git_author,
      source: "rule",
      template: tpl,
      policy_revision: @resolved_revision
    )
  end

  def effective_inference_policy(project_policy:, template_policy:)
    proj = blank?(project_policy) ? "unrestricted" : project_policy
    tpl = blank?(template_policy) ? "unrestricted" : template_policy
    proj == "unrestricted" ? tpl : proj
  end

  def effective_policy_for(resolved)
    effective_inference_policy(
      project_policy: resolved.inference_policy,
      template_policy: resolved.template.inference_policy
    )
  end

  def discover_models(resolved:, harness: nil, active_routes: nil, discovered_models: nil)
    tpl = resolved.template
    policy = effective_policy_for(resolved)
    routes_map = build_active_routes_map(active_routes)
    models_list = effective_models(discovered_models)

    candidates_by_id = {}
    models_list.each_with_index do |entry, index|
      model_id = entry["id"]
      next unless tpl.allows_model?(model_id)
      next if harness && !tpl.allows_harness?(harness)
      next if harness && entry["harnesses"].is_a?(Array) && !entry["harnesses"].empty? && !entry["harnesses"].include?(harness)

      route_name = entry["route"]
      next unless tpl.allows_route?(route_name)
      route = routes_map[route_name]
      if !routes_map.empty? || !active_routes.nil?
        next unless route && route_accepts?(route, policy: policy, harness: harness)
      end

      if harness.nil? && !tpl.harnesses.empty?
        next if (effective_harnesses(entry, route) & tpl.harnesses).empty?
      end

      priority = tpl.route_rank(route_name) || route_priority(route)
      existing = candidates_by_id[model_id]
      if existing.nil? || priority < existing[:priority]
        candidates_by_id[model_id] = {
          entry: entry,
          route_name: route_name,
          route: route,
          priority: priority,
          index: index
        }
      end
    end

    available_models = candidates_by_id.values
      .sort_by { |item| [item[:priority], item[:index]] }
      .map do |item|
        entry = item[:entry]
        route = item[:route]
        {
          "id" => entry["id"],
          "route" => item[:route_name],
          "provider" => route&.dig("provider") || route&.dig("inference_provider"),
          "billing" => route&.dig("billing"),
          "priority" => item[:priority],
          "harnesses" => (tpl.harnesses.empty? ? effective_harnesses(entry, route) : (effective_harnesses(entry, route) & tpl.harnesses)),
          "thinking_levels" => model_thinking_levels(entry),
          "tags" => Array(entry["tags"])
        }
      end

    default_entry = available_models.find { |m| m["id"] == tpl.default_model } || available_models.first
    default_model = default_entry&.fetch("id")
    default_thinking = if default_entry
      resolve_default_thinking_level(tpl, default_entry["thinking_levels"])
    end

    {
      "project" => resolved.name,
      "compartment" => resolved.compartment,
      "template" => tpl.name,
      "harness" => harness,
      "inference_policy" => policy,
      "policy_revision" => resolved.policy_revision,
      "default" => {
        "model" => default_model,
        "thinking_level" => default_thinking
      },
      "models" => available_models
    }
  end

  def validate_model_selection(resolved:, harness:, model_id: nil, thinking_level: nil, active_routes: nil, discovered_models: nil)
    unless harness.is_a?(String) && SUPPORTED_HARNESSES.include?(harness)
      raise InvalidModelSelection.new("Unsupported harness: #{harness.inspect}", code: "invalid_harness")
    end

    tpl = resolved.template
    unless tpl.allows_harness?(harness)
      raise InvalidModelSelection.new(
        "Harness #{harness} is not allowed in template #{tpl.name}",
        code: "harness_not_in_template"
      )
    end
    selected_model = blank?(model_id) ? tpl.default_model : model_id
    unless selected_model.is_a?(String) && !selected_model.strip.empty?
      raise InvalidModelSelection.new("Model must be a non-empty string", code: "invalid_model")
    end

    unless tpl.allows_model?(selected_model)
      raise InvalidModelSelection.new(
        "Model #{selected_model} is not in template #{tpl.name} model set",
        code: "model_not_in_template"
      )
    end

    policy = effective_policy_for(resolved)
    routes_map = build_active_routes_map(active_routes)
    models_list = effective_models(discovered_models)

    matched_route_name = nil
    supported_levels = DEFAULT_THINKING_LEVELS

    if !models_list.empty?
      matching_entries = models_list.select { |entry| entry["id"] == selected_model }
      if matching_entries.empty?
        raise InvalidModelSelection.new(
          "Model #{selected_model} is not defined in catalog models",
          code: "unknown_model"
        )
      end

      accepted = matching_entries.filter_map do |entry|
        next if entry["harnesses"].is_a?(Array) && !entry["harnesses"].empty? && !entry["harnesses"].include?(harness)

        route_name = entry["route"]
        next unless tpl.allows_route?(route_name)
        route = routes_map[route_name]
        if !routes_map.empty? || !active_routes.nil?
          next unless route && route_accepts?(route, policy: policy, harness: harness)
        end

        {entry: entry, route_name: route_name, priority: tpl.route_rank(route_name) || route_priority(route)}
      end

      if accepted.empty?
        raise InvalidModelSelection.new(
          "Model #{selected_model} is not allowed for harness #{harness} under policy #{policy}",
          code: "route_not_allowed"
        )
      end

      best = accepted.min_by { |item| item[:priority] }
      matched_route_name = best[:route_name]
      supported_levels = model_thinking_levels(best[:entry])
    elsif tpl.model_route && (!routes_map.empty? || !active_routes.nil?)
      route = routes_map[tpl.model_route]
      unless route && route_accepts?(route, policy: policy, harness: harness)
        raise InvalidModelSelection.new(
          "Route #{tpl.model_route} does not accept harness #{harness} under policy #{policy}",
          code: "route_not_allowed"
        )
      end
      matched_route_name = tpl.model_route
    end

    resolved_thinking = if thinking_level.nil?
      resolve_default_thinking_level(tpl, supported_levels)
    else
      unless thinking_level.is_a?(String) && supported_levels.include?(thinking_level)
        raise InvalidModelSelection.new(
          "Thinking level #{thinking_level.inspect} is not supported for model #{selected_model} (supported: #{supported_levels.join(", ")})",
          code: "invalid_thinking_level"
        )
      end
      thinking_level
    end

    {
      "valid" => true,
      "project" => resolved.name,
      "compartment" => resolved.compartment,
      "template" => tpl.name,
      "harness" => harness,
      "model" => selected_model,
      "thinking_level" => resolved_thinking,
      "route" => matched_route_name,
      "inference_policy" => policy,
      "policy_revision" => resolved.policy_revision
    }
  end

  def verify_binding!(project:, compartment:, repository:, template: nil, harness: nil, model_id: nil, thinking_level: nil, visibility: nil, active_routes: nil, discovered_models: nil)
    raise InvalidBinding, "Missing project or compartment" if blank?(project) || blank?(compartment)

    resolved = if project == "scratch"
      declared = @projects["scratch"]
      raise InvalidBinding, "Scratch project is not declared" unless declared
      unless repository.nil? || repository.empty? || repository == "scratch"
        raise InvalidBinding, "Scratch project cannot bind to repository #{repository}"
      end
      build_resolved(declared, source: "declared", requested_template: template)
    elsif (declared = @projects[project])
      if !declared.repositories.empty?
        slug = self.class.normalize_repository(repository)
        raise InvalidBinding, "Repository #{slug} is not in declared project #{project}" unless declared.repositories.include?(slug)
      elsif !blank?(repository) && repository != project
        raise InvalidBinding, "Project #{project} declares no repositories"
      end
      build_resolved(declared, source: "declared", requested_template: template)
    else
      slug = self.class.normalize_repository(repository)
      raise InvalidBinding, "Rule-derived project name must match repository #{slug}" unless project == slug

      resolve_project(repository: slug, visibility: visibility, template: template)
    end

    raise InvalidBinding, "Compartment mismatch for project #{project}" unless resolved.compartment == compartment

    if harness || model_id || thinking_level
      verify_inference_binding!(resolved, harness: harness, model_id: model_id, thinking_level: thinking_level, active_routes: active_routes, discovered_models: discovered_models)
    end

    check_template!(resolved.template.name, routes: build_active_routes_map(active_routes))

    resolved
  rescue InvalidRepository, UnmatchedRepository, UnknownProject, TemplateNotAllowed => error
    raise InvalidBinding, error.message
  end

  def check_template!(template_name, routes: nil)
    return if @rules.empty?

    raw = @raw_templates[template_name]
    return unless raw

    result = StarlarkPolicyEvaluator.check_template(
      rules: @rules,
      template: raw,
      routes: routes || @routes
    )
    return if result["ok"] == true

    first = Array(result["violations"]).first || {}
    rule = first["rule"] || "unknown"
    msg = first["message"] || "template failed policy check"
    field = first["field"]
    detail = if field
      "Template #{template_name.inspect} violated rule #{rule.inspect} (field #{field}): #{msg}"
    else
      "Template #{template_name.inspect} violated rule #{rule.inspect}: #{msg}"
    end
    raise PolicyViolation.new(detail, rule: rule, template: template_name, field: field)
  end

  private

  def scratch_request?(repository:, project:)
    project == "scratch" || repository == "scratch" || (blank?(repository) && blank?(project))
  end

  def build_resolved(declared, source:, requested_template:)
    tpl = select_template!(
      declared.default_template,
      requested_template: requested_template,
      project: declared.name,
      compartment: declared.compartment
    )
    ResolvedProject.new(
      name: declared.name,
      title: declared.title,
      compartment: declared.compartment,
      inference_policy: declared.inference_policy,
      default_template: declared.default_template,
      snapshot_template: declared.snapshot_template,
      repositories: declared.repositories,
      setup_script: declared.setup_script,
      resume_script: declared.resume_script,
      git_author: declared.git_author || inherited_rule_git_author(declared),
      source: source,
      template: tpl,
      policy_revision: @resolved_revision
    )
  end

  def select_template!(default_name, requested_template:, project:, compartment:)
    name = blank?(requested_template) ? default_name : requested_template
    tpl = @templates[name]
    raise TemplateNotAllowed, "Unknown template: #{name}" unless tpl
    unless tpl.allowed_for?(project: project, compartment: compartment)
      raise TemplateNotAllowed, "Template #{name} is not allowed for project #{project} in compartment #{compartment}"
    end

    tpl
  end

  def inherited_rule_git_author(declared)
    repo = declared.repositories.first
    return nil if blank?(repo)

    owner = repo.split("/", 2).first
    match_rule(owner, visibility: nil)&.git_author
  end

  def match_rule(owner, visibility:)
    @project_rules.find do |rule|
      owner_match = rule.owner == "*" || rule.owner.casecmp?(owner)
      next false unless owner_match
      next true if rule.visibility.nil?

      rule.visibility == visibility
    end
  end

  def verify_inference_binding!(resolved, harness:, model_id:, thinking_level: nil, active_routes: nil, discovered_models: nil)
    tpl = resolved.template
    if harness && !tpl.allows_harness?(harness)
      raise InvalidBinding, "Harness #{harness} is not allowed in template #{tpl.name}"
    end
    effective_model = blank?(model_id) ? tpl.default_model : model_id
    unless tpl.allows_model?(effective_model)
      raise InvalidBinding, "Model #{effective_model} is not in template #{tpl.name} model set"
    end

    routes_map = build_active_routes_map(active_routes)
    models_list = effective_models(discovered_models)
    return if models_list.empty? && routes_map.empty? && active_routes.nil?

    effective_policy = effective_policy_for(resolved)
    matching_entries = models_list.select { |entry| entry["id"] == effective_model }
    raise InvalidBinding, "Model #{effective_model} is not in catalog models" if !models_list.empty? && matching_entries.empty?

    if !matching_entries.empty?
      accepted = matching_entries.select do |entry|
        next false if harness && entry["harnesses"].is_a?(Array) && !entry["harnesses"].empty? && !entry["harnesses"].include?(harness)
        next false unless tpl.allows_route?(entry["route"])

        route = routes_map[entry["route"]]
        next true if routes_map.empty? && active_routes.nil?
        next false unless route

        route_accepts?(route, policy: effective_policy, harness: harness)
      end
      raise InvalidBinding, "Model #{effective_model} is not allowed for harness #{harness} under policy #{effective_policy}" if accepted.empty?

      if thinking_level
        best = accepted.min_by { |entry| tpl.route_rank(entry["route"]) || route_priority(routes_map[entry["route"]]) }
        supported = model_thinking_levels(best)
        unless thinking_level.is_a?(String) && supported.include?(thinking_level)
          raise InvalidBinding, "Thinking level #{thinking_level} is not supported for model #{effective_model}"
        end
      end
    elsif tpl.model_route
      route = routes_map[tpl.model_route]
      if (!routes_map.empty? || !active_routes.nil?) && (!route || !route_accepts?(route, policy: effective_policy, harness: harness))
        raise InvalidBinding, "Route #{tpl.model_route} does not accept harness #{harness} under policy #{effective_policy}"
      end
    end
  end

  def effective_models(discovered_models)
    return @models if discovered_models.nil?

    exact_catalog = {}
    metadata_by_id = {}
    @models.each do |entry|
      id = entry["id"]
      route = entry["route"]
      exact_catalog[[id, route]] ||= entry
      metadata_by_id[id] ||= entry
    end

    merged = []
    seen = {}

    if discovered_models.is_a?(Array)
      discovered_models.each do |entry|
        next unless entry.is_a?(Hash) && !blank?(entry["id"]) && !blank?(entry["route"])

        key = [entry["id"], entry["route"]]
        next if seen[key]
        seen[key] = true

        exact = exact_catalog[key]
        meta = exact || metadata_by_id[entry["id"]]
        enriched = entry.dup

        if (!enriched["harnesses"].is_a?(Array) || enriched["harnesses"].empty?) &&
            exact && exact["harnesses"].is_a?(Array) && !exact["harnesses"].empty?
          enriched["harnesses"] = exact["harnesses"]
        end
        if (!enriched["thinking_levels"].is_a?(Array) || enriched["thinking_levels"].empty?) &&
            meta && meta["thinking_levels"].is_a?(Array) && !meta["thinking_levels"].empty?
          enriched["thinking_levels"] = meta["thinking_levels"]
        end
        if (!enriched["tags"].is_a?(Array) || enriched["tags"].empty?) &&
            meta && meta["tags"].is_a?(Array) && !meta["tags"].empty?
          enriched["tags"] = meta["tags"]
        end

        merged << enriched
      end
    end

    @models.each do |entry|
      key = [entry["id"], entry["route"]]
      next if seen[key]
      seen[key] = true

      merged << entry
    end

    merged
  end

  def build_active_routes_map(active_routes)
    return @routes if active_routes.nil?

    merged = @routes.dup
    if active_routes.is_a?(Array)
      active_routes.each do |entry|
        next unless entry.is_a?(Hash) && !blank?(entry["name"])
        merged[entry["name"]] = (@routes[entry["name"]] || {}).merge(entry)
      end
    elsif active_routes.is_a?(Hash)
      active_routes.each do |name, entry|
        next unless entry.is_a?(Hash)
        merged[name] = (@routes[name] || {}).merge(entry)
      end
    end
    merged
  end

  def route_accepts?(route, policy:, harness:)
    return false unless route.is_a?(Hash)
    return false if route["status"] == "revoked" || route["active"] == false

    policies = route["inference_policies"]
    if policies.is_a?(Array) && !policies.empty? && !policies.include?(policy)
      return false
    end

    harnesses = route["allowed_harnesses"]
    if harness && harnesses.is_a?(Array) && !harnesses.empty? && !harnesses.include?(harness)
      return false
    end

    true
  end

  def route_priority(route)
    return 100 unless route.is_a?(Hash) && route["priority"].is_a?(Integer)

    route["priority"]
  end

  def model_thinking_levels(entry)
    levels = entry.is_a?(Hash) ? entry["thinking_levels"] : nil
    if levels.is_a?(Array) && !levels.empty? && levels.all? { |item| item.is_a?(String) && !item.strip.empty? }
      levels
    else
      DEFAULT_THINKING_LEVELS
    end
  end

  def resolve_default_thinking_level(tpl, supported_levels)
    if tpl.default_thinking_level && supported_levels.include?(tpl.default_thinking_level)
      tpl.default_thinking_level
    elsif supported_levels.include?(DEFAULT_THINKING_LEVEL)
      DEFAULT_THINKING_LEVEL
    else
      supported_levels.first
    end
  end

  def effective_harnesses(entry, route)
    model_harnesses = entry["harnesses"].is_a?(Array) && !entry["harnesses"].empty? ? entry["harnesses"] : nil
    route_harnesses = route.is_a?(Hash) && route["allowed_harnesses"].is_a?(Array) && !route["allowed_harnesses"].empty? ? route["allowed_harnesses"] : nil

    if model_harnesses && route_harnesses
      model_harnesses & route_harnesses
    elsif model_harnesses
      model_harnesses
    elsif route_harnesses
      route_harnesses
    else
      SUPPORTED_HARNESSES
    end
  end

  def valid_revision_string?(value)
    value.is_a?(String) && REVISION_PATTERN.match?(value) && !value.include?("..")
  end

  def git_repository?(dir)
    _out, _err, status = Open3.capture3("git", "-C", dir, "rev-parse", "--git-dir")
    status.success?
  rescue Errno::ENOENT
    false
  end

  def resolve_git_commit!(rev)
    out, _err, status = Open3.capture3("git", "-C", @path, "rev-parse", "--verify", "--quiet", "#{rev}^{commit}")
    raise UnknownRevision, "Unknown catalog revision: #{rev}" unless status.success?

    sha = out.strip
    raise UnknownRevision, "Invalid commit SHA for revision: #{rev}" unless /\A[0-9a-f]{40}\z/.match?(sha)

    sha.freeze
  end

  def commit_exists?(rev)
    _out, _err, status = Open3.capture3("git", "-C", @path, "rev-parse", "--verify", "--quiet", "#{rev}^{commit}")
    status.success?
  end

  def read_catalog_file(relpath, required: true)
    if @git
      out, _err, status = Open3.capture3("git", "-C", @path, "show", "#{@resolved_revision}:#{relpath}")
      return out if status.success?
      raise InvalidCatalog, "Missing required catalog file: #{relpath}" if required

      nil
    else
      full = File.join(@path, relpath)
      return File.read(full) if File.file?(full)
      raise InvalidCatalog, "Missing required catalog file: #{relpath}" if required

      nil
    end
  end

  def list_template_files
    if @git
      out, _err, status = Open3.capture3("git", "-C", @path, "ls-tree", "--name-only", @resolved_revision, "templates/")
      raise InvalidCatalog, "Missing templates/ directory in catalog" unless status.success?

      out.lines.map(&:strip).select { |entry| entry.end_with?(".yml") }.sort
    else
      dir = File.join(@path, "templates")
      raise InvalidCatalog, "Missing templates/ directory in catalog" unless File.directory?(dir)

      Dir.children(dir).select { |entry| entry.end_with?(".yml") && File.file?(File.join(dir, entry)) }
        .map { |entry| "templates/#{entry}" }.sort
    end
  end

  def parse_yaml(content, source:)
    data = YAML.safe_load(content, permitted_classes: [], permitted_symbols: [], aliases: false)
    raise InvalidCatalog, "#{source} must parse as a YAML mapping" unless data.is_a?(Hash)

    data
  rescue Psych::Exception => error
    raise InvalidCatalog, "Invalid YAML in #{source}: #{error.message}"
  end

  def load_optional_routes
    content = read_catalog_file("routes.yml", required: false)
    return {}.freeze unless content

    data = parse_yaml(content, source: "routes.yml")
    data.transform_values { |val| val.is_a?(Hash) ? val.freeze : raise(InvalidCatalog, "Invalid route entry in routes.yml") }.freeze
  end

  def load_optional_models
    content = read_catalog_file("models.yml", required: false)
    return [].freeze unless content

    data = parse_yaml(content, source: "models.yml")
    list = data["models"]
    raise InvalidCatalog, "models.yml must define a models array" unless list.is_a?(Array)

    list.each do |entry|
      raise InvalidCatalog, "Invalid model entry in models.yml" unless entry.is_a?(Hash) && !blank?(entry["id"])
    end
    list.freeze
  end

  def load_optional_rules
    files = list_rule_files
    return [].freeze if files.empty?

    files.map do |relpath|
      source = read_confined_catalog_file(relpath)
      name = File.basename(relpath, ".star")
      {"name" => name.freeze, "source" => source.freeze}.freeze
    end.freeze
  end

  def list_rule_files
    if @git
      out, _err, status = Open3.capture3("git", "-C", @path, "ls-tree", "--name-only", @resolved_revision, "rules/")
      return [] unless status.success?

      out.lines.map(&:strip).select { |entry| entry.end_with?(".star") }.sort
    else
      dir = File.join(@path, "rules")
      return [] unless File.directory?(dir)

      Dir.children(dir).select { |entry| entry.end_with?(".star") && File.file?(File.join(dir, entry)) }
        .map { |entry| "rules/#{entry}" }.sort
    end
  end

  def load_templates
    files = list_template_files
    raise InvalidCatalog, "Catalog must define at least one template" if files.empty?

    result = {}
    files.each do |relpath|
      data = load_composed_yaml(relpath, allow_extends: true)
      raise InvalidCatalog, "#{relpath} must parse as a YAML mapping" unless data.is_a?(Hash)

      tpl = build_template(data, source: relpath)
      raise InvalidCatalog, "Duplicate template name: #{tpl.name}" if result.key?(tpl.name)

      @raw_templates[tpl.name] = data
      result[tpl.name] = tpl
    end
    result.freeze
  end

  def load_composed_yaml(relpath, stack: [], allow_extends: false)
    canonical_rel = normalize_catalog_relpath(relpath)
    if stack.include?(canonical_rel)
      raise IncludeCycleError, "Include cycle detected: #{(stack + [canonical_rel]).join(" -> ")}"
    end

    content = read_confined_catalog_file(canonical_rel)
    parsed = parse_yaml_any(content, source: canonical_rel)
    resolve_yaml_composition(parsed, current_relpath: canonical_rel, stack: stack + [canonical_rel], allow_extends: allow_extends)
  end

  def parse_yaml_any(content, source:)
    YAML.safe_load(content, permitted_classes: [], permitted_symbols: [], aliases: false)
  rescue Psych::Exception => error
    raise InvalidCatalog, "Invalid YAML in #{source}: #{error.message}"
  end

  def resolve_yaml_composition(value, current_relpath:, stack:, allow_extends:)
    case value
    when Hash
      map = value.dup
      base_map = nil

      if allow_extends && map.key?("extends")
        ext_paths = extract_composition_paths(map.delete("extends"), directive: "extends", source: current_relpath)
        acc = {}
        ext_paths.each do |ref|
          target_rel = resolve_relative_catalog_path(current_relpath, ref)
          parent = load_composed_yaml(target_rel, stack: stack, allow_extends: true)
          raise InvalidCatalog, "extends target #{ref.inspect} in #{current_relpath} must be a YAML mapping" unless parent.is_a?(Hash)
          acc = deep_merge_hashes(acc, parent)
        end
        base_map = acc
      end

      if map.key?("$include")
        inc_paths = extract_composition_paths(map.delete("$include"), directive: "$include", source: current_relpath)
        has_siblings = !map.empty? || !base_map.nil?
        if inc_paths.length == 1 && !has_siblings
          target_rel = resolve_relative_catalog_path(current_relpath, inc_paths.first)
          return load_composed_yaml(target_rel, stack: stack, allow_extends: false)
        end

        inc_acc = {}
        inc_paths.each do |ref|
          target_rel = resolve_relative_catalog_path(current_relpath, ref)
          included = load_composed_yaml(target_rel, stack: stack, allow_extends: false)
          unless included.is_a?(Hash)
            raise InvalidCatalog, "$include target #{ref.inspect} in #{current_relpath} must be a YAML mapping when merged with sibling keys"
          end
          inc_acc = deep_merge_hashes(inc_acc, included)
        end
        base_map = base_map ? deep_merge_hashes(base_map, inc_acc) : inc_acc
      end

      resolved_map = {}
      map.each do |k, v|
        resolved_map[k] = resolve_yaml_composition(v, current_relpath: current_relpath, stack: stack, allow_extends: false)
      end

      base_map ? deep_merge_hashes(base_map, resolved_map) : resolved_map
    when Array
      value.map { |item| resolve_yaml_composition(item, current_relpath: current_relpath, stack: stack, allow_extends: false) }
    else
      value
    end
  end

  def extract_composition_paths(raw, directive:, source:)
    if raw.is_a?(String) && !raw.strip.empty?
      [raw.strip]
    elsif raw.is_a?(Array) && !raw.empty? && raw.all? { |item| item.is_a?(String) && !item.strip.empty? }
      raw.map(&:strip)
    else
      raise InvalidCatalog, "#{directive} in #{source} must be a relative path string or non-empty array of paths"
    end
  end

  def resolve_relative_catalog_path(current_relpath, raw_ref)
    if raw_ref.include?("\0") || raw_ref.start_with?("/", "\\")
      raise InvalidCatalog, "Include/extends path must be relative inside catalog root: #{raw_ref.inspect}"
    end

    current_dir = File.dirname(current_relpath)
    candidate = current_dir == "." ? raw_ref : File.join(current_dir, raw_ref)
    cleaned = clean_confined_relpath!(candidate, raw_ref: raw_ref)

    return cleaned if catalog_file_exists?(cleaned)

    if !raw_ref.start_with?(".")
      from_root = clean_confined_relpath!(raw_ref, raw_ref: raw_ref)
      return from_root if catalog_file_exists?(from_root)
    end

    raise InvalidCatalog, "Included catalog file not found: #{raw_ref.inspect}"
  end

  def normalize_catalog_relpath(relpath)
    clean_confined_relpath!(relpath, raw_ref: relpath)
  end

  def clean_confined_relpath!(relpath, raw_ref:)
    if relpath.include?("\0") || relpath.start_with?("/", "\\")
      raise InvalidCatalog, "Catalog path escapes catalog root: #{raw_ref.inspect}"
    end

    cleaned = Pathname.new(relpath).cleanpath.to_s
    if cleaned == "." || cleaned == ".." || cleaned.start_with?("../", "/")
      raise InvalidCatalog, "Catalog path escapes catalog root: #{raw_ref.inspect}"
    end
    cleaned
  end

  def catalog_file_exists?(relpath)
    if @git
      out, _err, status = Open3.capture3("git", "-C", @path, "ls-tree", @resolved_revision, "--", relpath)
      return false unless status.success? && !out.strip.empty?
      mode = out.strip.split(/\s+/, 2).first
      raise InvalidCatalog, "Symlink not permitted in catalog include/extends: #{relpath}" if mode == "120000"
      true
    else
      full = File.join(@path, relpath)
      return false unless File.exist?(full) || File.symlink?(full)
      real = File.realpath(full)
      unless real.start_with?("#{@canonical_root}/")
        raise InvalidCatalog, "Catalog path escapes catalog root: #{relpath}"
      end
      File.file?(real)
    end
  rescue Errno::ENOENT
    false
  end

  def read_confined_catalog_file(relpath)
    if @git
      out, _err, status = Open3.capture3("git", "-C", @path, "ls-tree", @resolved_revision, "--", relpath)
      raise InvalidCatalog, "Missing required catalog file: #{relpath}" unless status.success? && !out.strip.empty?
      mode = out.strip.split(/\s+/, 2).first
      raise InvalidCatalog, "Symlink not permitted in catalog: #{relpath}" if mode == "120000"
      read_catalog_file(relpath, required: true)
    else
      full = File.join(@path, relpath)
      real = File.realpath(full)
      unless real.start_with?("#{@canonical_root}/")
        raise InvalidCatalog, "Catalog path escapes catalog root: #{relpath}"
      end
      raise InvalidCatalog, "Missing required catalog file: #{relpath}" unless File.file?(real)
      File.read(real)
    end
  rescue Errno::ENOENT
    raise InvalidCatalog, "Missing required catalog file: #{relpath}"
  end

  def deep_merge_hashes(base, overlay)
    result = base.dup
    overlay.each do |k, v|
      result[k] = if result[k].is_a?(Hash) && v.is_a?(Hash)
        deep_merge_hashes(result[k], v)
      else
        v
      end
    end
    result
  end

  def build_template(data, source:)
    name = data["name"]
    raise InvalidCatalog, "Template in #{source} missing required name" if blank?(name)

    scope = data.fetch("scope", "reusable")
    raise InvalidCatalog, "Template #{name} has invalid scope: #{scope}" unless ALLOWED_SCOPES.include?(scope)

    inference = data["inference"]
    if !inference.nil? && !inference.is_a?(Hash)
      raise InvalidCatalog, "Template #{name} inference must be a mapping"
    end
    if inference.nil? && data["grants"].is_a?(Hash) && data["grants"]["inference"].is_a?(Hash)
      inference = data["grants"]["inference"]
    end
    inference ||= {}

    raw_harnesses = data["harnesses"]
    harnesses = if !raw_harnesses.nil?
      unless raw_harnesses.is_a?(Array) && !raw_harnesses.empty? && raw_harnesses.all? { |item| item.is_a?(String) && !item.strip.empty? }
        raise InvalidCatalog, "Template #{name} harnesses must be a non-empty array of harness names"
      end
      invalid_h = raw_harnesses - SUPPORTED_HARNESSES
      unless invalid_h.empty?
        raise InvalidCatalog, "Template #{name} has unsupported harnesses: #{invalid_h.join(", ")}"
      end
      raw_harnesses.uniq
    else
      []
    end
    if !blank?(data["harness"]) && !SUPPORTED_HARNESSES.include?(data["harness"])
      raise InvalidCatalog, "Template #{name} has unsupported harness: #{data["harness"]}"
    end
    default_harness = !blank?(data["harness"]) ? data["harness"] : harnesses.first

    raw_default = inference["default"]
    default_model, default_thinking = if raw_default.is_a?(Hash)
      [raw_default["model"], raw_default["thinking"] || raw_default["thinking_level"]]
    elsif raw_default.is_a?(String)
      [raw_default, nil]
    elsif !raw_default.nil?
      raise InvalidCatalog, "Template #{name} inference.default must be a mapping or model string"
    else
      [nil, nil]
    end

    default_model ||= data["default_model"] || data["model"]
    raise InvalidCatalog, "Template #{name} missing required model/default_model" if blank?(default_model)

    raw_models = if inference.key?("models")
      inference["models"]
    elsif data.key?("model_set")
      data["model_set"]
    else
      data["models"]
    end
    model_set = if raw_models.nil?
      [default_model]
    else
      unless raw_models.is_a?(Array) && !raw_models.empty? && raw_models.all? { |item| item.is_a?(String) && !item.strip.empty? }
        raise InvalidCatalog, "Template #{name} model_set must be a non-empty array of model IDs"
      end
      raw_models.uniq
    end

    unless model_set.any? { |pattern| pattern == default_model || File.fnmatch?(pattern, default_model) }
      raise InvalidCatalog, "Template #{name} default model #{default_model} is not in its model set"
    end

    default_thinking ||= data["default_thinking_level"] || data["thinking_level"]
    if !default_thinking.nil? && blank?(default_thinking)
      raise InvalidCatalog, "Template #{name} default_thinking_level must be a non-blank string"
    end

    raw_routes = inference.key?("routes") ? inference["routes"] : data["model_routes"]
    allowed_routes = if !raw_routes.nil?
      unless raw_routes.is_a?(Array) && !raw_routes.empty? && raw_routes.all? { |item| item.is_a?(String) && !item.strip.empty? }
        raise InvalidCatalog, "Template #{name} inference.routes must be a non-empty array of route names"
      end
      raw_routes.uniq
    else
      []
    end
    default_route = !blank?(data["model_route"]) ? data["model_route"] : allowed_routes.first

    singular_project = (scope == "project-pinned" || data["compartment"].nil?) ? data["project"] : nil
    allowed_projects = normalize_string_list(data["allowed_projects"], singular: singular_project, field: "allowed_projects", source: name)
    allowed_compartments = normalize_string_list(data["allowed_compartments"], singular: data["compartment"], field: "allowed_compartments", source: name)

    if scope == "project-pinned" && allowed_projects.empty?
      raise InvalidCatalog, "Project-pinned template #{name} must declare project or allowed_projects"
    end
    if scope == "compartment-pinned" && allowed_compartments.empty?
      raise InvalidCatalog, "Compartment-pinned template #{name} must declare compartment or allowed_compartments"
    end

    raw_policy = inference["policy"] || data["inference_policy"]
    inference_policy = blank?(raw_policy) ? "unrestricted" : raw_policy

    grants = validate_template_grants(data["grants"], template_name: name)
    token_budget, spend_budget_usd_micros, request_limit = parse_template_budgets(data, inference, template_name: name)

    Template.new(
      name: name.freeze,
      scope: scope.freeze,
      description: data["description"]&.to_s&.freeze,
      inference_policy: inference_policy.freeze,
      harness: default_harness&.to_s&.freeze,
      harnesses: harnesses.map(&:freeze).freeze,
      default_model: default_model.freeze,
      default_thinking_level: default_thinking&.to_s&.freeze,
      model_set: model_set.map(&:freeze).freeze,
      model_route: default_route&.to_s&.freeze,
      allowed_routes: allowed_routes.map(&:freeze).freeze,
      allowed_projects: allowed_projects.freeze,
      allowed_compartments: allowed_compartments.freeze,
      grants: grants.freeze,
      token_budget: token_budget,
      spend_budget_usd_micros: spend_budget_usd_micros,
      request_limit: request_limit,
      skills: (data["skills"].is_a?(Array) ? data["skills"].freeze : [].freeze),
      agents_md: (data["agents_md"].is_a?(String) && !data["agents_md"].strip.empty? ? data["agents_md"].strip.freeze : nil)
    )
  end

  def parse_template_budgets(data, inference, template_name:)
    raw_budgets = inference["budgets"] || data["budgets"] || {}
    raise InvalidCatalog, "Template #{template_name} budgets must be a mapping" unless raw_budgets.is_a?(Hash)

    raw_tokens = raw_budgets["max_tokens"] || raw_budgets["token_budget"] || inference["max_tokens"] || inference["token_budget"]
    token_budget = if !raw_tokens.nil?
      unless raw_tokens.is_a?(Integer) && raw_tokens.between?(1, 1_000_000_000)
        raise InvalidCatalog, "Template #{template_name} token budget must be a positive integer"
      end
      raw_tokens
    end

    raw_micros = raw_budgets["max_cost_usd_micros"] || raw_budgets["spend_budget_usd_micros"] || inference["max_cost_usd_micros"]
    raw_usd = raw_budgets["max_cost_usd"] || raw_budgets["max_spend_usd"] || raw_budgets["spend_budget_usd"] || inference["max_cost_usd"]
    spend_budget = if !raw_micros.nil?
      unless raw_micros.is_a?(Integer) && raw_micros.between?(1, 10_000_000_000)
        raise InvalidCatalog, "Template #{template_name} spend budget micros must be a positive integer"
      end
      raw_micros
    elsif !raw_usd.nil?
      unless raw_usd.is_a?(Numeric) || (raw_usd.is_a?(String) && /\A\d+(?:\.\d+)?\z/.match?(raw_usd.strip))
        raise InvalidCatalog, "Template #{template_name} spend budget USD must be a positive number"
      end
      micros = (BigDecimal(raw_usd.to_s) * 1_000_000).round.to_i
      raise InvalidCatalog, "Template #{template_name} spend budget USD must be > 0" unless micros.between?(1, 10_000_000_000)
      micros
    end

    raw_requests = raw_budgets["max_requests"] || raw_budgets["request_limit"] || inference["max_requests"] || inference["request_limit"]
    request_limit = if !raw_requests.nil?
      unless raw_requests.is_a?(Integer) && raw_requests.between?(1, 1_000_000)
        raise InvalidCatalog, "Template #{template_name} request limit must be a positive integer"
      end
      raw_requests
    end

    [token_budget, spend_budget, request_limit]
  end

  def validate_template_grants(raw_grants, template_name:)
    if raw_grants.nil?
      return {"sandbox" => {"granted" => {"network" => SandboxNetworkPolicy.default}}}
    end
    if raw_grants.is_a?(Array)
      return {"legacy" => raw_grants, "sandbox" => {"granted" => {"network" => SandboxNetworkPolicy.default}}}
    end
    raise InvalidCatalog, "Template #{template_name} grants must be a mapping" unless raw_grants.is_a?(Hash)

    grants = raw_grants.dup

    env_grants = grants["env"]
    if !env_grants.nil?
      raise InvalidCatalog, "Template #{template_name} grants.env must be a mapping" unless env_grants.is_a?(Hash)
      env_grants.each do |var_name, entry|
        raise InvalidCatalog, "Template #{template_name} grants.env.#{var_name} must be a mapping" unless entry.is_a?(Hash)
        if entry.key?("requestable")
          raise InvalidCatalog, "Template #{template_name} grants.env.#{var_name} cannot declare requestable"
        end
      end
    end

    mcp_grants = grants["mcp"]
    if !mcp_grants.nil?
      raise InvalidCatalog, "Template #{template_name} grants.mcp must be a mapping" unless mcp_grants.is_a?(Hash)
      mcp_grants.each do |toolkit, entry|
        raise InvalidCatalog, "Template #{template_name} grants.mcp.#{toolkit} must be a mapping" unless entry.is_a?(Hash)
      end
    end

    if grants.key?("propose_catalog_change")
      value = grants["propose_catalog_change"]
      unless value == true || value == false
        raise InvalidCatalog, "Template #{template_name} grants.propose_catalog_change must be a boolean"
      end
    end

    catalog_grants = grants["catalog"]
    if !catalog_grants.nil?
      raise InvalidCatalog, "Template #{template_name} grants.catalog must be a mapping" unless catalog_grants.is_a?(Hash)
      if catalog_grants.key?("granted") && !catalog_grants["granted"].nil?
        granted_list = catalog_grants["granted"]
        unless granted_list.is_a?(Array) && granted_list.all? { |item| item.is_a?(String) && !item.strip.empty? }
          raise InvalidCatalog, "Template #{template_name} grants.catalog.granted must be an array of non-empty strings"
        end
      end
    end

    dispatcher_grants = grants["dispatcher"]
    if !dispatcher_grants.nil?
      raise InvalidCatalog, "Template #{template_name} grants.dispatcher must be a mapping" unless dispatcher_grants.is_a?(Hash)
      if dispatcher_grants.key?("granted") && !dispatcher_grants["granted"].nil?
        granted_list = dispatcher_grants["granted"]
        unless granted_list.is_a?(Array) && granted_list.all? { |item| item.is_a?(String) && !item.strip.empty? }
          raise InvalidCatalog, "Template #{template_name} grants.dispatcher.granted must be an array of non-empty strings"
        end
      end
    end

    grants["sandbox"] = validate_sandbox_grants(grants["sandbox"], template_name: template_name)
    grants
  end

  def validate_sandbox_grants(raw_sandbox, template_name:)
    if raw_sandbox.nil?
      return {"granted" => {"network" => SandboxNetworkPolicy.default}}
    end
    raise InvalidCatalog, "Template #{template_name} grants.sandbox must be a mapping" unless raw_sandbox.is_a?(Hash)

    sandbox = raw_sandbox.dup

    raw_granted = sandbox["granted"]
    if raw_granted.nil?
      sandbox["granted"] = {"network" => SandboxNetworkPolicy.default}
    else
      raise InvalidCatalog, "Template #{template_name} grants.sandbox.granted must be a mapping" unless raw_granted.is_a?(Hash)
      granted = raw_granted.dup
      granted["network"] = parse_sandbox_network_policy(granted["network"], template_name: template_name, section: "granted")
      sandbox["granted"] = granted
    end

    raw_requestable = sandbox["requestable"]
    if !raw_requestable.nil?
      raise InvalidCatalog, "Template #{template_name} grants.sandbox.requestable must be a mapping" unless raw_requestable.is_a?(Hash)
      requestable = raw_requestable.dup
      if requestable.key?("network")
        requestable["network"] = parse_sandbox_network_policy(requestable["network"], template_name: template_name, section: "requestable")
      end
      sandbox["requestable"] = requestable
    end

    sandbox
  end

  def parse_sandbox_network_policy(raw, template_name:, section:)
    SandboxNetworkPolicy.parse(raw)
  rescue ArgumentError => error
    raise InvalidCatalog, "Template #{template_name} grants.sandbox.#{section}.network is invalid: #{error.message}"
  end

  def load_projects
    data = parse_yaml(read_catalog_file("projects.yml"), source: "projects.yml")
    global_default = data["default_template"]

    projects = {}
    Array(data["projects"]).each do |entry|
      raise InvalidCatalog, "Project entry in projects.yml must be a mapping" unless entry.is_a?(Hash)

      name = entry["name"]
      compartment = entry["compartment"]
      raise InvalidCatalog, "Declared project missing name" if blank?(name)
      raise InvalidCatalog, "Declared project #{name} missing compartment" if blank?(compartment)
      raise InvalidCatalog, "Duplicate declared project: #{name}" if projects.key?(name)

      raw_policy = entry["inference_policy"]
      if name == "scratch" && blank?(raw_policy)
        raise InvalidCatalog, "Declared scratch project must specify an explicit inference_policy"
      end
      inference_policy = blank?(raw_policy) ? "unrestricted" : raw_policy

      default_template = entry["default_template"] || global_default
      raise InvalidCatalog, "Declared project #{name} missing default_template" if blank?(default_template)

      repos = parse_project_repositories(entry["repositories"], project: name)

      projects[name] = DeclaredProject.new(
        name: name.freeze,
        title: (entry["title"] || name).to_s.freeze,
        compartment: compartment.freeze,
        inference_policy: inference_policy.freeze,
        default_template: default_template.freeze,
        snapshot_template: entry["snapshot_template"]&.to_s&.freeze,
        repositories: repos.freeze,
        setup_script: validate_optional_script(entry["setup"], field: "setup", context: "project #{name}"),
        resume_script: validate_optional_script(entry["resume"], field: "resume", context: "project #{name}"),
        git_author: validate_optional_git_author(entry["git_author"], context: "project #{name}"),
        pinned: !!entry["pinned"]
      )
    end

    rules = Array(data["project_rules"]).map do |entry|
      raise InvalidCatalog, "Project rule in projects.yml must be a mapping" unless entry.is_a?(Hash)

      owner = entry["owner"]
      compartment = entry["compartment"]
      raise InvalidCatalog, "Project rule missing owner" if blank?(owner)
      unless owner == "*" || (owner.bytesize <= 39 && GITHUB_OWNER.match?(owner))
        raise InvalidCatalog, "Project rule has invalid owner: #{owner}"
      end
      raise InvalidCatalog, "Project rule for #{owner} missing compartment" if blank?(compartment)

      visibility = entry["visibility"]
      if !visibility.nil? && !ALLOWED_VISIBILITIES.include?(visibility)
        raise InvalidCatalog, "Project rule for #{owner} has invalid visibility: #{visibility}"
      end

      default_template = entry["default_template"] || global_default
      raise InvalidCatalog, "Project rule for #{owner} missing default_template" if blank?(default_template)

      inference_policy = blank?(entry["inference_policy"]) ? "unrestricted" : entry["inference_policy"]

      ProjectRule.new(
        owner: owner.freeze,
        visibility: visibility&.freeze,
        compartment: compartment.freeze,
        inference_policy: inference_policy.freeze,
        default_template: default_template.freeze,
        snapshot_template: entry["snapshot_template"]&.to_s&.freeze,
        git_author: validate_optional_git_author(entry["git_author"], context: "project rule for #{owner}")
      )
    end

    [projects.freeze, rules.freeze]
  end

  def parse_project_repositories(raw, project:)
    return [] if raw.nil?
    raise InvalidCatalog, "Project #{project} repositories must be an array" unless raw.is_a?(Array)

    raw.map do |item|
      url = item.is_a?(Hash) ? item["url"] : item
      self.class.normalize_repository(url)
    end.uniq
  rescue InvalidRepository => error
    raise InvalidCatalog, "Project #{project} has invalid repository: #{error.message}"
  end

  def validate!
    @templates.each_value do |tpl|
      if !@routes.empty?
        routes_to_check = tpl.allowed_routes.empty? ? [tpl.model_route].compact : tpl.allowed_routes
        routes_to_check.each do |route_name|
          route = @routes[route_name]
          unless route
            raise InvalidCatalog, "Template #{tpl.name} references unknown model_route: #{route_name}"
          end
          if !tpl.allowed_routes.empty? && !route_accepts?(route, policy: tpl.inference_policy, harness: nil)
            raise InvalidCatalog, "Template #{tpl.name} route #{route_name} does not accept policy #{tpl.inference_policy}"
          end
        end
      end

      next if @models.empty?

      candidate_harnesses = tpl.harnesses.empty? ? [tpl.harness].compact : tpl.harnesses

      tpl.model_set.each do |pattern|
        candidates = @models.select { |entry| pattern == entry["id"] || File.fnmatch?(pattern, entry["id"]) }
        if candidates.empty?
          raise InvalidCatalog, "Template #{tpl.name} model #{pattern} is not defined in models.yml"
        end

        allowed = candidates.any? do |entry|
          next false unless tpl.allows_route?(entry["route"])
          route = @routes[entry["route"]]
          if candidate_harnesses.empty?
            next true if @routes.empty?
            route && route_accepts?(route, policy: tpl.inference_policy, harness: nil)
          else
            candidate_harnesses.any? do |h|
              next false if entry["harnesses"].is_a?(Array) && !entry["harnesses"].empty? && !entry["harnesses"].include?(h)
              next true if @routes.empty?
              route && route_accepts?(route, policy: tpl.inference_policy, harness: h)
            end
          end
        end

        unless allowed
          raise InvalidCatalog, "Template #{tpl.name} model #{pattern} has no allowed route for harnesses #{candidate_harnesses.join(",")} and policy #{tpl.inference_policy}"
        end
      end

      default_candidates = @models.select { |entry| entry["id"] == tpl.default_model }
      if default_candidates.empty?
        raise InvalidCatalog, "Template #{tpl.name} default model #{tpl.default_model} is not defined in models.yml"
      end
      default_allowed = default_candidates.any? do |entry|
        next false unless tpl.allows_route?(entry["route"])
        route = @routes[entry["route"]]
        if candidate_harnesses.empty?
          next true if @routes.empty?
          route && route_accepts?(route, policy: tpl.inference_policy, harness: nil)
        else
          candidate_harnesses.any? do |h|
            next false if entry["harnesses"].is_a?(Array) && !entry["harnesses"].empty? && !entry["harnesses"].include?(h)
            next true if @routes.empty?
            route && route_accepts?(route, policy: tpl.inference_policy, harness: h)
          end
        end
      end
      unless default_allowed
        raise InvalidCatalog, "Template #{tpl.name} default model #{tpl.default_model} has no allowed route for harnesses #{candidate_harnesses.join(",")} and policy #{tpl.inference_policy}"
      end
    end

    @projects.each_value do |proj|
      validate_template_ref!(proj.default_template, project: proj.name, compartment: proj.compartment, context: "project #{proj.name}")
      if proj.snapshot_template
        validate_template_ref!(proj.snapshot_template, project: proj.name, compartment: proj.compartment, context: "project #{proj.name} snapshot_template")
      end
    end

    @project_rules.each do |rule|
      tpl = @templates[rule.default_template]
      raise InvalidCatalog, "Project rule for #{rule.owner} references unknown template: #{rule.default_template}" unless tpl
      if !tpl.allowed_projects.empty?
        raise InvalidCatalog, "Project rule for #{rule.owner} cannot use project-pinned template #{tpl.name}"
      end
      if !tpl.allowed_compartments.empty? && !tpl.allowed_compartments.include?(rule.compartment)
        raise InvalidCatalog, "Project rule for #{rule.owner} template #{tpl.name} is not allowed in compartment #{rule.compartment}"
      end
    end

    @templates.each_key do |tpl_name|
      check_template!(tpl_name, routes: @routes)
    end
  end

  def validate_template_ref!(template_name, project:, compartment:, context:)
    tpl = @templates[template_name]
    raise InvalidCatalog, "#{context} references unknown template: #{template_name}" unless tpl
    unless tpl.allowed_for?(project: project, compartment: compartment)
      raise InvalidCatalog, "#{context} template #{template_name} is not allowed in compartment #{compartment}"
    end
  end

  def normalize_string_list(list, singular:, field:, source:)
    values = []
    if !list.nil?
      raise InvalidCatalog, "Template #{source} #{field} must be an array" unless list.is_a?(Array)
      list.each do |item|
        raise InvalidCatalog, "Template #{source} #{field} entries must be non-blank strings" if blank?(item)
        values << item.freeze
      end
    end
    if !singular.nil?
      raise InvalidCatalog, "Template #{source} singular #{field} must be a non-blank string" if blank?(singular)
      values << singular.freeze
    end
    values.uniq
  end

  def validate_optional_git_author(raw, context:)
    return nil if raw.nil?

    parsed = self.class.parse_git_identity(raw)
    return nil unless parsed

    "#{parsed["name"]} <#{parsed["email"]}>".freeze
  rescue InvalidCatalog => error
    raise InvalidCatalog, "#{context} has invalid git_author: #{error.message}"
  end

  def validate_optional_script(raw, field:, context:)
    return nil if raw.nil?

    unless raw.is_a?(String)
      raise InvalidCatalog, "#{context} #{field} must be a string"
    end
    unless raw.valid_encoding? && (raw.encoding == Encoding::UTF_8 || raw.ascii_only?)
      raise InvalidCatalog, "#{context} #{field} must be valid UTF-8"
    end
    if raw.strip.empty?
      raise InvalidCatalog, "#{context} #{field} must be a non-empty string"
    end
    if raw.bytesize > MAX_SCRIPT_BYTES
      raise InvalidCatalog, "#{context} #{field} exceeds maximum size of #{MAX_SCRIPT_BYTES} bytes"
    end
    if raw.include?("\0")
      raise InvalidCatalog, "#{context} #{field} must not contain NUL bytes"
    end

    raw.encode(Encoding::UTF_8).freeze
  end

  def blank?(value)
    !value.is_a?(String) || value.strip.empty?
  end
end
