require_relative "ap_catalog_client"
require_relative "plane_tools"
require_relative "repository_visibility"

class TemplateCatalog
  ALLOWED_SCOPES = %w[reusable project-pinned compartment-pinned].freeze
  ALLOWED_VISIBILITIES = %w[public private].freeze
  DEFAULT_THINKING_LEVELS = %w[low medium high xhigh].freeze
  DEFAULT_THINKING_LEVEL = "medium".freeze
  MAX_SCRIPT_BYTES = 65_536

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
    :snapshot_template, :repositories, :setup_script, :resume_script, :git_author, :pinned, :files
  )

  ProjectRule = Data.define(
    :owner, :visibility, :compartment, :inference_policy, :default_template, :snapshot_template, :git_author
  )

  module SandboxProfile
    def sandbox_network_policy
      grants.dig("sandbox", "granted", "network") || (defined?(SandboxNetworkPolicy) ? SandboxNetworkPolicy.default : nil)
    end

    def sandbox_cpus
      raw = grants.dig("sandbox", "granted", "cpu")
      return raw if raw.is_a?(Integer) && raw >= 1

      nil
    end

    def sandbox_memory_mib
      value = SandboxGrant.memory_mib(grants.dig("sandbox", "granted", "memory"))
      value if value&.positive?
    end
  end

  Template = Data.define(
    :name, :scope, :description, :inference_policy, :harness, :harnesses,
    :default_model, :default_thinking_level, :model_set, :model_route,
    :allowed_routes, :allowed_projects, :allowed_compartments, :grants,
    :token_budget, :spend_budget_usd_micros, :request_limit, :skills, :agents_md, :files, :lifecycle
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

    include SandboxProfile

    def propose_catalog_change_granted? = PlaneTools.new(grants).propose_catalog_change_granted?
    def propose_new_project_granted? = PlaneTools.new(grants).propose_new_project_granted?
    def check_connection_coverage_granted? = PlaneTools.new(grants).check_connection_coverage_granted?
    def catalog_mcp_tools = PlaneTools.new(grants).catalog_mcp_tools
    def dispatcher_mcp_tools = PlaneTools.new(grants).dispatcher_mcp_tools
  end

  ResolvedProject = Data.define(
    :name, :title, :compartment, :inference_policy, :default_template,
    :snapshot_template, :repositories, :setup_script, :resume_script, :git_author,
    :files, :source, :template, :policy_revision
  )

  attr_reader :path, :revision, :resolved_revision, :projects, :project_rules, :templates, :routes, :models, :rules, :raw_templates, :project_slugs, :template_sources

  def self.supported_harnesses
    @supported_harnesses ||= ApCatalogClient.harnesses.map { |d| d.fetch("harness") }.freeze
  end

  def self.const_missing(name)
    return const_set(:SUPPORTED_HARNESSES, supported_harnesses) if name == :SUPPORTED_HARNESSES

    super
  end

  def self.load(path, revision:, enforce_starlark_rules: true, validate_scripts: true, apply_starlark_filters: false)
    new(
      path,
      revision: revision,
      enforce_starlark_rules: enforce_starlark_rules,
      validate_scripts: validate_scripts,
      apply_starlark_filters: apply_starlark_filters
    )
  end

  def self.parse_git_identity(raw)
    return nil if raw.nil?
    raise InvalidCatalog, "Git identity must be a string" unless raw.is_a?(String)
    raise InvalidCatalog, "Git identity must be valid UTF-8" unless raw.valid_encoding? && (raw.encoding == Encoding::UTF_8 || raw.ascii_only?)

    result = unwrap!(ApCatalogClient.call("parse_git_identity", {"raw" => raw.encode(Encoding::UTF_8)}))
    result&.freeze
  end

  def self.normalize_repository(raw)
    raise InvalidRepository, "Repository is required" unless raw.is_a?(String)

    unwrap!(ApCatalogClient.call("normalize_repository", {"raw" => raw}))
  end

  def initialize(path, revision:, enforce_starlark_rules: true, validate_scripts: true, apply_starlark_filters: false)
    raise InvalidCatalog, "Catalog path is required" unless path.is_a?(String) && !path.strip.empty?
    raise UnknownRevision, "Invalid catalog revision: #{revision.inspect}" unless revision.is_a?(String) && !revision.strip.empty?

    @enforce_starlark_rules = !!enforce_starlark_rules
    @apply_starlark_filters = !!apply_starlark_filters
    @snapshot = self.class.unwrap!(ApCatalogClient.call(
      "load",
      {
        "path" => path,
        "revision" => revision,
        "enforce_starlark_rules" => @enforce_starlark_rules,
        "validate_scripts" => !!validate_scripts
      }
    ))
    @path = @snapshot["path"].freeze
    @revision = @snapshot["revision"].freeze
    @resolved_revision = @snapshot["resolved_revision"].freeze
    @git = !!@snapshot["git"]
    @projects = @snapshot["projects"].transform_values { |h| build_declared_project(h) }.freeze
    @repository_visibility = RepositoryVisibility.new
    @project_rules = @snapshot["project_rules"].map { |h| build_project_rule(h) }.freeze
    @templates = @snapshot["templates"].transform_values { |h| build_template_struct(h) }.freeze
    @routes = @snapshot["routes"].freeze
    @models = @snapshot["models"].freeze
    @rules = @snapshot["rules"].freeze
    @raw_templates = @snapshot["raw_templates"].freeze
    @project_slugs = (@snapshot["project_slugs"] || {}).transform_values(&:freeze).freeze
    @template_sources = (@snapshot["template_sources"] || {}).transform_values { |v| {path: v["path"].freeze, inline: !!v["inline"]}.freeze }.freeze
  end

  def git?
    @git
  end

  def context_paths(project:, template:, entry:)
    paths = [File.join("templates", template.name, entry)]
    slug = project_slugs[project]
    paths << File.join("projects", slug, entry) if slug
    paths
  end

  def effective_setup_scripts
    projects.transform_values do |project|
      [project.default_template, project.snapshot_template || project.default_template].map do |name|
        project.setup_script || @snapshot.dig("templates", name, "setup_script")
      end
    end.reject { |_, scripts| scripts.all?(&:nil?) }
  end

  def setup_changed_projects(previous)
    before = previous&.effective_setup_scripts || {}
    after = effective_setup_scripts
    (before.keys | after.keys).select { |name| before[name] != after[name] }.sort
  end

  def accepted_revisions
    [@revision, @resolved_revision].uniq.freeze
  end

  def current_revision?(candidate)
    candidate.is_a?(String) && accepted_revisions.include?(candidate)
  end

  def superseded_revision?(candidate)
    return false unless @git && candidate.is_a?(String)

    res = self.class.unwrap!(ApCatalogClient.call(
      "check_revision",
      {"path" => @path, "git" => @git, "accepted_revisions" => accepted_revisions, "candidate" => candidate}
    ))
    !!res["superseded"]
  end

  def resolve_project(repository: nil, project: nil, visibility: nil, template: nil)
    visibility ||= visibility_for_rule(repository, project)
    raw = self.class.unwrap!(ApCatalogClient.call(
      "resolve_project",
      {
        "snapshot" => @snapshot,
        "repository" => repository,
        "project" => project,
        "visibility" => visibility,
        "template" => template
      }
    ))
    build_resolved_project(raw)
  end

  def effective_inference_policy(project_policy:, template_policy:)
    proj = (project_policy.is_a?(String) && !project_policy.strip.empty?) ? project_policy : "unrestricted"
    tpl = (template_policy.is_a?(String) && !template_policy.strip.empty?) ? template_policy : "unrestricted"
    (proj == "unrestricted") ? tpl : proj
  end

  def effective_policy_for(resolved)
    effective_inference_policy(
      project_policy: resolved.inference_policy,
      template_policy: resolved.template.inference_policy
    )
  end

  def preview_models(template_name:, resolved: nil, harness: nil, active_routes: nil, discovered_models: nil, models_dev: nil, explain: false)
    entries = build_models_dev_entries(models_dev, active_routes: active_routes, discovered_models: discovered_models)
    self.class.unwrap!(ApCatalogClient.call(
      "preview_models",
      {
        "snapshot" => @snapshot,
        "template_name" => template_name,
        "resolved" => resolved ? serialize_resolved(resolved) : nil,
        "harness" => harness,
        "active_routes" => active_routes,
        "discovered_models" => discovered_models,
        "models_dev_entries" => entries,
        "explain" => !!explain,
        "apply_starlark_filters" => true
      }
    ))
  end

  def discover_models(resolved:, harness: nil, active_routes: nil, discovered_models: nil, models_dev: nil, explain: false)
    entries = build_models_dev_entries(models_dev, active_routes: active_routes, discovered_models: discovered_models)
    self.class.unwrap!(ApCatalogClient.call(
      "discover_models",
      {
        "snapshot" => @snapshot,
        "resolved" => serialize_resolved(resolved),
        "harness" => harness,
        "active_routes" => active_routes,
        "discovered_models" => discovered_models,
        "models_dev_entries" => entries,
        "explain" => !!explain,
        "apply_starlark_filters" => @apply_starlark_filters
      }
    ))
  end

  def validate_model_selection(resolved:, harness:, model_id: nil, thinking_level: nil, active_routes: nil, discovered_models: nil, models_dev: nil)
    entries = build_models_dev_entries(models_dev, active_routes: active_routes, discovered_models: discovered_models)
    self.class.unwrap!(ApCatalogClient.call(
      "validate_model_selection",
      {
        "snapshot" => @snapshot,
        "resolved" => serialize_resolved(resolved),
        "harness" => harness,
        "model_id" => model_id,
        "thinking_level" => thinking_level,
        "active_routes" => active_routes,
        "discovered_models" => discovered_models,
        "models_dev_entries" => entries
      }
    ))
  end

  def verify_binding!(project:, compartment:, repository:, template: nil, harness: nil, model_id: nil, thinking_level: nil, active_routes: nil, discovered_models: nil)
    visibility = visibility_for_rule(repository, project, error: InvalidBinding)
    raw = self.class.unwrap!(ApCatalogClient.call(
      "verify_binding",
      {
        "snapshot" => @snapshot,
        "project" => project,
        "compartment" => compartment,
        "repository" => repository,
        "template" => template,
        "harness" => harness,
        "model_id" => model_id,
        "thinking_level" => thinking_level,
        "visibility" => visibility,
        "active_routes" => active_routes,
        "discovered_models" => discovered_models,
        "enforce_starlark_rules" => @enforce_starlark_rules
      }
    ))
    build_resolved_project(raw)
  end

  def check_template!(template_name, routes: nil)
    self.class.unwrap!(ApCatalogClient.call(
      "check_template",
      {"snapshot" => @snapshot, "template_name" => template_name, "routes" => routes}
    ))
    true
  end

  def self.unwrap!(resp)
    return resp["result"] if resp["ok"]

    err = resp["error"] || {}
    msg = err["message"].to_s
    case err["kind"]
    when "unknown_revision" then raise UnknownRevision, msg
    when "superseded_revision" then raise SupersededRevision, msg
    when "include_cycle" then raise IncludeCycleError, msg
    when "policy_violation"
      raise PolicyViolation.new(msg, rule: err["rule"], template: err["template"], field: err["field"])
    when "invalid_repository" then raise InvalidRepository, msg
    when "unmatched_repository" then raise UnmatchedRepository, msg
    when "unknown_project" then raise UnknownProject, msg
    when "template_not_allowed" then raise TemplateNotAllowed, msg
    when "invalid_binding" then raise InvalidBinding, msg
    when "invalid_model_selection"
      raise InvalidModelSelection.new(msg, code: err["code"] || "invalid_model_selection")
    else
      raise InvalidCatalog, msg
    end
  end

  private

  def visibility_for_rule(repository, project, error: UnmatchedRepository)
    return if project_rules.none?(&:visibility) || projects.key?(project) || repository == "scratch"

    raw = repository.to_s.strip.empty? ? project : repository
    return unless raw.is_a?(String) && raw.include?("/")

    slug = self.class.normalize_repository(raw)
    return if projects.key?(slug) || projects.values.any? { |p| p.repositories.include?(slug) }

    owner = slug.split("/", 2).first
    rule = project_rules.find { |r| r.owner == "*" || r.owner.casecmp?(owner) }
    return unless rule&.visibility

    @repository_visibility.lookup(slug) || raise(error, "Cannot verify repository visibility for #{slug}")
  rescue InvalidRepository
    nil
  end

  def build_models_dev_entries(models_dev, active_routes:, discovered_models:)
    return nil unless models_dev

    routes_by_name = @routes.dup
    if active_routes.is_a?(Hash)
      active_routes.each do |name, entry|
        next unless entry.is_a?(Hash)
        routes_by_name[name] = (routes_by_name[name] || {}).merge(entry)
      end
    elsif active_routes.is_a?(Array)
      active_routes.each do |r|
        next unless r.is_a?(Hash) && r["name"]
        routes_by_name[r["name"]] = (routes_by_name[r["name"]] || {}).merge(r)
      end
    end

    out = {}
    (Array(discovered_models) + @models).each do |entry|
      next unless entry.is_a?(Hash) && entry["id"]
      route = routes_by_name[entry["route"]]
      provider = route&.dig("provider") || route&.dig("inference_provider")
      key = "#{provider}:#{entry["id"]}"
      next if out.key?(key)

      meta = models_dev.lookup(provider: provider, model_id: entry["id"])
      out[key] = meta if meta.is_a?(Hash)
    end
    out
  end

  def build_declared_project(h)
    DeclaredProject.new(
      name: h["name"].freeze,
      title: h["title"].freeze,
      compartment: h["compartment"].freeze,
      inference_policy: h["inference_policy"].freeze,
      default_template: h["default_template"].freeze,
      snapshot_template: h["snapshot_template"]&.freeze,
      repositories: h["repositories"].map(&:freeze).freeze,
      setup_script: h["setup_script"]&.freeze,
      resume_script: h["resume_script"]&.freeze,
      git_author: h["git_author"]&.freeze,
      pinned: !!h["pinned"],
      files: (h["files"] || {}).freeze
    )
  end

  def build_project_rule(h)
    ProjectRule.new(
      owner: h["owner"].freeze,
      visibility: h["visibility"]&.freeze,
      compartment: h["compartment"].freeze,
      inference_policy: h["inference_policy"].freeze,
      default_template: h["default_template"].freeze,
      snapshot_template: h["snapshot_template"]&.freeze,
      git_author: h["git_author"]&.freeze
    )
  end

  def build_template_struct(h)
    Template.new(
      name: h["name"].freeze,
      scope: h["scope"].freeze,
      description: h["description"]&.freeze,
      inference_policy: h["inference_policy"].freeze,
      harness: h["harness"]&.freeze,
      harnesses: h["harnesses"].map(&:freeze).freeze,
      default_model: h["default_model"].freeze,
      default_thinking_level: h["default_thinking_level"]&.freeze,
      model_set: h["model_set"].map(&:freeze).freeze,
      model_route: h["model_route"]&.freeze,
      allowed_routes: h["allowed_routes"].map(&:freeze).freeze,
      allowed_projects: h["allowed_projects"].map(&:freeze).freeze,
      allowed_compartments: h["allowed_compartments"].map(&:freeze).freeze,
      grants: h["grants"].freeze,
      token_budget: h["token_budget"],
      spend_budget_usd_micros: h["spend_budget_usd_micros"],
      request_limit: h["request_limit"],
      skills: (h["skills"] || []).freeze,
      agents_md: h["agents_md"]&.freeze,
      files: (h["files"] || {}).freeze,
      lifecycle: (h["lifecycle"] || {}).freeze
    )
  end

  def build_resolved_project(h)
    ResolvedProject.new(
      name: h["name"]&.freeze,
      title: h["title"]&.freeze,
      compartment: h["compartment"]&.freeze,
      inference_policy: h["inference_policy"].freeze,
      default_template: h["default_template"].freeze,
      snapshot_template: h["snapshot_template"]&.freeze,
      repositories: h["repositories"].map(&:freeze).freeze,
      setup_script: h["setup_script"]&.freeze,
      resume_script: h["resume_script"]&.freeze,
      git_author: h["git_author"]&.freeze,
      files: (h["files"] || {}).freeze,
      source: h["source"].freeze,
      template: build_template_struct(h["template"]),
      policy_revision: h["policy_revision"].freeze
    )
  end

  def serialize_resolved(resolved)
    {
      "name" => resolved.name,
      "title" => resolved.title,
      "compartment" => resolved.compartment,
      "inference_policy" => resolved.inference_policy,
      "default_template" => resolved.default_template,
      "snapshot_template" => resolved.snapshot_template,
      "repositories" => resolved.repositories,
      "setup_script" => resolved.setup_script,
      "resume_script" => resolved.resume_script,
      "git_author" => resolved.git_author,
      "files" => resolved.files,
      "source" => resolved.source,
      "template" => @snapshot["templates"][resolved.template.name] || serialize_template(resolved.template),
      "policy_revision" => resolved.policy_revision
    }
  end

  def serialize_template(tpl)
    {
      "name" => tpl.name,
      "scope" => tpl.scope,
      "description" => tpl.description,
      "inference_policy" => tpl.inference_policy,
      "harness" => tpl.harness,
      "harnesses" => tpl.harnesses,
      "default_model" => tpl.default_model,
      "default_thinking_level" => tpl.default_thinking_level,
      "model_set" => tpl.model_set,
      "model_route" => tpl.model_route,
      "allowed_routes" => tpl.allowed_routes,
      "allowed_projects" => tpl.allowed_projects,
      "allowed_compartments" => tpl.allowed_compartments,
      "grants" => tpl.grants,
      "token_budget" => tpl.token_budget,
      "spend_budget_usd_micros" => tpl.spend_budget_usd_micros,
      "request_limit" => tpl.request_limit,
      "skills" => tpl.skills,
      "agents_md" => tpl.agents_md,
      "files" => tpl.files,
      "lifecycle" => tpl.lifecycle
    }
  end
end
