require_relative "ap_catalog_client"

class TemplateCatalog
  ALLOWED_SCOPES = %w[reusable project-pinned compartment-pinned].freeze
  ALLOWED_VISIBILITIES = %w[public private].freeze
  SUPPORTED_HARNESSES = %w[pi claude codex agy].freeze
  DEFAULT_THINKING_LEVELS = %w[low medium high xhigh].freeze
  DEFAULT_THINKING_LEVEL = "medium".freeze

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
    :allowed_routes, :allowed_projects, :allowed_compartments, :grants, :lifecycle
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
  end

  ResolvedProject = Data.define(
    :name, :title, :compartment, :inference_policy, :default_template,
    :snapshot_template, :repositories, :setup_script, :resume_script, :git_author,
    :source, :template, :policy_revision
  )

  attr_reader :path, :revision, :resolved_revision, :projects, :project_rules, :templates, :routes, :models, :rules, :raw_templates, :project_slugs, :template_sources

  def self.load(path, revision:)
    new(path, revision: revision)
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

  def initialize(path, revision:)
    raise InvalidCatalog, "Catalog path is required" unless path.is_a?(String) && !path.strip.empty?
    raise UnknownRevision, "Invalid catalog revision: #{revision.inspect}" unless revision.is_a?(String) && !revision.strip.empty?

    @snapshot = self.class.unwrap!(ApCatalogClient.call(
      "load",
      {"path" => path, "revision" => revision, "enforce_starlark_rules" => false, "validate_scripts" => false}
    ))
    @path = @snapshot["path"].freeze
    @revision = @snapshot["revision"].freeze
    @resolved_revision = @snapshot["resolved_revision"].freeze
    @git = !!@snapshot["git"]
    @projects = @snapshot["projects"].transform_values { |h| build_declared_project(h) }.freeze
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
        "apply_starlark_filters" => true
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

  def verify_binding!(project:, compartment:, repository:, template: nil, harness: nil, model_id: nil, thinking_level: nil, visibility: nil, active_routes: nil, discovered_models: nil)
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
        "enforce_starlark_rules" => false
      }
    ))
    build_resolved_project(raw)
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
      pinned: !!h["pinned"]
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
      "token_budget" => nil,
      "spend_budget_usd_micros" => nil,
      "request_limit" => nil,
      "skills" => [],
      "agents_md" => nil,
      "lifecycle" => tpl.lifecycle
    }
  end
end
