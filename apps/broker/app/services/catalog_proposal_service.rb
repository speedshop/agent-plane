require "fileutils"
require "json"
require "open3"
require "securerandom"
require "shellwords"
require "tempfile"
require "tmpdir"
require "yaml"

class CatalogProposalService
  class Error < StandardError; end
  class Forbidden < Error; end
  class InvalidProposal < Error; end

  class PolicyViolation < InvalidProposal
    attr_reader :rule, :template, :field

    def initialize(message, rule:, template:, field: nil)
      super(message)
      @rule = rule
      @template = template
      @field = field
    end
  end

  class NotFound < Error; end
  class Conflict < Error; end

  PROJECT_ALLOWED_KEYS = %w[setup resume git_author].freeze
  NEW_PROJECT_ALLOWED_KEYS = %w[
    name title compartment inference_policy repositories
    default_template snapshot_template git_author setup resume pinned
  ].freeze
  PROJECT_NAME_FORMAT = /\A[a-zA-Z0-9][a-zA-Z0-9._\/-]{0,127}\z/
  TEMPLATE_FORBIDDEN_KEYS = %w[name].freeze
  SANDBOX_ALLOWED_KEYS = %w[network cpu memory max_concurrent features].freeze
  TEMPLATE_NAME_FORMAT = /\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\z/
  MEMORY_FORMAT = /\A[1-9]\d*(?:MiB|GiB|MB|GB|M|G)?\z/
  MAX_SCRIPT_BYTES = 65_536
  MAX_CHANGES_BYTES = 65_536
  MAX_REASON_BYTES = 4_096

  def self.propose!(session_id:, compartment:, project:, template:, target_kind:, changes:, reason:, settings:)
    new(settings).propose!(
      session_id: session_id,
      compartment: compartment,
      project: project,
      template: template,
      target_kind: target_kind,
      changes: changes,
      reason: reason
    )
  end

  def self.approve!(proposal_id:, settings:)
    new(settings).approve!(proposal_id: proposal_id)
  end

  def self.reject!(proposal_id:, settings:)
    new(settings).reject!(proposal_id: proposal_id)
  end

  def initialize(settings)
    @settings = settings
  end

  def propose!(session_id:, compartment:, project:, template:, target_kind:, changes:, reason:)
    catalog = require_catalog!
    validate_string!(session_id, field: "session_id", max_bytes: 128)
    validate_string!(compartment, field: "compartment", max_bytes: 256)
    validate_string!(project, field: "project", max_bytes: 256)
    validate_string!(template, field: "template", max_bytes: 128)
    validate_string!(reason, field: "reason", max_bytes: MAX_REASON_BYTES)

    unless CatalogProposal::TARGET_KINDS.include?(target_kind)
      raise InvalidProposal, "target_kind must be 'project', 'template', or 'new_project'"
    end
    unless changes.is_a?(Hash) && !changes.empty?
      raise InvalidProposal, "changes must be a non-empty mapping"
    end

    tpl = catalog.templates[template]
    raise Forbidden, "Unknown template: #{template}" unless tpl
    unless tpl.allowed_for?(project: project, compartment: compartment)
      raise Forbidden, "Template #{template} is not allowed for project #{project} in compartment #{compartment}"
    end
    if target_kind == "new_project"
      unless tpl.propose_new_project_granted?
        raise Forbidden, "Template #{template} does not grant propose_new_project"
      end
    else
      unless tpl.propose_catalog_change_granted?
        raise Forbidden, "Template #{template} does not grant propose_catalog_change"
      end
    end

    target_path = validate_scoped_changes!(
      catalog: catalog,
      compartment: compartment,
      project: project,
      template: template,
      target_kind: target_kind,
      changes: changes
    )

    before_content, after_content = dry_run_apply_and_validate!(
      target_kind: target_kind,
      target_path: target_path,
      project: project,
      template: template,
      changes: changes
    )

    diff_preview = build_unified_diff(target_path, before_content, after_content)

    CatalogProposal.create!(
      proposal_id: "prop_#{SecureRandom.hex(12)}",
      session_id: session_id,
      compartment: compartment,
      project: project,
      template: template,
      target_kind: target_kind,
      target_path: target_path,
      changes_json: JSON.generate(changes),
      diff_preview: diff_preview,
      reason: reason.strip,
      status: "pending",
      snapshot_rebuild_queued: false
    )
  end

  def approve!(proposal_id:)
    require_catalog!
    proposal = CatalogProposal.find_by(proposal_id: proposal_id)
    raise NotFound, "Unknown proposal: #{proposal_id}" unless proposal
    raise Conflict, "Proposal #{proposal_id} is already #{proposal.status}" unless proposal.pending?

    changes = proposal.changes
    git_remote = ENV["BROKER_CATALOG_GIT_REMOTE"].to_s.strip

    commit_sha = if !git_remote.empty?
      apply_and_push_remote!(proposal, changes, git_remote)
    else
      _before, after_content = dry_run_apply_and_validate!(
        target_kind: proposal.target_kind,
        target_path: proposal.target_path,
        project: proposal.project,
        template: proposal.template,
        changes: changes
      )

      target_full_path = safe_catalog_file_path!(proposal.target_path)
      atomic_write(target_full_path, after_content)

      sha = commit_catalog_change_if_git!(proposal)
      @settings.reload_catalog!
      sha
    end

    rebuild_queued = %w[project new_project].include?(proposal.target_kind) &&
      changes.key?("setup") && !changes["setup"].to_s.strip.empty?
    proposal.update!(
      status: "applied",
      commit_sha: commit_sha,
      snapshot_rebuild_queued: rebuild_queued,
      decided_at: Time.current
    )
    proposal
  end

  def reject!(proposal_id:)
    proposal = CatalogProposal.find_by(proposal_id: proposal_id)
    raise NotFound, "Unknown proposal: #{proposal_id}" unless proposal
    raise Conflict, "Proposal #{proposal_id} is already #{proposal.status}" unless proposal.pending?

    proposal.update!(
      status: "rejected",
      decided_at: Time.current
    )
    proposal
  end

  private

  def require_catalog!
    catalog = @settings&.catalog
    unless @settings&.catalog_path && catalog
      raise InvalidProposal, "Catalog path is not configured"
    end
    catalog
  end

  def validate_string!(value, field:, max_bytes:)
    unless value.is_a?(String) && value.valid_encoding? && !value.include?("\0") && !value.strip.empty? && value.bytesize <= max_bytes
      raise InvalidProposal, "#{field} must be a valid non-empty UTF-8 string (<= #{max_bytes} bytes)"
    end
  end

  def validate_scoped_changes!(catalog:, compartment:, project:, template:, target_kind:, changes:)
    case target_kind
    when "project"
      extra = changes.keys - PROJECT_ALLOWED_KEYS
      unless extra.empty?
        raise InvalidProposal, "Project proposals may only modify #{PROJECT_ALLOWED_KEYS.join(", ")} (got: #{extra.join(", ")})"
      end

      declared = catalog.projects[project]
      raise Forbidden, "Project #{project} is not a declared project in catalog" unless declared
      unless declared.compartment == compartment
        raise Forbidden, "Project #{project} does not belong to compartment #{compartment}"
      end

      changes.each do |key, value|
        unless value.is_a?(String) && value.valid_encoding? && !value.include?("\0") && value.bytesize <= MAX_SCRIPT_BYTES
          raise InvalidProposal, "Project #{key} must be a valid UTF-8 string (<= #{MAX_SCRIPT_BYTES} bytes, no NUL)"
        end
        if key == "git_author"
          begin
            TemplateCatalog.parse_git_identity(value)
          rescue TemplateCatalog::InvalidCatalog => e
            raise InvalidProposal, e.message
          end
        end
      end

      slug = catalog.project_slugs[project]
      slug ? "projects/#{slug}/project.yml" : "projects.yml"
    when "new_project"
      extra = changes.keys - NEW_PROJECT_ALLOWED_KEYS
      unless extra.empty?
        raise InvalidProposal, "New project proposals may only include #{NEW_PROJECT_ALLOWED_KEYS.join(", ")} (got: #{extra.join(", ")})"
      end

      if JSON.generate(changes).bytesize > MAX_CHANGES_BYTES
        raise InvalidProposal, "New project changes exceed maximum size (#{MAX_CHANGES_BYTES} bytes)"
      end
      validate_json_values!(changes)

      new_name = changes["name"]
      unless new_name.is_a?(String) && PROJECT_NAME_FORMAT.match?(new_name) && !new_name.include?("..")
        raise InvalidProposal, "New project name must be a valid project slug or owner/repo"
      end
      if catalog.projects.key?(new_name)
        raise InvalidProposal, "Project #{new_name} is already declared in projects.yml"
      end

      target_compartment = changes["compartment"].presence || compartment
      validate_string!(target_compartment, field: "compartment", max_bytes: 256)

      target_tpl_name = changes["default_template"]
      if target_tpl_name.present?
        target_tpl = catalog.templates[target_tpl_name]
        raise InvalidProposal, "Unknown default_template: #{target_tpl_name}" unless target_tpl
        unless target_tpl.allowed_for?(project: new_name, compartment: target_compartment)
          raise Forbidden, "Template #{target_tpl_name} is not allowed for project #{new_name} in compartment #{target_compartment}"
        end
      end

      if changes.key?("git_author") && !changes["git_author"].nil?
        begin
          TemplateCatalog.parse_git_identity(changes["git_author"])
        rescue TemplateCatalog::InvalidCatalog => e
          raise InvalidProposal, e.message
        end
      end

      %w[setup resume].each do |script_key|
        next unless changes.key?(script_key) && !changes[script_key].nil?

        val = changes[script_key]
        unless val.is_a?(String) && val.valid_encoding? && !val.include?("\0") && val.bytesize <= MAX_SCRIPT_BYTES
          raise InvalidProposal, "New project #{script_key} must be a valid UTF-8 string (<= #{MAX_SCRIPT_BYTES} bytes, no NUL)"
        end
      end

      if File.file?(File.join(File.expand_path(@settings.catalog_path), "projects.yml"))
        "projects.yml"
      else
        slug = new_name.tr("/", "-").gsub(/[^a-zA-Z0-9._-]/, "-")
        "projects/#{slug}/project.yml"
      end
    when "template"
      unless TEMPLATE_NAME_FORMAT.match?(template)
        raise InvalidProposal, "Invalid template name: #{template}"
      end

      forbidden = changes.keys & TEMPLATE_FORBIDDEN_KEYS
      unless forbidden.empty?
        raise InvalidProposal, "Template proposals cannot modify #{forbidden.join(", ")}"
      end

      if JSON.generate(changes).bytesize > MAX_CHANGES_BYTES
        raise InvalidProposal, "Template changes exceed maximum size (#{MAX_CHANGES_BYTES} bytes)"
      end
      validate_json_values!(changes)

      if changes.key?("sandbox")
        sandbox_changes = changes["sandbox"]
        unless sandbox_changes.is_a?(Hash) && !sandbox_changes.empty?
          raise InvalidProposal, "Template sandbox changes must be a non-empty mapping"
        end

        extra_sandbox = sandbox_changes.keys - SANDBOX_ALLOWED_KEYS
        unless extra_sandbox.empty?
          raise InvalidProposal, "Template sandbox proposals may only modify #{SANDBOX_ALLOWED_KEYS.join(", ")} (got: #{extra_sandbox.join(", ")})"
        end

        validate_sandbox_values!(sandbox_changes)
      end

      source_info = catalog.template_sources[template]
      target_path = source_info ? source_info[:path] : "templates/#{template}.yml"
      full_path = safe_catalog_file_path!(target_path)
      unless File.file?(full_path)
        raise InvalidProposal, "Template file not found: #{target_path}"
      end

      target_path
    else
      raise InvalidProposal, "Unsupported target_kind: #{target_kind}"
    end
  end

  def validate_sandbox_values!(sandbox_changes)
    if sandbox_changes.key?("cpu")
      cpu = sandbox_changes["cpu"]
      unless cpu.is_a?(Integer) && cpu >= 1
        raise InvalidProposal, "sandbox.cpu must be a positive integer"
      end
    end

    if sandbox_changes.key?("max_concurrent")
      mc = sandbox_changes["max_concurrent"]
      unless mc.is_a?(Integer) && mc >= 1
        raise InvalidProposal, "sandbox.max_concurrent must be a positive integer"
      end
    end

    if sandbox_changes.key?("memory")
      mem = sandbox_changes["memory"]
      valid_mem = (mem.is_a?(Integer) && mem >= 1) ||
        (mem.is_a?(String) && mem.valid_encoding? && MEMORY_FORMAT.match?(mem))
      unless valid_mem
        raise InvalidProposal, "sandbox.memory must be a positive integer or size string (e.g. 4GiB, 512MiB)"
      end
    end

    if sandbox_changes.key?("features")
      features = sandbox_changes["features"]
      valid_features = features.is_a?(Array) && features.all? { |item| item.is_a?(String) && item.valid_encoding? && !item.include?("\0") && !item.strip.empty? }
      unless valid_features
        raise InvalidProposal, "sandbox.features must be an array of non-empty strings"
      end
    end

    if sandbox_changes.key?("network")
      begin
        SandboxNetworkPolicy.parse(sandbox_changes["network"])
      rescue ArgumentError => e
        raise InvalidProposal, "sandbox.network is invalid: #{e.message}"
      end
    end
  end

  def dry_run_apply_and_validate!(target_kind:, target_path:, project:, template:, changes:, source_dir: nil)
    source_dir = File.expand_path(source_dir || @settings.catalog_path)
    Dir.mktmpdir("ap-catalog-proposal-") do |tmp_dir|
      copy_catalog_without_git(source_dir, tmp_dir)

      tmp_target = File.join(tmp_dir, target_path)
      if target_kind == "new_project" && target_path.start_with?("projects/") && !File.file?(tmp_target)
        before_content = ""
        parsed = {}
      else
        raise InvalidProposal, "Target file not found in catalog: #{target_path}" unless File.file?(tmp_target)

        before_content = File.read(tmp_target)
        parsed = YAML.safe_load(before_content, permitted_classes: [], permitted_symbols: [], aliases: false)
        raise InvalidProposal, "#{target_path} must be a YAML mapping" unless parsed.is_a?(Hash)
      end

      case target_kind
      when "project"
        if target_path == "projects.yml"
          projects = parsed["projects"]
          raise InvalidProposal, "projects.yml missing projects list" unless projects.is_a?(Array)

          entry = projects.find { |item| item.is_a?(Hash) && item["name"] == project }
          raise Forbidden, "Project #{project} not found in projects.yml" unless entry

          changes.each do |key, value|
            entry[key] = value
          end
        else
          changes.each do |key, value|
            parsed[key] = value
          end
        end
      when "new_project"
        if target_path == "projects.yml"
          parsed["projects"] = [] unless parsed["projects"].is_a?(Array)
          new_name = changes["name"]
          if parsed["projects"].any? { |item| item.is_a?(Hash) && item["name"] == new_name }
            raise InvalidProposal, "Project #{new_name} is already declared in projects.yml"
          end
          new_entry = deep_dup(changes).compact
          parsed["projects"] << new_entry
        else
          FileUtils.mkdir_p(File.dirname(tmp_target))
          parsed = deep_dup(changes).compact
        end
      when "template"
        inline_project_tpl = target_path.start_with?("projects/") && target_path.end_with?("/project.yml", "/project.yaml")
        target_map = if inline_project_tpl
          raise InvalidProposal, "#{target_path} does not define an inline template" unless parsed["template"].is_a?(Hash)
          parsed["template"]
        else
          unless parsed["name"] == template
            raise Forbidden, "Template file #{target_path} does not match template #{template}"
          end
          parsed
        end

        changes.each do |key, value|
          next if TEMPLATE_FORBIDDEN_KEYS.include?(key)

          if key == "sandbox" && value.is_a?(Hash)
            target_map["grants"] = {} unless target_map["grants"].is_a?(Hash)
            target_map["grants"]["sandbox"] = {} unless target_map["grants"]["sandbox"].is_a?(Hash)
            target_map["grants"]["sandbox"]["granted"] = {} unless target_map["grants"]["sandbox"]["granted"].is_a?(Hash)

            value.each do |sk, sv|
              target_map["grants"]["sandbox"]["granted"][sk] = deep_dup(sv)
            end
          elsif value.nil?
            target_map.delete(key)
          elsif value.is_a?(Hash) && target_map[key].is_a?(Hash)
            deep_merge_patch!(target_map[key], value)
          else
            target_map[key] = deep_dup(value)
          end
        end
      end

      after_content = YAML.dump(parsed)
      File.write(tmp_target, after_content)

      begin
        TemplateCatalog.load(tmp_dir, revision: "dry-run")
      rescue TemplateCatalog::PolicyViolation => e
        raise PolicyViolation.new(e.message, rule: e.rule, template: e.template, field: e.field)
      rescue TemplateCatalog::Error => e
        raise InvalidProposal, "Resulting catalog is invalid: #{e.message}"
      end

      [before_content, after_content]
    end
  rescue Psych::Exception => e
    raise InvalidProposal, "Invalid YAML in #{target_path}: #{e.message}"
  end

  def validate_json_values!(obj)
    case obj
    when Hash
      obj.each do |k, v|
        unless k.is_a?(String) && k.valid_encoding? && !k.include?("\0") && !k.strip.empty?
          raise InvalidProposal, "Change keys must be non-empty UTF-8 strings"
        end
        validate_json_values!(v)
      end
    when Array
      obj.each { |v| validate_json_values!(v) }
    when String
      unless obj.valid_encoding? && !obj.include?("\0")
        raise InvalidProposal, "Change string values must be valid UTF-8 without NUL bytes"
      end
    when Integer, Float, TrueClass, FalseClass, NilClass
      true
    else
      raise InvalidProposal, "Unsupported value type in changes"
    end
  end

  def deep_merge_patch!(target, patch)
    patch.each do |k, v|
      if v.nil?
        target.delete(k)
      elsif v.is_a?(Hash) && target[k].is_a?(Hash)
        deep_merge_patch!(target[k], v)
      else
        target[k] = deep_dup(v)
      end
    end
  end

  def apply_and_push_remote!(proposal, changes, git_remote)
    git_branch = ENV["BROKER_CATALOG_GIT_BRANCH"].to_s.strip
    git_branch = "main" if git_branch.empty?
    work_dir = ENV["BROKER_CATALOG_WORK_DIR"].to_s.strip
    work_dir = File.join(Dir.tmpdir, "ap-broker-catalog-repo") if work_dir.empty?

    sync_remote_work_dir!(work_dir, git_remote, git_branch)

    _before, after_content = dry_run_apply_and_validate!(
      target_kind: proposal.target_kind,
      target_path: proposal.target_path,
      project: proposal.project,
      template: proposal.template,
      changes: changes,
      source_dir: work_dir
    )

    work_target = safe_path_under!(work_dir, proposal.target_path)
    atomic_write(work_target, after_content)

    commit_sha = commit_catalog_change_if_git!(proposal, catalog_dir: work_dir)
    run_git!(work_dir, "push", "origin", "HEAD:refs/heads/#{git_branch}")

    local_target = safe_catalog_file_path!(proposal.target_path)
    if File.writable?(File.dirname(local_target)) && (!File.exist?(local_target) || File.writable?(local_target))
      atomic_write(local_target, after_content)
      @settings.reload_catalog!
    end

    commit_sha
  end

  def sync_remote_work_dir!(work_dir, git_remote, git_branch)
    if File.directory?(File.join(work_dir, ".git"))
      run_git!(work_dir, "remote", "set-url", "origin", git_remote)
      run_git!(work_dir, "fetch", "--prune", "origin", git_branch)
      run_git!(work_dir, "checkout", "-B", git_branch, "origin/#{git_branch}")
      run_git!(work_dir, "reset", "--hard", "origin/#{git_branch}")
    else
      FileUtils.mkdir_p(File.dirname(work_dir))
      run_git_env!("git", "clone", "--branch", git_branch, git_remote, work_dir)
    end
  end

  def safe_path_under!(root_dir, target_path)
    root = File.expand_path(root_dir)
    full = File.expand_path(File.join(root, target_path))
    unless full.start_with?("#{root}/")
      raise InvalidProposal, "Invalid target path: #{target_path}"
    end
    full
  end

  def copy_catalog_without_git(source_dir, dest_dir)
    Dir.children(source_dir).each do |entry|
      next if entry == ".git"

      FileUtils.cp_r(File.join(source_dir, entry), File.join(dest_dir, entry))
    end
  end

  def safe_catalog_file_path!(target_path)
    root = File.expand_path(@settings.catalog_path)
    full = File.expand_path(File.join(root, target_path))
    unless full.start_with?("#{root}/")
      raise InvalidProposal, "Invalid target path: #{target_path}"
    end
    full
  end

  def atomic_write(path, content)
    dir = File.dirname(path)
    FileUtils.mkdir_p(dir)
    tmp = Tempfile.new([".catalog-proposal-", ".tmp"], dir)
    begin
      tmp.write(content)
      tmp.flush
      tmp.fsync
      tmp.close
      File.rename(tmp.path, path)
    ensure
      tmp.close unless tmp.closed?
      File.delete(tmp.path) if File.exist?(tmp.path)
    end
  end

  def commit_catalog_change_if_git!(proposal, catalog_dir: nil)
    catalog_dir = File.expand_path(catalog_dir || @settings.catalog_path)
    return nil unless File.exist?(File.join(catalog_dir, ".git"))

    run_git!(catalog_dir, "add", "--", proposal.target_path)

    _out, _err, diff_status = Open3.capture3("git", "-C", catalog_dir, "diff", "--cached", "--quiet")
    if diff_status.exitstatus == 1
      summary = proposal.reason.lines.first.to_s.strip
      summary = summary[0, 100] if summary.length > 100
      message = "Catalog proposal #{proposal.proposal_id}: #{summary}"

      git_args = []
      name_out, _err, name_status = Open3.capture3("git", "-C", catalog_dir, "config", "user.name")
      email_out, _err, email_status = Open3.capture3("git", "-C", catalog_dir, "config", "user.email")
      if !name_status.success? || name_out.strip.empty?
        git_args.push("-c", "user.name=agent-plane")
      end
      if !email_status.success? || email_out.strip.empty?
        git_args.push("-c", "user.email=agent-plane@localhost")
      end

      run_git!(catalog_dir, *git_args, "commit", "-m", message)
    end

    run_git!(catalog_dir, "rev-parse", "HEAD").strip
  end

  def git_env
    env = {"GIT_TERMINAL_PROMPT" => "0"}
    ssh_key = ENV["BROKER_CATALOG_GIT_SSH_KEY_FILE"].to_s.strip
    unless ssh_key.empty?
      known_hosts = ENV["BROKER_CATALOG_GIT_KNOWN_HOSTS_FILE"].to_s.strip
      known_hosts = File.join(Dir.tmpdir, "broker-catalog-known-hosts") if known_hosts.empty?
      env["GIT_SSH_COMMAND"] = [
        "ssh",
        "-i", Shellwords.escape(ssh_key),
        "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "UserKnownHostsFile=#{Shellwords.escape(known_hosts)}"
      ].join(" ")
    end
    env
  end

  def run_git_env!(*args)
    out, err, status = Open3.capture3(git_env, *args)
    raise Error, "#{args.first(2).join(" ")} failed: #{err.strip}" unless status.success?
    out
  end

  def run_git!(dir, *args)
    out, err, status = Open3.capture3(git_env, "git", "-C", dir, *args)
    raise Error, "git #{args.first} failed: #{err.strip}" unless status.success?
    out
  end

  def build_unified_diff(target_path, before_content, after_content)
    return "--- a/#{target_path}\n+++ b/#{target_path}\n(no changes)\n" if before_content == after_content

    Tempfile.create(["before-", ".yml"]) do |before_file|
      Tempfile.create(["after-", ".yml"]) do |after_file|
        before_file.write(before_content)
        before_file.flush
        after_file.write(after_content)
        after_file.flush

        out, _err, status = Open3.capture3(
          "diff", "-u",
          "--label", "a/#{target_path}",
          "--label", "b/#{target_path}",
          before_file.path,
          after_file.path
        )
        return out if [0, 1].include?(status.exitstatus) && !out.empty?
      end
    end

    "--- a/#{target_path}\n+++ b/#{target_path}\n#{after_content}"
  rescue Errno::ENOENT
    "--- a/#{target_path}\n+++ b/#{target_path}\n#{after_content}"
  end

  def deep_dup(obj)
    case obj
    when Hash
      obj.transform_values { |v| deep_dup(v) }
    when Array
      obj.map { |v| deep_dup(v) }
    else
      obj
    end
  end
end
