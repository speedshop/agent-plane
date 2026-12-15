require "yaml"

class CredentialPlanner
  class TemplateNotFound < StandardError; end

  PERMISSION_RANK = {
    "none" => 0,
    "read" => 1,
    "write" => 2,
    "admin" => 3
  }.freeze

  def self.plan(template_name:, settings: nil, template_data: nil)
    new(settings: settings).plan(template_name: template_name, template_data: template_data)
  end

  def initialize(settings: nil)
    @settings = settings
  end

  def plan(template_name:, template_data: nil)
    doc = template_data || load_template_yaml(template_name)
    raise TemplateNotFound, "template '#{template_name}' not found" unless doc.is_a?(Hash)

    resolved_name = doc["name"].presence || template_name.to_s
    providers = {}
    mcp = {}

    grants = doc["grants"]
    if grants.is_a?(Hash)
      extract_env_grants(grants["env"], providers) if grants["env"].is_a?(Hash)
      extract_mcp_grants(grants["mcp"], mcp) if grants["mcp"].is_a?(Hash)
      extract_database_grants(grants["database"], providers) if grants["database"].is_a?(Hash)
      extract_git_grants(grants["git"], providers) if grants["git"].is_a?(Hash)
    elsif grants.is_a?(Array)
      extract_list_grants(grants, providers, mcp, include_mcp: true)
    end

    if doc["sandbox_grants"].is_a?(Array)
      extract_list_grants(doc["sandbox_grants"], providers, mcp, include_mcp: false)
    end

    # Sort keys deterministically
    sorted_providers = providers.keys.sort.each_with_object({}) do |k, acc|
      block = providers[k]
      cleaned = {}
      cleaned["connections"] = block["connections"].uniq.sort unless block["connections"].blank?
      cleaned["repositories"] = block["repositories"].uniq.sort unless block["repositories"].blank?
      cleaned["branches"] = block["branches"].uniq.sort unless block["branches"].blank?
      cleaned["permissions"] = block["permissions"].sort.to_h unless block["permissions"].blank?
      cleaned["scopes"] = block["scopes"].uniq.sort unless block["scopes"].blank?
      %w[engine database role ttl_seconds].each do |field|
        cleaned[field] = block[field] if block.key?(field) && !block[field].nil?
      end
      acc[k] = cleaned
    end

    sorted_mcp = mcp.keys.sort.each_with_object({}) do |k, acc|
      acc[k] = mcp[k]
    end

    {
      "template" => resolved_name,
      "providers" => sorted_providers,
      "mcp" => sorted_mcp
    }
  end

  private

  def load_template_yaml(template_name)
    return nil unless @settings&.catalog_path

    safe_name = template_name.to_s.strip
    return nil if safe_name.empty? || safe_name.include?("/") || safe_name.include?("..")

    base = File.join(@settings.catalog_path, "templates")
    %w[yml yaml].each do |ext|
      path = File.join(base, "#{safe_name}.#{ext}")
      next unless File.file?(path)

      parsed = YAML.safe_load_file(path, permitted_classes: [], permitted_symbols: [], aliases: false)
      return parsed if parsed.is_a?(Hash)
    end

    nil
  end

  def extract_env_grants(env_map, providers)
    env_map.each do |env_var, entry|
      next unless entry.is_a?(Hash)

      provider = infer_provider(env_var.to_s, entry)
      block = (providers[provider] ||= default_provider_block)
      block["connections"] << entry["connection"] if entry["connection"].is_a?(String) && !entry["connection"].empty?

      if entry["repositories"].is_a?(Array)
        entry["repositories"].each { |r| block["repositories"] << r if r.is_a?(String) && !r.empty? }
      end
      if entry["branches"].is_a?(Array)
        entry["branches"].each { |b| block["branches"] << b if b.is_a?(String) && !b.empty? }
      end
      if entry["permissions"].is_a?(Hash)
        entry["permissions"].each do |perm, level|
          merge_permission!(block["permissions"], perm.to_s, level.to_s)
        end
      end
      if entry["scopes"].is_a?(Array)
        entry["scopes"].each { |s| block["scopes"] << s if s.is_a?(String) && !s.empty? }
      end
    end
  end

  def extract_git_grants(git_map, providers)
    block = (providers["github"] ||= default_provider_block)
    scope = git_map["granted"].is_a?(Hash) ? git_map["granted"] : git_map
    if scope["repositories"].is_a?(Array)
      scope["repositories"].each { |r| block["repositories"] << r if r.is_a?(String) && !r.empty? }
    end
    if scope["branches"].is_a?(Array)
      scope["branches"].each { |b| block["branches"] << b if b.is_a?(String) && !b.empty? }
    end
    if scope["permissions"].is_a?(Hash)
      scope["permissions"].each { |k, v| merge_permission!(block["permissions"], k.to_s, v.to_s) }
    end
  end

  def extract_database_grants(db_map, providers)
    scope = db_map["granted"].is_a?(Hash) ? db_map["granted"] : db_map
    provider = scope["engine"].presence || "database"
    block = (providers[provider] ||= default_provider_block)
    %w[engine database role ttl_seconds].each do |field|
      block[field] = scope[field] if scope.key?(field)
    end
  end

  def extract_mcp_grants(mcp_map, mcp)
    mcp_map.each do |toolkit, entry|
      next if toolkit == "sandbox"
      next unless entry.is_a?(Hash)

      scaffold = {}
      scaffold["connection"] = entry["connection"] if entry["connection"].is_a?(String) && !entry["connection"].empty?
      scaffold["granted"] = Array(entry["granted"]).select { |s| s.is_a?(String) && !s.empty? }
      requestable = Array(entry["requestable"]).select { |s| s.is_a?(String) && !s.empty? }
      scaffold["requestable"] = requestable unless requestable.empty?
      mcp[toolkit.to_s] = scaffold
    end
  end

  def extract_list_grants(list, providers, mcp, include_mcp:)
    list.each do |entry|
      next unless entry.is_a?(Hash)

      cap = entry["capability"].to_s
      next if cap.empty?

      if %w[github git].include?(cap)
        block = (providers["github"] ||= default_provider_block)
        block["connections"] << entry["connection"] if entry["connection"].is_a?(String) && !entry["connection"].empty?
        Array(entry["resources"]).each do |res|
          block["repositories"] << res if res.is_a?(String) && !res.empty? && res != "*"
        end
        Array(entry["actions"]).each do |action|
          case action.to_s
          when "read", "fetch" then merge_permission!(block["permissions"], "contents", "read")
          when "write", "push", "push_branch" then merge_permission!(block["permissions"], "contents", "write")
          when "open_pr", "pr", "pull_requests" then merge_permission!(block["permissions"], "pull_requests", "write")
          when "comment", "issues" then merge_permission!(block["permissions"], "issues", "write")
          end
        end
      elsif include_mcp
        scaffold = (mcp[cap] ||= {"granted" => []})
        scaffold["connection"] ||= entry["connection"] if entry["connection"].is_a?(String) && !entry["connection"].empty?
        Array(entry["actions"]).each do |action|
          scaffold["granted"] << action if action.is_a?(String) && !action.empty? && !scaffold["granted"].include?(action)
        end
      end
    end
  end

  def infer_provider(env_var, entry)
    return entry["provider"] if entry["provider"].is_a?(String) && !entry["provider"].empty?
    return "github" if %w[GH_TOKEN GITHUB_TOKEN].include?(env_var) || entry["repositories"].is_a?(Array)

    conn = entry["connection"].to_s.downcase
    return "github" if conn.include?("github")
    return "sentry" if conn.include?("sentry") || env_var.include?("SENTRY")
    return "datadog" if conn.include?("datadog") || env_var.include?("DD_") || env_var.include?("DATADOG")
    return "jmap" if conn.include?("jmap") || env_var.include?("JMAP")

    env_var.downcase
  end

  def default_provider_block
    {"connections" => [], "repositories" => [], "branches" => [], "permissions" => {}, "scopes" => []}
  end

  def merge_permission!(map, key, level)
    existing = map[key]
    if existing.nil?
      map[key] = level
      return
    end
    if PERMISSION_RANK.fetch(level, 0) > PERMISSION_RANK.fetch(existing, 0)
      map[key] = level
    end
  end
end
