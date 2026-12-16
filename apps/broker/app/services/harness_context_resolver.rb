require "base64"
require "digest"
require "fileutils"
require "json"
require "net/http"
require "open3"

class HarnessContextResolver
  SKILL_SLUG_RE = /\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\z/
  MAX_SKILLS_BYTES = 200 * 1024
  MAX_AGENTS_MD_BYTES = 48 * 1024
  GIT_REFRESH_TTL_SECONDS = 900
  REPO_AGENTS_TTL_SECONDS = 600

  @mutex = Mutex.new
  @git_refreshed_at = {}
  @repo_agents_cache = {}

  class << self
    def resolve(settings:, template:, compartment:, repository:)
      catalog = settings&.catalog
      skills = resolve_skills(catalog: catalog, template: template)
      agents_md = resolve_agents_md(
        catalog: catalog,
        template: template,
        compartment: compartment,
        repository: repository
      )
      {agents_md: agents_md, skills: skills}
    rescue => e
      Rails.logger.warn("harness_context_resolver failed: #{e.class}: #{e.message}")
      {agents_md: nil, skills: {}}
    end

    private

    def network_fetch_enabled?
      return false if ENV["BROKER_SKILLS_FETCH"] == "0"

      Rails.env.production? || ENV["BROKER_SKILLS_FETCH"] == "1"
    end

    def skills_cache_dir
      ENV["BROKER_SKILLS_CACHE_DIR"].presence || "/var/lib/broker/skill-sources"
    end

    def resolve_skills(catalog:, template:)
      return {} unless template && catalog

      entries = template.respond_to?(:skills) ? Array(template.skills) : []
      result = {}
      total_bytes = 0

      # Also pick up local template-bundled or project-bundled skills
      local_dirs = [File.join(catalog.path.to_s, "templates", template.name.to_s, "skills")]
      if catalog.respond_to?(:project_slugs)
        Array(template.allowed_projects).each do |proj_name|
          slug = catalog.project_slugs[proj_name]
          local_dirs << File.join(catalog.path.to_s, "projects", slug, "skills") if slug
        end
      end
      local_dirs << File.join(catalog.path.to_s, "projects", template.name.to_s, "skills")
      local_dirs.uniq.each do |skills_dir|
        if File.directory?(skills_dir)
          total_bytes = collect_skills_from_dir(skills_dir, nil, result, total_bytes)
        end
      end

      entries.each do |entry|
        next unless entry.is_a?(Hash)

        source = entry["source"].to_s.strip
        subpath = entry["path"].to_s.strip
        include_list = entry["include"].is_a?(Array) ? entry["include"].map(&:to_s) : nil

        if source.empty? && !subpath.empty?
          dir = File.expand_path(subpath, catalog.path.to_s)
          next unless dir.start_with?(File.expand_path(catalog.path.to_s) + "/") && File.directory?(dir)

          total_bytes = collect_skills_from_dir(dir, include_list, result, total_bytes)
        elsif source.start_with?("https://") && network_fetch_enabled?
          repo_dir = sync_git_skill_source(source)
          next unless repo_dir

          dir = subpath.empty? ? repo_dir : File.expand_path(subpath, repo_dir)
          next unless dir.start_with?(File.expand_path(repo_dir)) && File.directory?(dir)

          total_bytes = collect_skills_from_dir(dir, include_list, result, total_bytes)
        end
      end

      result
    end

    def collect_skills_from_dir(dir, include_list, result, total_bytes)
      Dir.children(dir).sort.each do |name|
        next unless SKILL_SLUG_RE.match?(name)
        next if include_list && !include_list.any? { |pat| pat == name || File.fnmatch?(pat, name) }

        skill_dir = File.join(dir, name)
        skill_md = File.join(skill_dir, "SKILL.md")
        next unless File.file?(skill_md)

        content = File.read(skill_md, encoding: "UTF-8")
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

      @mutex.synchronize do
        last = @git_refreshed_at[digest]
        return (File.directory?(target) ? target : nil) if last && (now - last) < GIT_REFRESH_TTL_SECONDS

        @git_refreshed_at[digest] = now
        FileUtils.mkdir_p(skills_cache_dir)
        env = {"GIT_TERMINAL_PROMPT" => "0"}
        git_opts = ["-c", "http.lowSpeedLimit=1000", "-c", "http.lowSpeedTime=5"]
        if File.directory?(File.join(target, ".git"))
          _out, _err, _status = Open3.capture3(env, "git", *git_opts, "-C", target, "pull", "--ff-only", "--quiet")
        else
          FileUtils.rm_rf(target)
          _out, _err, status = Open3.capture3(env, "git", *git_opts, "clone", "--depth", "1", "--quiet", source_url, target)
          return nil unless status.success?
        end
        target
      end
    rescue => e
      Rails.logger.warn("skill source sync failed url=#{source_url} error=#{e.class}: #{e.message}")
      File.directory?(target) ? target : nil
    end

    def resolve_agents_md(catalog:, template:, compartment:, repository:)
      parts = []

      if catalog&.path
        catalog_root = File.expand_path(catalog.path.to_s)
        global_path = File.join(catalog_root, "AGENTS.md")
        if File.file?(global_path)
          text = File.read(global_path, encoding: "UTF-8").strip
          parts << text unless text.empty?
        end

        seen_agent_paths = {}
        template_agents = template.respond_to?(:agents_md) ? template.agents_md : nil
        if template_agents.is_a?(String) && !template_agents.strip.empty?
          tpl_path = File.expand_path(template_agents.strip, catalog_root)
          if tpl_path.start_with?("#{catalog_root}/") && File.file?(tpl_path)
            seen_agent_paths[tpl_path] = true
            text = File.read(tpl_path, encoding: "UTF-8").strip
            parts << text unless text.empty?
          end
        end

        if template
          extra_agents = [File.join(catalog_root, "templates", template.name.to_s, "AGENTS.md")]
          if catalog.respond_to?(:project_slugs)
            Array(template.allowed_projects).each do |proj_name|
              slug = catalog.project_slugs[proj_name]
              extra_agents << File.join(catalog_root, "projects", slug, "AGENTS.md") if slug
            end
          end
          extra_agents << File.join(catalog_root, "projects", template.name.to_s, "AGENTS.md")
          extra_agents.map { |p| File.expand_path(p) }.uniq.each do |agent_path|
            next if seen_agent_paths[agent_path]
            next unless agent_path.start_with?("#{catalog_root}/") && File.file?(agent_path)

            seen_agent_paths[agent_path] = true
            text = File.read(agent_path, encoding: "UTF-8").strip
            parts << text unless text.empty?
          end
        end
      end

      if repository.is_a?(String) && repository.include?("/") && network_fetch_enabled?
        repo_text = fetch_repo_agents_md(template: template, compartment: compartment, repository: repository)
        if repo_text && !repo_text.strip.empty?
          parts << "# Repository instructions (#{repository})\n\n#{repo_text.strip}"
        end
      end

      return nil if parts.empty?

      combined = parts.join("\n\n")
      combined.bytesize > MAX_AGENTS_MD_BYTES ? combined.byteslice(0, MAX_AGENTS_MD_BYTES).scrub("") : combined
    end

    def fetch_repo_agents_md(template:, compartment:, repository:)
      cache_key = "#{compartment}:#{repository}"
      now = Time.now.to_i
      cached = @mutex.synchronize { @repo_agents_cache[cache_key] }
      return cached[:text] if cached && (now - cached[:at]) < REPO_AGENTS_TTL_SECONDS

      auth_header, minted_token, api_base = resolve_github_auth(template: template, compartment: compartment, repository: repository)
      text = nil
      begin
        %w[AGENTS.md CLAUDE.md].each do |filename|
          uri = URI("https://api.github.com/repos/#{repository}/contents/#{filename}")
          req = Net::HTTP::Get.new(uri)
          req["Accept"] = "application/vnd.github+json"
          req["User-Agent"] = "agent-plane-broker"
          req["Authorization"] = auth_header if auth_header
          res = Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 1, read_timeout: 2) { |h| h.request(req) }
          next unless res.code.to_i == 200

          payload = JSON.parse(res.body)
          if payload["encoding"] == "base64" && payload["content"].is_a?(String)
            text = Base64.decode64(payload["content"]).force_encoding("UTF-8").scrub("")
            break
          end
        end
      ensure
        if minted_token
          begin
            GithubAppMinter.revoke!(token: minted_token, api_base_url: api_base)
          rescue => _e
            nil
          end
        end
      end

      @mutex.synchronize { @repo_agents_cache[cache_key] = {at: now, text: text} }
      text
    rescue => e
      Rails.logger.warn("repo AGENTS.md fetch failed repo=#{repository} error=#{e.class}: #{e.message}")
      @mutex.synchronize { @repo_agents_cache[cache_key] = {at: now, text: nil} }
      nil
    end

    def resolve_github_auth(template:, compartment:, repository:)
      gh_grant = template&.grants.is_a?(Hash) ? template.grants.dig("env", "GH_TOKEN") : nil
      conn_name = gh_grant.is_a?(Hash) ? gh_grant["connection"] : nil
      return [nil, nil, nil] unless conn_name.is_a?(String) && !conn_name.strip.empty?

      conn = Connection.resolve!(name: conn_name, compartment: compartment)
      if conn.kind == "github_app"
        minted = GithubAppMinter.mint!(conn, repository: repository, permissions: {"contents" => "read"})
        ["Bearer #{minted.fetch(:token)}", minted.fetch(:token), minted.fetch(:api_base_url)]
      elsif conn.secret.present?
        ["Bearer #{conn.secret}", nil, nil]
      else
        [nil, nil, nil]
      end
    rescue => _e
      [nil, nil, nil]
    end
  end
end
