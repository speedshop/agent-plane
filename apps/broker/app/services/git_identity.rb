class GitIdentity
  APP_SLUG = /\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/
  BOT_USER_ID = /\A\d{1,20}\z/

  def self.for_workspace(settings:, lease:)
    new(settings: settings, lease: lease).build
  end

  def initialize(settings:, lease:)
    @settings = settings
    @lease = lease
  end

  def build
    author = resolve_author
    return nil unless author

    result = {"author" => author}
    committer = resolve_committer
    result["committer"] = committer if committer
    result
  end

  private

  def resolve_author
    catalog = @settings.catalog
    return nil unless catalog

    resolved = resolve_catalog_project(catalog)
    return nil unless resolved&.git_author

    TemplateCatalog.parse_git_identity(resolved.git_author)
  rescue TemplateCatalog::Error
    nil
  end

  def resolve_catalog_project(catalog)
    catalog.resolve_project(project: @lease.project, repository: @lease.repository, visibility: "private")
  rescue TemplateCatalog::UnmatchedRepository
    catalog.resolve_project(project: @lease.project, repository: @lease.repository, visibility: "public")
  rescue TemplateCatalog::Error
    nil
  end

  def resolve_committer
    return nil if @lease.compartment.blank?

    candidates = Connection.active.for_compartment(@lease.compartment).where(kind: "github_app").order(:id).to_a
    connection = candidates.find { |conn| conn.service == "github" } || candidates.first
    return nil unless connection

    meta = connection.metadata
    if meta["git_committer"].is_a?(String) && !meta["git_committer"].strip.empty?
      return TemplateCatalog.parse_git_identity(meta["git_committer"])
    end

    slug = meta["app_slug"]&.to_s&.strip
    bot_user_id = meta["bot_user_id"]&.to_s&.strip
    if slug && bot_user_id && APP_SLUG.match?(slug) && BOT_USER_ID.match?(bot_user_id)
      return {
        "name" => "#{slug}[bot]",
        "email" => "#{bot_user_id}+#{slug}[bot]@users.noreply.github.com"
      }
    end

    nil
  rescue TemplateCatalog::InvalidCatalog
    nil
  end
end
