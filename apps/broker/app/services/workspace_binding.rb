class WorkspaceBinding < Data.define(:name, :grants, :setup_script, :resume_script, :git_author, :policy_revision)
  include TemplateCatalog::SandboxProfile

  def self.from_resolved(resolved)
    return unless resolved

    new(resolved.template.name, PinnedSessionPolicy.extract_sandbox_grants(resolved.template.grants), resolved.setup_script, resolved.resume_script,
      resolved.git_author, resolved.policy_revision)
  end

  def self.for_session(settings, lease, pinned: nil)
    return unless settings.catalog

    pinned ||= PinnedSessionPolicy.find_by(session_id: lease.session_id)
    unless pinned
      return from_resolved(settings.catalog.verify_binding!(
        project: lease.project, compartment: lease.compartment, repository: lease.repository,
        template: lease.try(:template)
      ))
    end
    unless [lease.session_id, lease.project, lease.compartment, lease.repository] ==
        [pinned.session_id, pinned.project, pinned.compartment, pinned.repository] &&
        (lease.try(:template).blank? || lease.template == pinned.template_name)
      raise LaunchAuthorization::Invalid
    end

    context = pinned.workspace_context || {}
    current = declared_binding(settings.catalog, pinned) unless context["source"] == "rule"
    new(pinned.template_name, pinned.sandbox_grants,
      current ? current.setup_script : context["setup_script"],
      current ? current.resume_script : context["resume_script"],
      pinned.workspace_context ? context["git_author"] : current&.git_author,
      pinned.policy_revision)
  rescue TemplateCatalog::Error
    raise LaunchAuthorization::Invalid
  end

  def self.declared_binding(catalog, pinned)
    return unless pinned.template_name.present? && catalog.projects.key?(pinned.project)

    catalog.verify_binding!(project: pinned.project, compartment: pinned.compartment,
      repository: pinned.repository, template: pinned.template_name)
  rescue TemplateCatalog::Error
    nil
  end

  def setup_digest
    Digest::SHA256.hexdigest(setup_script.to_s)
  end
end
