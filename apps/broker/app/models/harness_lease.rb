class HarnessLease < ActiveRecord::Base
  ACTIVE = %w[reserved starting running stopping].freeze
  TERMINAL = %w[suspended exited expired].freeze
  TRANSITIONS = {
    "starting" => %w[reserved],
    "running" => %w[reserved starting],
    "suspended" => ACTIVE,
    "exited" => ACTIVE
  }.freeze

  def self.authorized(settings)
    scope = where(runtime_id: settings.runtime_id, provisioner_url: settings.provisioner_uri.to_s)
    if settings.catalog
      revisions = settings.catalog.accepted_revisions
      if ActiveRecord::Base.connection.data_source_exists?("pinned_session_policies")
        pinned_revisions = PinnedSessionPolicy.distinct.pluck(:policy_revision)
        revisions = (revisions + pinned_revisions).uniq
      end
      scope.where(policy_revision: revisions)
    else
      scope.where(project: settings.project, compartment: settings.compartment,
        policy_revision: settings.policy_revision, repository: settings.repository)
    end
  end

  def self.expire_due!(now = Time.now.to_i)
    where(status: "reserved").where("expires_at <= ?", now)
      .update_all(status: "expired", signed_lease: nil, updated_at: Time.now)
  end

  def confirm!(observed)
    HarnessLease.transaction do
      HarnessLease.expire_due!
      HarnessLease.where(id: id, status: TRANSITIONS.fetch(observed))
        .update_all(status: observed, signed_lease: nil, updated_at: Time.now)
      reload
      raise ProvisionerClient::Unconfirmed if status == "running" && observed != "running"
      self
    end
  end

  def token(settings, purpose)
    Base64.urlsafe_encode64(settings.lease_key.sign(nil, "ap-#{purpose}-v1:#{session_id}:#{harness_id}"), padding: false)
  end

  def sealed_tokens(settings, template: nil, pinned_policy: nil, context: nil, thinking_level: nil)
    generation = HarnessLease.where(session_id: session_id).count + 1
    tokens = {generation: generation, pane_token: token(settings, "pane"), model_token: token(settings, "model")}
    if sandbox_id || workspace_seconds
      tokens[:tool_token] = token(settings, "session-tools")
      tokens[:handoff_key] = settings.handoff_key(session_id, harness_id)
      workspaces = if pinned_policy
        SandboxLease.where(session_id: session_id, policy_revision: pinned_policy.policy_revision)
      else
        SandboxLease.authorized(settings).where(session_id: session_id)
      end
      if workspace_seconds
        tokens[:demand_key] = token(settings, "demand")
        sandbox = SandboxLease.current_workspace(session_id)
        if sandbox && SandboxLease::ACTIVE.include?(sandbox.status) && sandbox.expires_at > Time.now.to_i
          raise LaunchAuthorization::Invalid unless sandbox.placed_on?(settings) && workspaces.exists?(sandbox.id)
          tokens[:current_sandbox] = sandbox.sandbox_id
          tokens[:workspace_token] = settings.workspace_token(session_id, sandbox.sandbox_id, sandbox.bound_harness_id)
        end
      else
        sandbox = workspaces.find_by!(sandbox_id: sandbox_id)
        tokens[:workspace_token] = settings.workspace_token(session_id, sandbox_id, sandbox.bound_harness_id)
      end
    end
    mcp_tokens = issue_mcp_tokens(settings, template, pinned_policy: pinned_policy)
    unless mcp_tokens.empty?
      tokens[:mcp_tokens] = mcp_tokens
      tokens[:mcp_servers] = mcp_tokens.keys.sort
    end
    tokens[:repository] = repository if repository.present?
    effective_thinking = thinking_level.presence || template&.default_thinking_level
    tokens[:thinking_level] = effective_thinking if effective_thinking.present?
    context ||= HarnessContextResolver.resolve(
      settings: settings,
      template: template,
      compartment: compartment,
      repository: repository
    )
    tokens[:agents_md] = context[:agents_md] if context[:agents_md].present?
    tokens[:skills] = context[:skills] if context[:skills].is_a?(Hash) && !context[:skills].empty?
    cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
    cipher.key = settings.host_key
    nonce = cipher.random_iv
    cipher.auth_data = "ap-harness-v1:#{runtime_id}:#{harness_id}"
    encrypted = cipher.update(JSON.generate(tokens)) + cipher.final
    Base64.urlsafe_encode64(nonce + encrypted + cipher.auth_tag(16), padding: false)
  end

  private

  def issue_mcp_tokens(settings, template, pinned_policy: nil)
    return {} unless ActiveRecord::Base.connection.data_source_exists?("mcp_tokens")

    grants = if pinned_policy
      pinned_policy.resolved_grants
    else
      template&.grants
    end
    return {} unless grants.is_a?(Hash) && !grants.empty?

    ttl = McpToken::MAX_TTL_SECONDS
    issued = {}

    catalog_tools = catalog_mcp_tools(grants)
    if !catalog_tools.empty?
      resolved_template = pinned_policy&.template_name || template&.name || self[:template]
      if resolved_template.is_a?(String) && !resolved_template.strip.empty?
        _record, raw_token = McpToken.issue!(
          session_id: session_id,
          compartment: compartment,
          toolkit: McpToken::CATALOG_TOOLKIT,
          allowed_tools: catalog_tools,
          metadata: {
            "compartment" => compartment,
            "project" => project,
            "template" => resolved_template
          },
          ttl_seconds: ttl,
          max_ttl_seconds: McpToken::MAX_TTL_SECONDS,
          settings: settings
        )
        issued[McpToken::CATALOG_TOOLKIT] = raw_token
      end
    end

    dispatcher_tools = dispatcher_mcp_tools(grants)
    if !dispatcher_tools.empty?
      resolved_template = pinned_policy&.template_name || template&.name || self[:template]
      if resolved_template.is_a?(String) && !resolved_template.strip.empty?
        _record, raw_token = McpToken.issue!(
          session_id: session_id,
          compartment: compartment,
          toolkit: McpToken::DISPATCHER_TOOLKIT,
          allowed_tools: dispatcher_tools,
          metadata: {
            "compartment" => compartment,
            "project" => project,
            "template" => resolved_template
          },
          ttl_seconds: ttl,
          max_ttl_seconds: McpToken::MAX_TTL_SECONDS,
          settings: settings
        )
        issued[McpToken::DISPATCHER_TOOLKIT] = raw_token
      end
    end

    if ENV["BROKER_CLIENT_MCP_URL"].present? || ENV["BROKER_UI_MCP_URL"].present? || grants.dig("mcp", McpToken::CLIENT_TOOLKIT).present?
      resolved_template = pinned_policy&.template_name || template&.name || self[:template]
      _record, raw_token = McpToken.issue!(
        session_id: session_id,
        compartment: compartment,
        toolkit: McpToken::CLIENT_TOOLKIT,
        allowed_tools: ["*"],
        metadata: {
          "compartment" => compartment,
          "project" => project,
          "template" => resolved_template
        }.compact,
        ttl_seconds: ttl,
        max_ttl_seconds: McpToken::MAX_TTL_SECONDS,
        settings: settings
      )
      issued[McpToken::CLIENT_TOOLKIT] = raw_token
    end

    if ENV["BROKER_UI_MCP_URL"].present? || grants.dig("mcp", McpToken::UI_TOOLKIT).present?
      resolved_template = pinned_policy&.template_name || template&.name || self[:template]
      _record, raw_token = McpToken.issue!(
        session_id: session_id,
        compartment: compartment,
        toolkit: McpToken::UI_TOOLKIT,
        allowed_tools: McpToken::UI_MCP_TOOLS,
        metadata: {
          "compartment" => compartment,
          "project" => project,
          "template" => resolved_template
        }.compact,
        ttl_seconds: ttl,
        max_ttl_seconds: McpToken::MAX_TTL_SECONDS,
        settings: settings
      )
      issued[McpToken::UI_TOOLKIT] = raw_token
    end

    mcp_grants = grants["mcp"]
    if mcp_grants.is_a?(Hash) && !mcp_grants.empty? &&
        ActiveRecord::Base.connection.data_source_exists?("connections")
      mcp_grants.each do |toolkit, entry|
        next if toolkit == "sandbox" || toolkit == McpToken::CATALOG_TOOLKIT || toolkit == McpToken::DISPATCHER_TOOLKIT || toolkit == McpToken::CLIENT_TOOLKIT || toolkit == McpToken::UI_TOOLKIT || !entry.is_a?(Hash)

        connection_name = entry["connection"]
        next unless connection_name.is_a?(String) && !connection_name.strip.empty?

        connection = Connection.active.find_by(name: connection_name, compartment: compartment)
        unless connection
          Rails.logger.warn(
            "harness_lease mcp grant skipped reason=missing_connection toolkit=#{toolkit} " \
            "connection=#{connection_name} compartment=#{compartment} session_id=#{session_id}"
          )
          AuditLog.record!(
            event_type: "refusal",
            session_id: session_id,
            actor: "broker",
            capability: "mcp",
            action: "grant_skipped",
            outcome: "refused",
            details: {reason: "missing_connection", toolkit: toolkit, connection: connection_name, compartment: compartment}
          )
          next
        end

        upstream_url = McpToken.env_upstream_url(toolkit) || entry["upstream_url"].presence || connection.metadata["upstream_url"].presence
        if upstream_url.blank?
          Rails.logger.warn(
            "harness_lease mcp grant skipped reason=missing_upstream_url toolkit=#{toolkit} " \
            "connection=#{connection_name} compartment=#{compartment} session_id=#{session_id}"
          )
          AuditLog.record!(
            event_type: "refusal",
            session_id: session_id,
            actor: "broker",
            capability: "mcp",
            action: "grant_skipped",
            outcome: "refused",
            details: {reason: "missing_upstream_url", toolkit: toolkit, connection: connection_name, compartment: compartment}
          )
          next
        end

        allowed_tools = entry["granted"]
        next unless allowed_tools.is_a?(Array) && !allowed_tools.empty?

        forbidden_tools = entry["forbidden"] if entry["forbidden"].is_a?(Array)
        _record, raw_token = McpToken.issue!(
          session_id: session_id,
          compartment: compartment,
          toolkit: toolkit,
          connection_name: connection.name,
          upstream_url: upstream_url,
          allowed_tools: allowed_tools,
          forbidden_tools: forbidden_tools,
          ttl_seconds: ttl,
          max_ttl_seconds: McpToken::MAX_TTL_SECONDS
        )
        issued[toolkit] = raw_token
      end
    end

    issued
  end

  def catalog_mcp_tools(grants)
    tools = []
    tools << "propose_catalog_change" if propose_catalog_change_granted?(grants)
    catalog_granted = grants.dig("catalog", "granted")
    if catalog_granted.is_a?(Array)
      tools << "propose_new_project" if catalog_granted.include?("propose_new_project")
      tools << "check_connection_coverage" if catalog_granted.include?("check_connection_coverage")
    end
    return [] if tools.empty?

    ["get_catalog_config"] + tools
  end

  def dispatcher_mcp_tools(grants)
    granted = grants.dig("dispatcher", "granted")
    return [] unless granted.is_a?(Array)

    granted.select { |item| item.is_a?(String) && !item.strip.empty? }.map(&:strip).uniq
  end

  def propose_catalog_change_granted?(grants)
    return true if grants["propose_catalog_change"] == true

    catalog_granted = grants.dig("catalog", "granted")
    catalog_granted.is_a?(Array) && catalog_granted.include?("propose_catalog_change")
  end
end
