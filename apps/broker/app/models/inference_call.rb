require "openssl"

class InferenceCall < ActiveRecord::Base
  class Forbidden < StandardError; end
  class Exhausted < StandardError
    attr_reader :reason, :usage, :limits

    def initialize(reason = "request_limit_exceeded", usage: nil, limits: nil)
      super(reason)
      @reason = reason
      @usage = usage
      @limits = limits
    end
  end

  ROUTES = {
    "pi" => "chat/completions",
    "claude" => "messages",
    "codex" => "responses",
    "agy" => "chat/completions"
  }.freeze
  ALLOWED_ROUTES = {
    "pi" => %w[chat/completions messages].freeze,
    "claude" => %w[messages].freeze,
    "codex" => %w[responses].freeze,
    "agy" => %w[chat/completions].freeze
  }.freeze
  PROOF = /\Av1\.(\d{1,12})\.([a-f0-9]{32})\.([a-f0-9]{64})\z/

  def self.active!(settings, harness_id, route, model_id, now, resolve_provider: true, resolved_binding: nil)
    lease = HarnessLease.authorized(settings).find_by(harness_id: harness_id, status: "running")
    unless lease && ALLOWED_ROUTES.fetch(lease.harness, []).include?(route) &&
        lease.model_id == model_id && lease.request_limit.present?
      raise Forbidden
    end

    if settings.inference.key?(route)
      raise Forbidden unless lease.inference_digest == settings.inference.fetch(route).digest
      resolved_binding ||= authorize_model_binding!(settings, lease, model_id)
      expected_limit = [resolved_binding&.template&.request_limit, settings.request_limit].compact.min
      raise Forbidden unless lease.request_limit == expected_limit
    elsif settings.catalog
      raise Forbidden unless lease.inference_digest.blank?
      resolved_binding ||= authorize_model_binding!(settings, lease, model_id)
      expected_limit = [resolved_binding&.template&.request_limit, settings.request_limit].compact.min
      raise Forbidden unless lease.request_limit == expected_limit
      resolve_dynamic_provider!(settings, lease, route, model_id, resolved_binding) if resolve_provider
    else
      raise Forbidden
    end

    lease
  end

  def self.provider_for!(settings, lease_or_harness_id, route, model_id, resolved_binding: nil)
    return settings.inference.fetch(route) if settings.inference.key?(route)
    raise Forbidden unless settings.catalog

    lease = if lease_or_harness_id.is_a?(HarnessLease)
      lease_or_harness_id
    else
      HarnessLease.authorized(settings).find_by(harness_id: lease_or_harness_id)
    end
    raise Forbidden unless lease

    resolved_binding ||= authorize_model_binding!(settings, lease, model_id)
    resolve_dynamic_provider!(settings, lease, route, model_id, resolved_binding)
  end

  def self.reservation(&block)
    transaction do
      with_connection(&:materialize_transactions)
      block.call(Time.now.to_i)
    end
  end

  def self.exchange!(settings, data)
    unless data.is_a?(Hash) && data.keys.sort == %w[harness_id model proof route] && data.values.all?(String) &&
        LaunchAuthorization::OPERATION_ID.match?(data["harness_id"])
      raise Forbidden
    end
    id, route, model, proof = data.values_at("harness_id", "route", "model", "proof")
    match = PROOF.match(proof)
    raise Forbidden unless match
    issued, nonce, signature = match.captures
    # Resolve the inference provider outside the SQLite write transaction so
    # OAuth2 token exchanges (e.g. Google Vertex ADC) never perform HTTP I/O
    # while holding the database write lock.
    pre_lease = active!(settings, id, route, model, Time.now.to_i, resolve_provider: false)
    binding = authorize_model_binding!(settings, pre_lease, model)
    provider = provider_for!(settings, pre_lease, route, model, resolved_binding: binding)
    reservation do |now|
      lease = active!(settings, id, route, model, now, resolve_provider: false, resolved_binding: binding)
      message = ["ap-model-request-v1", id, route, model, issued, nonce].join("\n")
      expected = OpenSSL::HMAC.hexdigest("SHA256", lease.token(settings, "model"), message)
      raise Forbidden unless issued.to_i.between?(now - 25, now + 2) && ActiveSupport::SecurityUtils.secure_compare(signature, expected)
      raise Forbidden if exists?(harness_id: id, nonce: nonce)
      number = where(session_id: lease.session_id).maximum(:number).to_i + 1
      check_budgets!(settings, lease, next_request_number: number)

      ticket = SecureRandom.hex(32)
      now = Time.now.to_i
      raise Forbidden if lease.expires_at <= now || issued.to_i < now - 25
      call = create!(session_id: lease.session_id, harness_id: id, nonce: nonce,
        gateway_digest: Digest::SHA256.hexdigest(settings.gateway_token),
        provider_digest: provider.digest, ticket_digest: Digest::SHA256.hexdigest(ticket),
        route: route, model_id: model, number: number, expires_at: [now + 15, issued.to_i + 30, lease.expires_at].min)
      Rails.logger.info("inference authorized session_id=#{lease.session_id} harness_id=#{id} request=#{call.id}")
      {ticket: ticket, session_id: lease.session_id, request_number: number, request_limit: lease.request_limit}
    end
  rescue ActiveRecord::RecordNotUnique
    raise Forbidden
  end

  def self.consume!(settings, route, ticket, model)
    raise Forbidden unless ticket.is_a?(String) && /\A[a-f0-9]{64}\z/.match?(ticket)
    pre_call = find_by(ticket_digest: Digest::SHA256.hexdigest(ticket), gateway_digest: Digest::SHA256.hexdigest(settings.gateway_token),
      route: route, model_id: model, forwarded_at: nil)
    raise Forbidden unless pre_call && pre_call.expires_at > Time.now.to_i
    pre_lease = active!(settings, pre_call.harness_id, route, model, Time.now.to_i, resolve_provider: false)
    binding = authorize_model_binding!(settings, pre_lease, model)
    provider = provider_for!(settings, pre_lease, route, model, resolved_binding: binding)
    reservation do |now|
      call = find_by(ticket_digest: Digest::SHA256.hexdigest(ticket), gateway_digest: Digest::SHA256.hexdigest(settings.gateway_token),
        route: route, model_id: model, forwarded_at: nil)
      raise Forbidden unless call && call.expires_at > now
      lease = active!(settings, call.harness_id, route, model, now, resolve_provider: false, resolved_binding: binding)
      raise Forbidden unless call.number <= lease.request_limit
      check_budgets!(settings, lease)
      raise Forbidden unless call.provider_digest == provider.digest
      sent = Time.now
      raise Forbidden if sent.to_i >= lease.expires_at || sent.to_i >= call.expires_at
      raise Forbidden unless where(id: call.id, forwarded_at: nil).update_all(forwarded_at: sent) == 1
      Rails.logger.info("inference forwarded session_id=#{call.session_id} request=#{call.id}")
      call
    end
  end

  def self.check_budgets!(settings, lease, next_request_number: nil)
    effective_request_limit = lease.request_limit || settings.request_limit
    effective_token_budget = [lease.token_budget, settings.token_budget].compact.min
    effective_spend_budget = [lease.spend_budget_usd_micros, settings.spend_budget_usd_micros].compact.min

    usage = SessionUsage.for_session(lease.session_id)
    limits = {
      "request_limit" => effective_request_limit,
      "token_budget" => effective_token_budget,
      "spend_budget_usd_micros" => effective_spend_budget,
      "spend_budget_usd" => effective_spend_budget ? (effective_spend_budget / 1_000_000.0).round(6) : nil
    }.compact

    if next_request_number && effective_request_limit && next_request_number > effective_request_limit
      raise Exhausted.new("request_limit_exceeded", usage: usage.as_api_json, limits: limits)
    end

    if effective_token_budget && usage.total_tokens >= effective_token_budget
      raise Exhausted.new("token_budget_exceeded", usage: usage.as_api_json, limits: limits)
    end

    if effective_spend_budget && usage.cost_usd_micros >= effective_spend_budget
      raise Exhausted.new("spend_budget_exceeded", usage: usage.as_api_json, limits: limits)
    end
  end

  def self.authorize_model_binding!(settings, lease, model_id)
    if settings.catalog
      begin
        settings.authorize_catalog_binding!(
          project: lease.project,
          compartment: lease.compartment,
          policy_revision: lease.policy_revision,
          repository: lease.repository,
          template: lease.template,
          harness: lease.harness,
          model_id: model_id
        )
      rescue LaunchAuthorization::Invalid
        raise Forbidden
      rescue => error
        raise unless error.class.name == "TemplateCatalog::SupersededRevision"

        # A catalog edit affects new launches only: sessions already running on a
        # pinned policy revision continue inference under their pinned revision.
        pinned = PinnedSessionPolicy.find_by(session_id: lease.session_id)
        raise Forbidden unless pinned && pinned.policy_revision == lease.policy_revision

        nil
      end
    else
      raise Forbidden unless settings.models[lease.harness] == model_id
      nil
    end
  end

  def self.resolve_dynamic_provider!(settings, lease, route, model_id, resolved_binding)
    policy = settings.catalog.effective_policy_for(resolved_binding)
    resolver = ModelRouteResolver.new(settings)
    excluded = []

    loop do
      resolved_route = resolver.resolve_internal!(
        harness: lease.harness,
        model_id: model_id,
        inference_policy: policy,
        compartment: lease.compartment,
        exclude_routes: excluded,
        template: lease.template,
        allowed_routes: resolved_binding.template.allowed_routes
      )
      if resolved_route["upstream_url"].present? && resolved_route["sealed_auth_header"].present?
        return InferenceRoute::Dynamic.new(route: route, resolved: resolved_route, model_id: model_id)
      end
      excluded << resolved_route.fetch("route_name")
    end
  rescue ModelRouteResolver::InvalidRequest, ModelRouteResolver::RouteNotAllowed, ModelRouteResolver::RoutesExhausted, ArgumentError
    raise Forbidden
  end
  def self.switch_model_authorized?(settings, lease, model_id)
    resolved_binding = authorize_model_binding!(settings, lease, model_id)
    return true if resolved_binding.nil?

    policy = settings.catalog.effective_policy_for(resolved_binding)
    resolver = ModelRouteResolver.new(settings)
    excluded = []

    loop do
      resolved_route = resolver.resolve_internal!(
        harness: lease.harness,
        model_id: model_id,
        inference_policy: policy,
        compartment: lease.compartment,
        exclude_routes: excluded,
        template: lease.template,
        allowed_routes: resolved_binding.template.allowed_routes
      )
      auth_mode = resolved_route["auth_mode"].to_s
      if auth_mode == "host_auth" || auth_mode == "first_party_passthrough"
        return true
      end
      if resolved_route["upstream_url"].present? && resolved_route["sealed_auth_header"].present?
        return ALLOWED_ROUTES.fetch(lease.harness, []).any?
      end
      excluded << resolved_route.fetch("route_name")
    end
  rescue Forbidden, ModelRouteResolver::InvalidRequest, ModelRouteResolver::RouteNotAllowed, ModelRouteResolver::RoutesExhausted, ArgumentError
    false
  end

  private_class_method :authorize_model_binding!, :resolve_dynamic_provider!
end
