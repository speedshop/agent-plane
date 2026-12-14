class SessionsController < OperatorController
  PAGE_SIZE = 100
  INDEX_QUERY_KEYS = %w[after compartment project].freeze

  before_action :load_launch_token, only: %i[create suspend]
  before_action :load_placement, only: %i[show suspend pane]

  rescue_from BrokerClient::Unconfirmed do
    Rails.logger.warn("Broker did not confirm hosted session request")
    render_error("broker_unconfirmed", 502)
  end

  rescue_from HostedPlacement::Conflict do
    render_error("operation_conflict", 409)
  end

  rescue_from TemplateCatalog::InvalidModelSelection do |error|
    render json: {error: error.code, reason: error.message}, status: 422
  end

  def create
    launch = HostedLaunch.new(@launch_token, configuration)
    placement = HostedPlacement.reserve!(launch, bindings.merge(launch.scope_bindings))
    render json: placement.record_result!(broker.launch_harness(@launch_token))
  end

  def show
    render json: @placement.record_result!(broker.show_harness(@placement.harness_id))
  end

  def suspend
    HostedLaunch.verify_suspend!(@launch_token, configuration, @placement)
    render json: @placement.record_result!(broker.suspend_harness(@placement.harness_id, @launch_token))
  end

  def pane
    return render_error("pane_unavailable", 503) unless configuration.pane_configured?
    return render_error("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?

    frame = PaneExchange.new(request.body)
    unless frame.harness_id == @placement.harness_id && @placement.status == "running"
      return render_error("operation_conflict", 409)
    end
    token = broker.pane_token(@placement.harness_id)
    render json: frame.call(configuration.pane_socket, token, pane_url: configuration.pane_url)
  rescue PaneExchange::Invalid
    render_error("invalid_request", 400)
  rescue PaneExchange::Unavailable
    render_error("pane_unavailable", 502)
  end

  def index
    query = request.query_parameters
    return render_error("invalid_request", 400) unless (query.keys - INDEX_QUERY_KEYS).empty?

    after = query.fetch("after", "0")
    return render_error("invalid_request", 400) unless after.is_a?(String) && /\A[0-9]+\z/.match?(after)

    scope = placements
    %w[compartment project].each do |filter|
      next unless query.key?(filter)

      value = query[filter]
      return render_error("invalid_request", 400) unless value.is_a?(String) && !value.strip.empty?
      scope = scope.where(filter => value)
    end

    first_id = Arel.sql("MIN(id)")
    latest_id = Arel.sql("MAX(id)")
    page = scope.group(:session_id).having("MIN(id) > ?", after.to_i).order(first_id).limit(PAGE_SIZE + 1)
      .pluck(first_id, latest_id)
    if page.size > PAGE_SIZE
      page.pop
      next_after = page.last.first
    end
    render json: {sessions: scope.find(page.map(&:last)).map(&:metadata), next_after: next_after}
  end

  private

  def load_placement
    @placement = placements.where(session_id: request.path_parameters.fetch(:id)).order(:id).last
    render_error("unknown_session", 404) unless @placement
  end

  def placements
    confirmed_placements
  end

  def bindings
    configuration.launch_bindings.except("aud").merge("broker_id" => configuration.broker_id, "owner" => @owner)
  end
end
