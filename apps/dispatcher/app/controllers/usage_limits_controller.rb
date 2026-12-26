class UsageLimitsController < OperatorController
  def show
    return render_error("invalid_request", 400) unless request.query_string.empty?

    render json: broker.usage_limits
  rescue BrokerClient::Unconfirmed
    render_error("broker_unavailable", 502)
  end
end
