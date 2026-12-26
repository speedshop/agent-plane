class UsageLimitsController < ApplicationController
  before_action :set_no_store
  before_action :authenticate_dispatcher

  def show
    return refuse("invalid_request", 400) unless request.query_string.empty?

    render json: SubscriptionQuotaService.new(@settings).snapshot
  end
end
