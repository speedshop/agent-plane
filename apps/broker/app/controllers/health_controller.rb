class HealthController < ApplicationController
  def show
    response.headers["Cache-Control"] = "no-store"
    ActiveRecord::Base.connection.execute("SELECT 1")
    render json: {status: "ok"}, status: :ok
  rescue StandardError
    render json: {status: "error"}, status: :service_unavailable
  end
end
