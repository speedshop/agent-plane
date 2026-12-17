class SessionResourcesController < OperatorController
  private

  def session_id
    request.path_parameters.fetch(:session_id)
  end

  def placements
    confirmed_placements
  end

  def load_placement
    @placement = confirmed_placements.where(session_id: session_id).order(:id).last
    render_error("unknown_session", 404) unless @placement
  end

  def session_exists?
    confirmed_placements.exists?(session_id: session_id)
  end

  def bindings
    configuration.launch_bindings.except("aud").merge("broker_id" => configuration.broker_id, "owner" => @owner)
  end
end
