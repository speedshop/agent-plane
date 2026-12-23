class SandboxesController < PlacementController
  before_action :load_sandbox, only: %i[show lifecycle renew]

  def create
    create_placement(SandboxLease, SandboxOperation, :sandbox_id) do |sandbox_id, claims, operation|
      dispatcher = SurfaceSandboxDispatcher.new(configuration: configuration)
      result = dispatcher.create(
        @compact,
        claims: claims,
        sandbox_id: sandbox_id,
        sealed_operation_credential: @sealed_operation_credential
      )
      if dispatcher.selected_surface_id
        operation.update_columns(
          surface_id: dispatcher.selected_surface_id,
          expires_at: claims["exp"] ? Time.at(claims["exp"]) : nil
        )
      end
      result
    end
  end

  def show
    forward_result(SurfaceSandboxDispatcher.new(configuration: configuration).show(@placement_operation))
  end

  def lifecycle
    action = request.path_parameters.fetch(:operation)
    SandboxLease.verify_lifecycle(@compact, configuration, action, @placement_id)
    forward_result(
      SurfaceSandboxDispatcher.new(configuration: configuration).lifecycle(
        action,
        @compact,
        operation: @placement_operation,
        sealed_operation_credential: @sealed_operation_credential
      )
    )
  end

  def cancel
    return render_error(:invalid_request, 400) unless request.query_string.empty?

    sandbox_id = request.path_parameters.fetch(:id)
    claims = SandboxLease.verify_cancel(@compact, configuration, sandbox_id)
    confirmed = configuration.nomad? ? [200, 202] : 200
    load_placement(SandboxOperation.where(response_status: confirmed), :sandbox_id, :unknown_sandbox)
    return if performed?

    SignedLease.check_window!(claims)
    forward_result(
      SurfaceSandboxDispatcher.new(configuration: configuration).cancel(
        @compact,
        operation: @placement_operation,
        sealed_operation_credential: @sealed_operation_credential
      )
    )
  end

  private

  def load_sandbox
    load_placement(SandboxOperation, :sandbox_id, :unknown_sandbox)
  end
end
