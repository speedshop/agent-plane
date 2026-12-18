class SandboxesController < PlacementController
  INSPECT_ACTIONS = %w[tree read git_status git_diff].freeze
  MAX_INSPECT_BODY_BYTES = 4096

  skip_before_action :load_lease, only: :inspect
  before_action :load_sandbox, only: %i[show lifecycle inspect]

  def create
    create_placement(SandboxLease, SandboxOperation, :sandbox_id) do |sandbox_id|
      runtime.create(@compact, sandbox_id: sandbox_id)
    end
  end

  def show
    forward_result(runtime.show(@placement_id))
  end

  def lifecycle
    action = request.path_parameters.fetch(:operation)
    SandboxLease.verify_lifecycle(@compact, configuration, action, @placement_id)
    forward_result(runtime.lifecycle(action, @compact, sandbox_id: @placement_id))
  end

  def cancel
    return render_error(:invalid_request, 400) unless request.query_string.empty?

    sandbox_id = request.path_parameters.fetch(:id)
    claims = SandboxLease.verify_cancel(@compact, configuration, sandbox_id)
    confirmed = configuration.nomad? ? [200, 202] : 200
    load_placement(SandboxOperation.where(response_status: confirmed), :sandbox_id, :unknown_sandbox)
    return if performed?

    SignedLease.check_window!(claims)
    forward_result(runtime.cancel(@compact, sandbox_id: sandbox_id))
  end

  def inspect
    return render_error(:invalid_request, 400) unless request.query_string.empty?

    raw = request.body.read(MAX_INSPECT_BODY_BYTES + 1)
    return render_error(:invalid_request, 400) if raw.nil? || raw.empty? || raw.bytesize > MAX_INSPECT_BODY_BYTES

    parsed = JSON.parse(raw)
    unless parsed.is_a?(Hash) && INSPECT_ACTIONS.include?(parsed["action"]) &&
        (parsed.keys - %w[action path]).empty? &&
        (!parsed.key?("path") || parsed["path"].nil? || parsed["path"].is_a?(String))
      return render_error(:invalid_request, 400)
    end

    forward_result(runtime.inspect_sandbox(@placement_id, body: JSON.generate(parsed.compact)))
  rescue JSON::ParserError
    render_error(:invalid_request, 400)
  end

  private

  def load_sandbox
    load_placement(SandboxOperation, :sandbox_id, :unknown_sandbox)
  end
end
