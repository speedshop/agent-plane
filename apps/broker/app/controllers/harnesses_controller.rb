class HarnessesController < PlacementsController
  before_action :load_lease, except: :create

  def create
    report(HarnessLaunch.new(settings).call(@launch))
  end

  def suspend
    report(HarnessLaunch.new(settings).suspend(@lease, @launch))
  end

  def workspace
    lease = WorkspaceDemand.new(settings, @lease, @launch).call
    payload = lease.slice(:operation_id, :sandbox_id, :resume_from, :status)
    if lease.status == "exited" && lease.workspace_ready == false && lease.failure_detail.present?
      payload["failure_detail"] = lease.failure_detail
    end
    render json: payload
  rescue WorkspaceDemand::StartupFailed => error
    render json: {error: "workspace_startup_failed", detail: error.detail}, status: 422
  end

  def show
    if HarnessLease::ACTIVE.include?(@lease.status)
      @lease.confirm!(ProvisionerClient.new(settings).inspect_harness(@lease))
    end
    report(@lease)
  end

  private

  def settings = BrokerSettings.current

  def load_lease
    HarnessLease.expire_due!
    @lease = HarnessLease.authorized(settings).find_by(harness_id: request.path_parameters.fetch(:id))
    refuse("unknown_harness", 404) unless @lease
  end

  def report(lease)
    raise ProvisionerClient::Unconfirmed if lease.status == "reserved"
    Rails.logger.info("hosted harness operation_id=#{lease.operation_id} session_id=#{lease.session_id} status=#{lease.status}")
    result = {harness_id: lease.harness_id, status: lease.status}
    if lease.status == "running" && lease.expires_at > Time.now.to_i
      result[:pane_token] = lease.token(settings, "pane")
    end
    render json: result
  end
end
