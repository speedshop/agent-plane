class CatalogProposalsController < OperatorController
  rescue_from BrokerClient::Unconfirmed do
    Rails.logger.warn("Broker did not confirm catalog proposal request")
    render_error("broker_unconfirmed", 502)
  end

  def index
    status_filter = request.query_parameters["status"]
    code, body = broker_client.list_catalog_proposals(status: status_filter)
    render json: body, status: code
  end

  def show
    proposal_id = request.path_parameters.fetch(:proposal_id)
    code, body = broker_client.show_catalog_proposal(proposal_id)
    render json: body, status: code
  end

  def approve
    proposal_id = request.path_parameters.fetch(:proposal_id)
    code, body = broker_client.approve_catalog_proposal(proposal_id)
    if code == 200 && configuration.catalog_path
      begin
        configuration.reload_catalog!
      rescue StandardError => e
        Rails.logger.warn("dispatcher catalog reload after proposal approval skipped: #{e.class} #{e.message}")
      end
    end
    render json: body, status: code
  end

  def reject
    proposal_id = request.path_parameters.fetch(:proposal_id)
    code, body = broker_client.reject_catalog_proposal(proposal_id)
    render json: body, status: code
  end

  private

  def broker_client
    @broker_client ||= BrokerClient.new(configuration)
  end
end
