require "cgi"

class SessionsController < ActionController::API
  before_action :authenticate_provisioner, except: :scratch_bundle

  def revoke
    session_id = request.path_parameters.fetch(:session_id)
    cancelled = SandboxMcpService.revoke_session!(session_id)
    render json: {
      session_id: session_id,
      cancelled_sandboxes: cancelled,
      scratch_git_cleaned: true
    }, status: :ok
  end

  def scratch_snapshot
    return render json: {error: "invalid_request"}, status: :bad_request unless request.query_string.empty?
    return render json: {error: "invalid_request"}, status: :bad_request unless request.media_type == "application/octet-stream"

    session_id = request.path_parameters.fetch(:session_id)
    raw_body = request.body.read(ScratchGitStore::MAX_BUNDLE_BYTES + 1)
    return render json: {error: "invalid_request"}, status: :bad_request if raw_body.nil? || raw_body.empty?
    return render json: {error: "payload_too_large"}, status: :content_too_large if raw_body.bytesize > ScratchGitStore::MAX_BUNDLE_BYTES

    branch = request.headers["X-Agent-Plane-Scratch-Branch"].presence&.to_s
    result = ScratchGitStore.import_bundle!(session_id: session_id, bundle_bytes: raw_body, branch: branch)

    secret = scratch_signing_secret
    return render json: {error: "misconfigured_provisioner"}, status: :internal_server_error if secret.nil?

    token = ScratchGitStore.sign_read_token(session_id: session_id, ref: result[:ref], secret: secret)
    base_url = (ENV["PROVISIONER_SCRATCH_BASE_URL"].presence || request.base_url).delete_suffix("/")
    scratch_git_url = "#{base_url}/v1/sessions/#{CGI.escape(session_id)}/scratch_git/#{result[:snapshot_id]}?token=#{token}"

    render json: {
      session_id: session_id,
      ref: result[:ref],
      scratch_git_url: scratch_git_url
    }, status: :created
  rescue ScratchGitStore::Error => e
    render json: {error: "invalid_scratch_bundle", detail: e.message}, status: :bad_request
  end

  def scratch_bundle
    response.headers["Cache-Control"] = "no-store"
    session_id = request.path_parameters.fetch(:session_id)
    snapshot_id = request.path_parameters.fetch(:snapshot_id)
    ref = "refs/scratch/#{snapshot_id}"

    secret = scratch_signing_secret
    token = request.query_parameters["token"].to_s
    authorized = ScratchGitStore.verify_read_token(token, session_id: session_id, ref: ref, secret: secret) ||
      bearer_authorized?
    unless authorized
      response.headers["WWW-Authenticate"] = "Bearer"
      return render json: {error: "unauthorized"}, status: :unauthorized
    end

    bundle = ScratchGitStore.export_bundle!(session_id: session_id, ref: ref)
    send_data bundle, type: "application/octet-stream", disposition: "attachment"
  rescue ScratchGitStore::NotFound
    render json: {error: "unknown_scratch_snapshot"}, status: :not_found
  rescue ScratchGitStore::Error => e
    render json: {error: "invalid_request", detail: e.message}, status: :bad_request
  end

  private

  def authenticate_provisioner
    response.headers["Cache-Control"] = "no-store"
    return if bearer_authorized?

    response.headers["WWW-Authenticate"] = "Bearer"
    render json: {error: "unauthorized"}, status: :unauthorized
  end

  def bearer_authorized?
    provided = request.authorization.to_s
    expected_authorizations.any? do |expected|
      ActiveSupport::SecurityUtils.secure_compare(provided, expected)
    end
  end

  def scratch_signing_secret
    ENV["PROVISIONER_SCRATCH_SECRET"].presence ||
      ENV["PROVISIONER_TOKEN"].presence ||
      ENV["PROVISIONER_BROKER_TOKEN"].presence ||
      Rails.application.config.x.provisioner.try(:broker_authorization).presence
  end

  def expected_authorizations
    tokens = []
    if ENV["PROVISIONER_TOKEN"].present?
      tokens << "Bearer #{ENV["PROVISIONER_TOKEN"]}"
    end
    if ENV["PROVISIONER_BROKER_TOKEN"].present?
      tokens << "Bearer #{ENV["PROVISIONER_BROKER_TOKEN"]}"
    end
    config = Rails.application.config.x.provisioner
    if config.respond_to?(:broker_authorization) && config.broker_authorization.present?
      tokens << config.broker_authorization
    end
    tokens.uniq
  end
end
