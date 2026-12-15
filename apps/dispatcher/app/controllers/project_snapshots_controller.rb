# frozen_string_literal: true

require "httpx"
require "json"
require "securerandom"
require "uri"

class ProjectSnapshotsController < OperatorController
  MAX_SNAPSHOT_BODY_BYTES = 64 * 1024
  ALLOWED_KEYS = %w[project launch reason template branch].freeze

  rescue_from BrokerClient::Unconfirmed do
    Rails.logger.warn("Broker did not confirm project snapshot request")
    render_error("broker_unconfirmed", 502)
  end

  def create
    return render_error("invalid_request", 400) unless request.query_string.empty?

    body = parse_snapshot_body
    return render_error("invalid_request", 400) unless body

    project_name = request.path_parameters[:id].presence || body["project"].presence
    return render_error("invalid_request", 400) unless project_name.is_a?(String) && !project_name.strip.empty?

    project_info = resolve_project_info(project_name)
    return render_error("unknown_project", 404) unless project_info

    if body["launch"].present?
      return handle_signed_snapshot_launch!(body["launch"], project_name)
    end

    snapshot_id = SecureRandom.hex(16)
    operation_id = SecureRandom.hex(16)
    template_name = body["template"].presence || project_info["snapshot_template"] || project_info["default_template"]
    reason = body["reason"].presence || "operator_requested"
    branch = body["branch"].presence

    prov_reply = notify_provisioner_snapshot!(
      project_name: project_name,
      snapshot_request_id: snapshot_id,
      template: template_name,
      branch: branch,
      reason: reason
    )

    initial_status = (prov_reply.is_a?(Hash) && prov_reply["status"].present?) ? prov_reply["status"].to_s : "starting"
    effective_sandbox_id = (prov_reply.is_a?(Hash) && OperatorJws.id?(prov_reply["sandbox_id"])) ? prov_reply["sandbox_id"] : snapshot_id

    operation = SandboxOperation.create!(
      owner: @owner,
      broker_id: configuration.broker_id,
      operation_id: operation_id,
      launch_digest: "snapshot:#{project_name}:#{operation_id}",
      project: project_name,
      compartment: project_info.fetch("compartment"),
      policy_revision: project_info.fetch("policy_revision"),
      repository: project_info.fetch("repository"),
      repositories_json: JSON.generate(project_info.fetch("repositories")),
      sandbox_runtime: configuration.sandbox_runtime,
      compute_surface: configuration.compute_surface,
      started_by_type: "operator",
      started_by_id: @owner,
      started_by_client: request_client_name,
      snapshot_build: true,
      sandbox_id: effective_sandbox_id,
      status: initial_status,
      role: "standalone",
      identity_state: "open"
    )

    render json: {
      "snapshot_request_id" => operation.sandbox_id,
      "sandbox_id" => operation.sandbox_id,
      "operation_id" => operation.operation_id,
      "project" => project_name,
      "compartment" => operation.compartment,
      "template" => template_name,
      "branch" => branch,
      "reason" => reason,
      "status" => operation.status,
      "provisioner_notified" => !prov_reply.nil?
    }.compact, status: :accepted
  end

  private

  def handle_signed_snapshot_launch!(token, project_name)
    launch = SandboxLaunch.new(token, configuration)
    raise OperatorJws::Invalid unless launch.snapshot_build

    placement = configuration.launch_bindings.slice(*SandboxOperation::PLACEMENT_BINDINGS)
    raise OperatorJws::Invalid unless placement["project"] == project_name

    operations = SandboxOperation.where(owner: @owner, broker_id: configuration.broker_id)
    operation = operations.find_by(operation_id: launch.operation_id)
    unless operation
      raise OperatorJws::Invalid unless launch.fresh?

      operation = operations.create_or_find_by!(operation_id: launch.operation_id) do |record|
        record.assign_attributes(placement.merge(
          launch_digest: launch.digest,
          snapshot_build: true,
          repositories_json: resolved_repositories_json(project: placement["project"], repository: placement["repository"]),
          sandbox_runtime: configuration.sandbox_runtime,
          compute_surface: configuration.compute_surface,
          started_by_type: "operator",
          started_by_id: @owner,
          started_by_client: request_client_name,
          role: "standalone",
          identity_state: "open"
        ))
      end
    end
    return render_error("operation_conflict", 409) unless operation.launch_digest == launch.digest

    result = broker.launch(token, workspace: false)
    snapshot = operation.record_result!(result)
    render json: snapshot.slice("sandbox_id", "status").merge(
      "snapshot_request_id" => snapshot["sandbox_id"],
      "project" => project_name
    ), status: :accepted
  end

  def resolve_project_info(project_name)
    if (catalog = configuration.catalog) && (declared = catalog.projects[project_name])
      repos = declared.repositories || []
      return {
        "name" => declared.name,
        "compartment" => declared.compartment,
        "policy_revision" => catalog.resolved_revision,
        "repository" => repos.first || declared.name,
        "repositories" => repos,
        "default_template" => declared.default_template,
        "snapshot_template" => declared.snapshot_template
      }
    end

    if (persisted = Project.find_by(owner: @owner, broker_id: configuration.broker_id, name: project_name))
      repos = persisted.repositories
      return {
        "name" => persisted.name,
        "compartment" => persisted.compartment,
        "policy_revision" => persisted.policy_revision,
        "repository" => repos.first || persisted.name,
        "repositories" => repos,
        "default_template" => persisted.default_template,
        "snapshot_template" => persisted.snapshot_template
      }
    end

    bindings = configuration.launch_bindings
    if bindings["project"] == project_name
      repo = bindings["repository"].presence || project_name
      return {
        "name" => project_name,
        "compartment" => bindings["compartment"],
        "policy_revision" => bindings["policy_revision"],
        "repository" => repo,
        "repositories" => [repo],
        "default_template" => nil,
        "snapshot_template" => nil
      }
    end

    nil
  end

  def parse_snapshot_body
    bytes = request.body.read(MAX_SNAPSHOT_BODY_BYTES + 1)
    return {} if bytes.nil? || bytes.empty?
    return nil if bytes.bytesize > MAX_SNAPSHOT_BODY_BYTES
    return nil unless request.media_type == "application/json"

    parsed = JSON.parse(bytes, allow_comments: false, allow_duplicate_key: false, max_nesting: 4)
    return nil unless parsed.is_a?(Hash) && (parsed.keys - ALLOWED_KEYS).empty?
    return nil unless parsed.values.all? { |value| value.nil? || value.is_a?(String) }

    parsed
  rescue JSON::ParserError
    nil
  end

  def notify_provisioner_snapshot!(project_name:, snapshot_request_id:, template:, branch:, reason:)
    base_url = ENV["DISPATCHER_PROVISIONER_URL"]
    token = ENV["DISPATCHER_PROVISIONER_TOKEN"]
    return nil if base_url.blank? || token.blank?

    uri = URI.parse("#{base_url.chomp("/")}/v1/projects/#{CGI.escape(project_name)}/snapshots")
    session = HTTPX.with(
      timeout: {connect_timeout: 2, total_request_timeout: 5},
      headers: {
        "Authorization" => "Bearer #{token}",
        "Content-Type" => "application/json",
        "Accept" => "application/json"
      }
    )
    response = session.post(uri, json: {
      "snapshot_request_id" => snapshot_request_id,
      "project" => project_name,
      "template" => template,
      "branch" => branch,
      "reason" => reason
    }.compact)
    if response.respond_to?(:status) && response.status >= 200 && response.status < 300
      JSON.parse(response.body.to_s)
    end
  rescue StandardError => error
    Rails.logger.warn("Provisioner snapshot request failed for #{project_name}: #{error.class}: #{error.message}")
    nil
  ensure
    session&.close
  end
end
