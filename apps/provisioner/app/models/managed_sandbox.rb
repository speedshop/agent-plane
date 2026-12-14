require "json"

class ManagedSandbox < ActiveRecord::Base
  ACTIVE_STATUSES = %w[queued starting running].freeze
  TERMINAL_STATUSES = %w[finished failed cancelled].freeze
  MODES = %w[interactive oneshot].freeze

  validates :sandbox_id, presence: true, uniqueness: true
  validates :session_id, presence: true
  validates :mode, inclusion: {in: MODES}
  validates :status, inclusion: {in: ACTIVE_STATUSES + TERMINAL_STATUSES}

  def active?
    ACTIVE_STATUSES.include?(status)
  end

  def terminal?
    TERMINAL_STATUSES.include?(status)
  end

  def features
    parse_json_field(features_json, [])
  end

  def resources
    parse_json_field(resources_json, {})
  end

  def artifacts_globs
    parse_json_field(artifacts_globs_json, [])
  end

  def artifacts_manifest
    parse_json_field(artifacts_manifest_json, [])
  end

  def to_api_hash
    {
      "sandbox_id" => sandbox_id,
      "session_id" => session_id,
      "compartment" => compartment,
      "project" => project,
      "repository" => repository,
      "name" => name,
      "mode" => mode,
      "status" => status,
      "command" => command,
      "ref" => git_ref,
      "supersede_key" => supersede_key,
      "features" => features,
      "resources" => resources,
      "priority" => priority,
      "exit_code" => exit_code,
      "artifacts" => artifacts_manifest,
      "is_default" => is_default,
      "endpoint_url" => endpoint_url,
      "started_at" => started_at&.iso8601,
      "finished_at" => finished_at&.iso8601,
      "created_at" => created_at&.iso8601,
      "updated_at" => updated_at&.iso8601
    }
  end

  private

  def parse_json_field(raw, fallback)
    return fallback if raw.nil? || raw.empty?

    JSON.parse(raw)
  rescue JSON::ParserError
    fallback
  end
end
