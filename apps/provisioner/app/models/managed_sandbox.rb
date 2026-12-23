require "json"

class ManagedSandbox < ActiveRecord::Base
  SUSPENDED = "suspended"
  ARCHIVED = "archived"

  ACTIVE_STATUSES = %w[queued starting running].freeze
  TERMINAL_STATUSES = %w[finished failed cancelled archived].freeze
  VALID_STATUSES = (ACTIVE_STATUSES + [SUSPENDED] + TERMINAL_STATUSES).uniq.freeze
  MODES = %w[interactive oneshot].freeze

  validates :sandbox_id, presence: true, uniqueness: true
  validates :session_id, presence: true
  validates :mode, inclusion: {in: MODES}
  validates :status, inclusion: {in: VALID_STATUSES}

  def active?
    ACTIVE_STATUSES.include?(status)
  end

  def suspended?
    status == SUSPENDED
  end

  def archived?
    status == ARCHIVED
  end

  def terminal?
    TERMINAL_STATUSES.include?(status)
  end

  def touch_activity!(at = Time.current)
    update!(last_activity_at: at)
  end

  def lifecycle_thresholds
    template = parse_json_field(template_lifecycle_json, {})
    LifecycleThresholds.resolve(template: template, surface: compute_surface)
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

  def services
    parse_json_field(services_json, [])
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
      "compute_surface" => compute_surface,
      "services" => services,
      "exit_code" => exit_code,
      "artifacts" => artifacts_manifest,
      "is_default" => is_default,
      "endpoint_url" => endpoint_url,
      "started_at" => started_at&.iso8601,
      "finished_at" => finished_at&.iso8601,
      "last_activity_at" => last_activity_at&.iso8601,
      "suspended_at" => suspended_at&.iso8601,
      "archived_at" => archived_at&.iso8601,
      "archive_reason" => archive_reason,
      "idle_timeout_seconds" => idle_timeout_seconds,
      "archive_timeout_seconds" => archive_timeout_seconds,
      "pinned_snapshot_id" => pinned_snapshot_id,
      "transcript_preserved_at" => transcript_preserved_at&.iso8601,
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
