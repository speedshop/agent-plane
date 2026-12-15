require "json"

class CatalogProposal < ActiveRecord::Base
  STATUSES = %w[pending applied rejected].freeze
  TARGET_KINDS = %w[project template new_project].freeze
  PROPOSAL_ID_FORMAT = /\A[a-zA-Z0-9._-]{1,128}\z/

  scope :with_status, ->(status) { where(status: status) }
  scope :recent_first, -> { order(created_at: :desc, id: :desc) }

  validates :proposal_id, presence: true, uniqueness: true, format: {with: PROPOSAL_ID_FORMAT}
  validates :session_id, presence: true
  validates :compartment, presence: true
  validates :project, presence: true
  validates :template, presence: true
  validates :target_kind, presence: true, inclusion: {in: TARGET_KINDS}
  validates :target_path, presence: true
  validates :changes_json, presence: true
  validates :diff_preview, presence: true
  validates :reason, presence: true
  validates :status, presence: true, inclusion: {in: STATUSES}
  validates :snapshot_rebuild_queued, inclusion: {in: [true, false]}

  def changes
    JSON.parse(changes_json)
  rescue JSON::ParserError
    {}
  end

  def pending?
    status == "pending"
  end

  def applied?
    status == "applied"
  end

  def rejected?
    status == "rejected"
  end

  def approval_url
    base = begin
      BrokerSettings.current&.public_url
    rescue StandardError
      nil
    end
    base ||= ENV["BROKER_PUBLIC_URL"].to_s.strip.sub(%r{/\z}, "").presence
    return nil unless base

    "#{base}/proposals/#{proposal_id}"
  end

  def to_api_hash
    hash = {
      "proposal_id" => proposal_id,
      "session_id" => session_id,
      "compartment" => compartment,
      "project" => project,
      "template" => template,
      "target_kind" => target_kind,
      "target_path" => target_path,
      "changes" => changes,
      "diff_preview" => diff_preview,
      "reason" => reason,
      "status" => status,
      "commit_sha" => commit_sha,
      "snapshot_rebuild_queued" => snapshot_rebuild_queued,
      "decided_at" => decided_at&.utc&.iso8601,
      "created_at" => created_at&.utc&.iso8601
    }
    url = approval_url
    hash["approval_url"] = url if url
    hash
  end

  def as_json(_options = nil)
    to_api_hash
  end
end
