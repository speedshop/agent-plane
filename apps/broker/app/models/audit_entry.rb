require "digest"
require "json"

class AuditEntry < ActiveRecord::Base
  self.record_timestamps = false

  GENESIS_HASH = ("0" * 64).freeze
  EVENT_TYPES = %w[request refusal access_request decision approval launch revoke].freeze
  OUTCOMES = %w[allowed refused approved rejected recorded].freeze

  validates :sequence, presence: true, numericality: {only_integer: true, greater_than: 0}
  validates :event_type, presence: true, inclusion: {in: EVENT_TYPES}
  validates :actor, presence: true
  validates :outcome, presence: true, inclusion: {in: OUTCOMES}
  validates :details_json, presence: true
  validates :prev_hash, presence: true, format: {with: /\A[0-9a-f]{64}\z/}
  validates :entry_hash, presence: true, format: {with: /\A[0-9a-f]{64}\z/}
  validates :created_at, presence: true

  before_destroy do
    raise ActiveRecord::ReadOnlyRecord, "audit_entries is append-only"
  end

  def readonly?
    persisted?
  end

  def details
    parsed = JSON.parse(details_json.to_s)
    parsed.is_a?(Hash) ? parsed : {}
  rescue JSON::ParserError
    {}
  end

  def canonical_payload
    JSON.generate(
      "sequence" => sequence,
      "event_type" => event_type,
      "session_id" => session_id,
      "actor" => actor,
      "capability" => capability,
      "action" => action,
      "outcome" => outcome,
      "details_json" => details_json,
      "prev_hash" => prev_hash,
      "created_at" => created_at
    )
  end

  def compute_hash
    Digest::SHA256.hexdigest(canonical_payload)
  end

  def to_api_hash
    {
      "sequence" => sequence,
      "event_type" => event_type,
      "session_id" => session_id,
      "actor" => actor,
      "capability" => capability,
      "action" => action,
      "outcome" => outcome,
      "details" => details,
      "prev_hash" => prev_hash,
      "entry_hash" => entry_hash,
      "created_at" => created_at
    }
  end
end
