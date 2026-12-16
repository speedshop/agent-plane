require "json"

class SessionTranscript < ActiveRecord::Base
  ROLES = %w[user assistant system tool event].freeze
  MAX_APPEND_ATTEMPTS = 5

  validates :session_id, :broker_id, :owner, :role, :ciphertext, :key_fingerprint, presence: true
  validates :role, inclusion: {in: ROLES}
  validates :sequence, numericality: {only_integer: true, greater_than_or_equal_to: 0}

  before_update { raise ActiveRecord::ReadOnlyRecord, "Session transcripts are append-only" }
  before_destroy { raise ActiveRecord::ReadOnlyRecord, "Session transcripts are append-only" }

  def readonly?
    persisted?
  end

  def self.append!(placement:, role:, content:, invocation_id: nil, harness: nil)
    encrypted = TranscriptCipher.encrypt(JSON.generate({"content" => content}))
    fingerprint = TranscriptCipher.key_fingerprint
    attempts = 0

    begin
      transaction do
        next_sequence = where(session_id: placement.session_id).maximum(:sequence).to_i + 1
        create!(
          session_id: placement.session_id,
          broker_id: placement.broker_id,
          owner: placement.owner,
          sequence: next_sequence,
          role: role,
          harness: harness || placement.harness,
          invocation_id: invocation_id,
          ciphertext: encrypted,
          key_fingerprint: fingerprint
        )
      end
    rescue ActiveRecord::RecordNotUnique
      attempts += 1
      raise if attempts >= MAX_APPEND_ATTEMPTS

      retry
    end
  end

  def self.read_for(session_id:, owner: nil, broker_id: nil)
    scope = where(session_id: session_id)
    scope = scope.where(owner: owner) unless owner.nil?
    scope = scope.where(broker_id: broker_id) unless broker_id.nil?
    scope.order(:sequence).map(&:as_api_json)
  end

  def self.copy_to_fork!(source_session_id:, target_placement:)
    source_entries = where(
      session_id: source_session_id,
      owner: target_placement.owner,
      broker_id: target_placement.broker_id
    ).order(:sequence).to_a
    return 0 if source_entries.empty?

    fingerprint = TranscriptCipher.key_fingerprint
    encrypted_entries = source_entries.map do |entry|
      [entry, TranscriptCipher.encrypt(JSON.generate({"content" => entry.decrypted_content}))]
    end

    transaction do
      next_sequence = where(session_id: target_placement.session_id).maximum(:sequence).to_i
      encrypted_entries.each do |entry, encrypted|
        next_sequence += 1
        create!(
          session_id: target_placement.session_id,
          broker_id: target_placement.broker_id,
          owner: target_placement.owner,
          sequence: next_sequence,
          role: entry.role,
          harness: entry.harness || target_placement.harness,
          invocation_id: entry.invocation_id,
          ciphertext: encrypted,
          key_fingerprint: fingerprint
        )
      end
    end

    source_entries.size
  end

  def decrypted_content
    parsed = JSON.parse(TranscriptCipher.decrypt(ciphertext))
    parsed.is_a?(Hash) && parsed.key?("content") ? parsed["content"] : parsed
  rescue JSON::ParserError
    raise TranscriptCipher::DecryptionError, "Failed to parse decrypted transcript payload"
  end

  def as_api_json
    {
      "sequence" => sequence,
      "role" => role,
      "harness" => harness,
      "invocation_id" => invocation_id,
      "content" => decrypted_content,
      "created_at" => created_at&.utc&.iso8601(6)
    }
  end
end
