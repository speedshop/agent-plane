require "digest"
require "json"
require "time"

class AuditLog
  REDACTED = "[REDACTED]".freeze

  SENSITIVE_KEY_PATTERN = /
    \b(?:
      authorization|
      auth_header|
      token|
      secret|
      password|
      passwd|
      api[_-]?key|
      private[_-]?key|
      access[_-]?key|
      refresh[_-]?token|
      client[_-]?secret|
      bearer|
      credential|
      cookie|
      sealed|
      pane_token|
      model_token|
      mcp_token|
      stand_in_token|
      signed_lease|
      launch|
      proof|
      ticket
    )\b
  /ix

  SENSITIVE_VALUE_PATTERNS = [
    [/\bBearer\s+\S+/i, "Bearer #{REDACTED}"],
    [/\bBasic\s+\S+/i, "Basic #{REDACTED}"],
    [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/, REDACTED],
    [/\bgithub_pat_[A-Za-z0-9_]{10,}\b/, REDACTED],
    [/\bgh[pousr]_[A-Za-z0-9_]{10,}\b/, REDACTED],
    [/\bsk-[A-Za-z0-9_-]{10,}\b/, REDACTED],
    [/\bya29\.[A-Za-z0-9._-]{10,}\b/, REDACTED],
    [/\bAIza[0-9A-Za-z_-]{20,}\b/, REDACTED],
    [/\bAKIA[0-9A-Z]{16}\b/, REDACTED],
    [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/, REDACTED]
  ].freeze

  def self.record!(event_type:, session_id: nil, actor: "broker", capability: nil, action: nil, outcome: "recorded", details: {})
    return nil unless table_ready?

    clean_details = scrub(details.is_a?(Hash) ? details : {"value" => details})
    details_json = canonical_json(clean_details)
    clean_actor = scrub_string(actor.to_s.presence || "broker")
    clean_capability = capability.nil? ? nil : scrub_string(capability.to_s)
    clean_action = action.nil? ? nil : scrub_string(action.to_s)
    clean_session = session_id.nil? ? nil : scrub_string(session_id.to_s).presence

    # EXTERNAL: Rely on SQLite's BEGIN IMMEDIATE write lock (via materialize_transactions)
    # rather than an in-process Ruby Mutex. A separate Ruby Mutex outside the DB
    # transaction creates a lock-order deadlock whenever another thread calls
    # AuditLog.record! from inside an active transaction (e.g. req.with_lock).
    retries = 0
    begin
      AuditEntry.transaction do
        AuditEntry.with_connection(&:materialize_transactions)
        last = AuditEntry.order(sequence: :desc).first
        seq = last ? last.sequence + 1 : 1
        prev_hash = last ? last.entry_hash : AuditEntry::GENESIS_HASH
        created_at = Time.now.utc.iso8601(6)

        entry = AuditEntry.new(
          sequence: seq,
          event_type: event_type.to_s,
          session_id: clean_session,
          actor: clean_actor,
          capability: clean_capability,
          action: clean_action,
          outcome: outcome.to_s,
          details_json: details_json,
          prev_hash: prev_hash,
          created_at: created_at
        )
        entry.entry_hash = entry.compute_hash
        entry.save!
        entry
      end
    rescue ActiveRecord::RecordNotUnique
      retries += 1
      retry if retries < 3
      raise
    end
  end

  def self.verify_chain!
    return {valid: true, count: 0, head_hash: AuditEntry::GENESIS_HASH} unless table_ready?

    expected_seq = 1
    expected_prev = AuditEntry::GENESIS_HASH
    count = 0
    head_hash = AuditEntry::GENESIS_HASH

    AuditEntry.order(sequence: :asc).each do |entry|
      if entry.sequence != expected_seq
        return {
          valid: false,
          broken_at_sequence: entry.sequence,
          expected_sequence: expected_seq,
          reason: "sequence_gap",
          count: count
        }
      end

      if entry.prev_hash != expected_prev
        return {
          valid: false,
          broken_at_sequence: entry.sequence,
          reason: "prev_hash_mismatch",
          count: count
        }
      end

      if entry.entry_hash != entry.compute_hash
        return {
          valid: false,
          broken_at_sequence: entry.sequence,
          reason: "entry_hash_mismatch",
          count: count
        }
      end

      expected_prev = entry.entry_hash
      head_hash = entry.entry_hash
      expected_seq += 1
      count += 1
    end

    {valid: true, count: count, head_hash: head_hash}
  end

  def self.scrub(value)
    case value
    when Hash
      value.each_with_object({}) do |(k, v), acc|
        key = k.to_s
        acc[key] = sensitive_key?(key) ? REDACTED : scrub(v)
      end
    when Array
      value.map { |item| scrub(item) }
    when String
      scrub_string(value)
    when Numeric, TrueClass, FalseClass, NilClass
      value
    else
      scrub_string(value.to_s)
    end
  end

  def self.sensitive_key?(key)
    SENSITIVE_KEY_PATTERN.match?(key.to_s)
  end

  def self.scrub_string(str)
    result = str.dup
    SENSITIVE_VALUE_PATTERNS.each do |pattern, replacement|
      result.gsub!(pattern, replacement)
    end
    result
  end

  def self.canonical_json(obj)
    JSON.generate(deep_sort_keys(obj))
  end

  def self.deep_sort_keys(obj)
    case obj
    when Hash
      obj.keys.map(&:to_s).sort.each_with_object({}) do |key, acc|
        raw = obj.key?(key) ? obj[key] : obj[key.to_sym]
        acc[key] = deep_sort_keys(raw)
      end
    when Array
      obj.map { |item| deep_sort_keys(item) }
    else
      obj
    end
  end

  def self.table_ready?
    ActiveRecord::Base.connection.data_source_exists?("audit_entries")
  rescue ActiveRecord::ActiveRecordError
    false
  end
end
