class CodexTurnStateStore
  MAX_ENTRIES = 1024
  TTL_SECONDS = 3600
  MAX_VALUE_BYTES = 1024
  VALID_VALUE_PATTERN = /\A[\x21-\x7E]{1,#{MAX_VALUE_BYTES}}\z/

  @mutex = Mutex.new
  @entries = {}

  class << self
    def fetch(session_id)
      key = normalize_session_id(session_id)
      return nil unless key

      now = monotonic_now
      @mutex.synchronize do
        entry = @entries.delete(key)
        return nil unless entry
        return nil if now > entry[:expires_at]

        @entries[key] = entry
        entry[:value]
      end
    end

    def write(session_id, raw_value)
      key = normalize_session_id(session_id)
      return nil unless key

      value = sanitize_value(raw_value)
      return nil unless value

      now = monotonic_now
      @mutex.synchronize do
        @entries.delete(key)
        prune_locked(now) if @entries.size >= MAX_ENTRIES
        @entries.shift while @entries.size >= MAX_ENTRIES
        @entries[key] = {value: value.freeze, expires_at: now + TTL_SECONDS}.freeze
        value
      end
    end

    def clear!
      @mutex.synchronize { @entries.clear }
    end

    private

    def normalize_session_id(session_id)
      return nil if session_id.nil?

      key = session_id.to_s.strip
      key.empty? ? nil : key
    end

    def sanitize_value(raw_value)
      return nil if raw_value.nil?

      candidate = Array(raw_value).last.to_s
      return nil if candidate.empty? || candidate.bytesize > MAX_VALUE_BYTES
      return nil unless VALID_VALUE_PATTERN.match?(candidate)

      candidate
    end

    def prune_locked(now)
      @entries.delete_if { |_k, entry| now > entry[:expires_at] }
    end

    def monotonic_now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
