# frozen_string_literal: true

class ClientToolBroker
  DEFAULT_TIMEOUT_SECONDS = 20

  Entry = Struct.new(:mutex, :cond, :done, :result, :error, keyword_init: true)

  @lock = Mutex.new
  @pending = {}

  class << self
    def register(session_id:, call_id:)
      key = [session_id.to_s, call_id.to_s]
      entry = Entry.new(mutex: Mutex.new, cond: ConditionVariable.new, done: false)
      @lock.synchronize { @pending[key] = entry }
      entry
    end

    def wait(session_id:, call_id:, timeout: DEFAULT_TIMEOUT_SECONDS)
      key = [session_id.to_s, call_id.to_s]
      entry = @lock.synchronize { @pending[key] }
      return {error: "client_tool_not_registered"} unless entry

      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      entry.mutex.synchronize do
        until entry.done
          remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          break if remaining <= 0
          entry.cond.wait(entry.mutex, remaining)
        end
        if entry.done
          entry.error ? {error: entry.error} : {result: entry.result}
        else
          {error: "client_tool_timeout"}
        end
      end
    ensure
      @lock.synchronize { @pending.delete(key) }
    end

    def complete(session_id:, call_id:, result: nil, error: nil)
      key = [session_id.to_s, call_id.to_s]
      entry = @lock.synchronize { @pending.delete(key) }
      return false unless entry

      entry.mutex.synchronize do
        entry.done = true
        entry.result = result
        entry.error = error
        entry.cond.broadcast
      end
      true
    end
  end
end
