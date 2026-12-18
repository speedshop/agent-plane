# frozen_string_literal: true

class ClientToolBroker
  DEFAULT_TIMEOUT_SECONDS = 20
  DEFAULT_SUBSCRIBER_TTL_SECONDS = 60

  Entry = Struct.new(:mutex, :cond, :done, :result, :error, keyword_init: true)
  Subscriber = Struct.new(:client_id, :expires_at, keyword_init: true)

  @lock = Mutex.new
  @pending = {}
  @subscribers = {}

  class << self
    def touch_subscriber(session_id:, client_id: nil, ttl: DEFAULT_SUBSCRIBER_TTL_SECONDS)
      sid = session_id.to_s
      cid = client_id.to_s.strip
      cid = "default" if cid.empty?
      expires_at = Process.clock_gettime(Process::CLOCK_MONOTONIC) + ttl
      @lock.synchronize do
        @subscribers[sid] = Subscriber.new(client_id: cid, expires_at: expires_at)
      end
      cid
    end

    def clear_subscribers(session_id:)
      @lock.synchronize { @subscribers.delete(session_id.to_s) }
    end

    def active_client_id(session_id:)
      sid = session_id.to_s
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      @lock.synchronize do
        sub = @subscribers[sid]
        return nil unless sub
        if sub.expires_at <= now
          @subscribers.delete(sid)
          return nil
        end
        sub.client_id
      end
    end

    def has_subscriber?(session_id:)
      !active_client_id(session_id: session_id).nil?
    end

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
