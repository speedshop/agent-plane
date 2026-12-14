require "httpx"

class InferenceStream
  class Interrupted < StandardError; end
  class Revoked < Interrupted; end

  module LeaseTimer
    attr_writer :guard

    def next_tick
      @alarm ||= after(@guard.call) { @alarm = nil }
      super
    end
  end

  class Connection < HTTPX::Connection
    private

    def purge_after_closed
      io.socket&.close if io&.state == :idle
      super
    end
  end

  class Transport < HTTPX.plugin(:stream).class
    attr_accessor :guard

    private

    def receive_requests(requests, selector)
      guard.call
      selector.extend(LeaseTimer).guard = guard
      deadline = selector.after(CONNECT_TIMEOUT) { raise Interrupted }
      requests.fetch(0).on(:headers) { deadline.cancel }
      super
    ensure
      deadline&.cancel
      selector.each_connection.to_a.each { |connection| connection.force_close(true) }
    end
  end

  CONNECT_TIMEOUT = 5
  MAX_RESPONSE = 16 * 1024 * 1024
  THREADS = [ENV.fetch("RAILS_MAX_THREADS", "5"), ENV["PUMA_MAX_THREADS"] || ENV["MAX_THREADS"] || "5"].map { |n| Integer(n, 10) }.min
  SLOTS = SizedQueue.new([1, (THREADS - 1) / 2].max)

  def self.reserve(settings, route, ticket, model)
    return unless THREADS >= 3 && SLOTS.push(true, timeout: 0)
    begin
      call = InferenceCall.consume!(settings, route, ticket, model)
      stream = new(call, settings)
    ensure
      SLOTS.pop unless stream
    end
  end

  def initialize(call, settings)
    @call = call
    @settings = settings
    @provider = InferenceCall.provider_for!(settings, call.harness_id, call.route, call.model_id)
    @events = SizedQueue.new(4)
    @parser = InferenceEvents.new(call.route)
    @outcome = "interrupted"
  end

  def harness_id = @call.harness_id

  def open(data)
    data["model"] = @provider.model
    data["stream_options"] = {"include_usage" => true} if @call.route == "chat/completions"
    @worker = Thread.new { receive(data) }
    @first = @events.pop
    return true if @first
    close
    false
  end

  def each
    event = @first
    checked_at = nil
    while event
      now = Time.now.to_i
      if checked_at != now
        active_lease!
        checked_at = now
      end
      raise Revoked if @outcome == "revoked" || now >= @expires_at
      yield event
      event = @events.pop
    end
    @worker.value
    raise Interrupted unless @parser.complete? && @outcome == "interrupted"
    @outcome = "completed"
  rescue Revoked
    @outcome = "revoked"
    raise IOError, "inference stream revoked", cause: nil
  rescue Interrupted
    raise IOError, "inference stream interrupted", cause: nil
  ensure
    close
  end

  def close
    return if @closed
    @closed = true
    begin
      @events.close
      @worker&.value
      @call.update!(finished_at: Time.now, outcome: @outcome, **@parser.usage)
      Rails.logger.info("inference #{@outcome} session_id=#{@call.session_id} request=#{@call.id}")
    ensure
      SLOTS.pop
    end
  end

  private

  def active_lease!
    HarnessLease.with_connection do
      HarnessLease.uncached do
        InferenceCall.active!(@settings, harness_id, @call.route, @call.model_id, Time.now.to_i)
      end
    end
  rescue InferenceCall::Forbidden
    raise Revoked
  end

  def guard
    raise Interrupted if @events.closed?
    @expires_at = active_lease!.expires_at
    remaining = @expires_at - Time.now.to_f
    raise Revoked unless remaining.positive?
    [remaining, 2].min
  end

  def receive(data)
    headers = {"Accept" => "text/event-stream", "Accept-Encoding" => "identity", "Connection" => "close"}
    headers.merge!(@provider.headers)
    session = Transport.new(headers: headers, connection_class: Connection, http1_class: BoundedHttp1, debug: Logger.new(nil),
      ssl: {alpn_protocols: ["http/1.1"]}, timeout: {connect_timeout: CONNECT_TIMEOUT, total_request_timeout: 240},
      max_response_body_size: MAX_RESPONSE, decompress_response_body: false)
    session.guard = method(:guard)
    stream = session.post(@provider.url, json: data, stream: true)
    stream.request.on(:response_started) do |response|
      next if response.is_a?(HTTPX::ErrorResponse)
      unless response.status == 200 &&
          response.headers["content-type"].to_s.split(";").first == "text/event-stream"
        raise Interrupted
      end
    end
    stream.each do |chunk|
      @parser.feed(chunk) do |event|
        raise Revoked if Time.now.to_i >= @expires_at
        raise Interrupted if @provider.disclosed_in?(event)
        raise Interrupted unless @events.push(event, timeout: 2)
      end
    end
    raise Interrupted unless @parser.complete?
  rescue Revoked
    @outcome = "revoked"
  rescue HTTPX::Error, SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError, Interrupted, JSON::ParserError
    @outcome = "upstream_error" unless @events.closed?
  ensure
    @events.close
  end
end
