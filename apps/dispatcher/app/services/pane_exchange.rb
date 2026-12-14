require "base64"
require "httpx"

class PaneExchange
  class Invalid < StandardError; end
  class Unavailable < StandardError; end

  LIMIT = 64 * 1024
  MAX_OFFSET = 2**64 - 1
  attr_reader :harness_id

  def initialize(io)
    raw = io.read(LIMIT + 1)
    raise Invalid if !raw || raw.bytesize > LIMIT
    body = JSON.parse(raw, allow_duplicate_key: false, max_nesting: 2)
    raise Invalid unless body.is_a?(Hash) && body.keys.sort == %w[eof harness_id input offset]

    @harness_id = body.delete("harness_id")
    @offset = body["offset"]
    unless @harness_id.is_a?(String) && OperatorJws::ID.match?(@harness_id) &&
        (@offset.nil? || offset?(@offset)) && [true, false].include?(body["eof"]) && binary?(body["input"])
      raise Invalid
    end
    @request = body
  rescue JSON::ParserError
    raise Invalid
  end

  def call(socket, token, pane_url: nil)
    transport, endpoint =
      if socket
        [{transport: "unix", addresses: [socket]}, "http://localhost/v1/harnesses/#{harness_id}/pane"]
      elsif pane_url
        [{ssl: {alpn_protocols: ["http/1.1"]}}, "#{pane_url.to_s.chomp("/")}/v1/harnesses/#{harness_id}/pane"]
      else
        raise Unavailable
      end
    session = HTTPX.with(**transport, debug_redact: true,
      timeout: {connect_timeout: 2, total_request_timeout: 7},
      max_response_body_size: LIMIT, http1_class: BoundedHttp1, decompress_response_body: false,
      headers: {"Authorization" => "Bearer #{token}", "Accept-Encoding" => "identity", "Connection" => "close"})
    response = session.post(endpoint, json: @request)
    raise Unavailable if response.is_a?(HTTPX::ErrorResponse)
    raise HostedPlacement::Conflict if [409, 410].include?(response.status)
    raise Unavailable unless response.status == 200
    frame = JSON.parse(response.to_s, allow_duplicate_key: false, max_nesting: 2)
    raise Unavailable unless frame.is_a?(Hash) && frame.keys.sort == %w[closed data offset]
    offset, data, closed = frame.values_at("offset", "data", "closed")
    raise Unavailable unless offset?(offset) && binary?(data) && [true, false].include?(closed)
    count = Base64.urlsafe_decode64(data).bytesize
    raise Unavailable if count > 32768 || offset < count || (@offset && offset - count != @offset)
    frame
  rescue HTTPX::Error, SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError, JSON::ParserError
    raise Unavailable
  ensure
    response&.close
    session&.close
  end

  private

  def offset?(offset)
    offset.is_a?(Integer) && offset.between?(0, MAX_OFFSET)
  end

  def binary?(value)
    value.is_a?(String) && /\A[A-Za-z0-9_-]*\z/.match?(value) &&
      Base64.urlsafe_encode64(Base64.urlsafe_decode64(value), padding: false) == value
  rescue ArgumentError
    false
  end
end
