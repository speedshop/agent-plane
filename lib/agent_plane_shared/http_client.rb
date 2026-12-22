# frozen_string_literal: true

require "httpx"
require "json"
require "logger"
require "socket"
require "uri"
require_relative "bounded_http1"

module AgentPlaneShared
  class HttpClient
    DEFAULT_CONNECT_TIMEOUT = 3
    DEFAULT_TOTAL_TIMEOUT = 25
    DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
    DEFAULT_RETRY_DELAYS = [0.2, 0.4, 0.8, 1.2].freeze
    RETRYABLE_STATUSES = [502, 503, 504].freeze

    class Error < StandardError; end
    class TransportError < Error; end
    class PreConnectError < TransportError; end
    class ResponseTooLargeError < Error; end
    class InvalidResponseError < Error; end

    class Response
      attr_reader :status, :body, :headers

      def initialize(status:, body:, headers: {})
        @status = status
        @body = body
        @headers = headers
      end

      def to_s
        @body
      end

      def success?
        @status.between?(200, 299)
      end

      def content_type
        @headers["content-type"].to_s.split(";", 2).first
      end

      def json(allow_comments: false, allow_duplicate_key: false, max_nesting: 4)
        utf8 = @body.dup.force_encoding(Encoding::UTF_8)
        raise InvalidResponseError, "response body is not valid UTF-8" unless utf8.valid_encoding?

        JSON.parse(utf8, allow_comments: allow_comments, allow_duplicate_key: allow_duplicate_key, max_nesting: max_nesting)
      rescue JSON::ParserError => error
        raise InvalidResponseError, error.message
      end
    end

    def initialize(
      base_url: nil,
      socket: nil,
      auth_header: nil,
      default_headers: {},
      connect_timeout: DEFAULT_CONNECT_TIMEOUT,
      total_timeout: DEFAULT_TOTAL_TIMEOUT,
      max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
      retry_delays: DEFAULT_RETRY_DELAYS,
      ssl: {},
      disable_proxy: false,
      resolver_class: nil,
      response_class: nil,
      debug_level: nil,
      debug: nil,
      body_threshold_size: nil,
      bounded: true,
      ip_families: [Socket::AF_INET]
    )
      @base_url = base_url
      @socket = socket
      @auth_header = auth_header
      @default_headers = default_headers.dup.freeze
      @connect_timeout = connect_timeout
      @total_timeout = total_timeout
      @max_response_bytes = max_response_bytes
      @retry_delays = Array(retry_delays).freeze
      @ssl = ssl.dup.freeze
      @disable_proxy = disable_proxy
      @resolver_class = resolver_class
      @response_class = response_class
      @debug_level = debug_level
      @debug = debug
      @body_threshold_size = body_threshold_size
      @bounded = bounded
      @ip_families = ip_families
    end

    def json_request(
      method,
      path,
      body: nil,
      headers: {},
      idempotent: false,
      retry_statuses: RETRYABLE_STATUSES,
      timeout: nil,
      max_response_bytes: nil,
      authorization: :default,
      stream: false,
      bounded: nil,
      disable_proxy: nil,
      resolver_class: nil,
      response_class: nil
    )
      payload = if body.nil?
        nil
      elsif body.is_a?(String)
        body
      else
        JSON.generate(body)
      end

      request_headers = {"Content-Type" => "application/json"}.merge(headers)
      execute(
        method,
        path,
        body: payload,
        headers: request_headers,
        idempotent: idempotent,
        retry_statuses: retry_statuses,
        timeout: timeout,
        max_response_bytes: max_response_bytes,
        authorization: authorization,
        stream: stream,
        bounded: bounded,
        disable_proxy: disable_proxy,
        resolver_class: resolver_class,
        response_class: response_class
      )
    end

    def raw_request(
      method,
      path,
      body: nil,
      headers: {},
      idempotent: false,
      retry_statuses: RETRYABLE_STATUSES,
      timeout: nil,
      max_response_bytes: nil,
      authorization: :default,
      stream: false,
      bounded: nil,
      disable_proxy: nil,
      resolver_class: nil,
      response_class: nil
    )
      execute(
        method,
        path,
        body: body,
        headers: headers,
        idempotent: idempotent,
        retry_statuses: retry_statuses,
        timeout: timeout,
        max_response_bytes: max_response_bytes,
        authorization: authorization,
        stream: stream,
        bounded: bounded,
        disable_proxy: disable_proxy,
        resolver_class: resolver_class,
        response_class: response_class
      )
    end

    private

    def execute(
      method,
      path,
      body:,
      headers:,
      idempotent:,
      retry_statuses:,
      timeout:,
      max_response_bytes:,
      authorization:,
      stream:,
      bounded:,
      disable_proxy:,
      resolver_class:,
      response_class:
    )
      url = resolve_url(path)
      use_bounded = bounded.nil? ? @bounded : bounded
      limit = max_response_bytes || @max_response_bytes
      request_headers = build_headers(headers, authorization: authorization, bounded: use_bounded)
      session_options = build_session_options(
        timeout: timeout,
        max_response_bytes: limit,
        bounded: use_bounded,
        disable_proxy: disable_proxy.nil? ? @disable_proxy : disable_proxy,
        resolver_class: resolver_class.nil? ? @resolver_class : resolver_class,
        response_class: response_class.nil? ? @response_class : response_class,
        headers: request_headers
      )

      attempt = 0
      loop do
        response = perform_once(
          method,
          url,
          body: body,
          session_options: session_options,
          disable_proxy: disable_proxy.nil? ? @disable_proxy : disable_proxy,
          stream: stream,
          max_response_bytes: limit
        )
        if idempotent && retry_statuses.include?(response.status) && (delay = @retry_delays[attempt])
          attempt += 1
          sleep(delay)
          next
        end
        return response
      rescue PreConnectError
        if idempotent && (delay = @retry_delays[attempt])
          attempt += 1
          sleep(delay)
          next
        end
        raise
      end
    end

    def perform_once(method, url, body:, session_options:, disable_proxy:, stream:, max_response_bytes:)
      session = nil
      reply = nil
      client = disable_proxy ? HTTPX.plugin(:proxy) : HTTPX
      client = client.plugin(:stream) if stream
      session = client.with(**session_options)

      request_options = {}
      request_options[:body] = body unless body.nil?

      if stream
        stream_reply = session.request(method, url, stream: true, **request_options)
        bytes = +"".b
        begin
          stream_reply.each do |chunk|
            if max_response_bytes && bytes.bytesize + chunk.bytesize > max_response_bytes
              raise ResponseTooLargeError, "response exceeded #{max_response_bytes} bytes"
            end
            bytes << chunk
          end
          reply = stream_reply.request.response
        rescue HTTPX::HTTPError => error
          reply = error.response
        end
        Response.new(status: reply.status, body: bytes, headers: normalize_headers(reply.headers))
      else
        reply = session.request(method, url, **request_options)
        if reply.is_a?(HTTPX::ErrorResponse)
          raise_transport_error(reply.error)
        end
        Response.new(status: reply.status, body: reply.to_s, headers: normalize_headers(reply.headers))
      end
    rescue ResponseTooLargeError, TransportError
      raise
    rescue HTTPX::ConnectionError, Errno::ECONNREFUSED, Errno::ENOENT, Errno::ECONNRESET => error
      raise PreConnectError, error.message
    rescue HTTPX::Error, SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError => error
      raise TransportError, error.message
    ensure
      reply&.close if reply.respond_to?(:close)
      session&.close
    end

    def resolve_url(path)
      text = path.to_s
      return text if text.start_with?("http://", "https://")
      return text if @base_url.nil?

      base = @base_url.to_s
      return base if text.empty?
      return URI.parse(base).merge(text).to_s if text.start_with?("/")

      "#{base.chomp("/")}/#{text}"
    end

    def build_headers(extra_headers, authorization:, bounded:)
      headers = {
        "Accept" => "application/json",
        "Connection" => "close"
      }
      headers["Accept-Encoding"] = "identity" if bounded
      headers.merge!(@default_headers)

      auth_value = resolve_authorization(authorization)
      headers["Authorization"] = auth_value if auth_value && !auth_value.empty?

      extra_headers.each do |key, value|
        headers[key.to_s] = value
      end
      headers
    end

    def resolve_authorization(authorization)
      return authorization unless authorization == :default
      return nil if @auth_header.nil?

      @auth_header.respond_to?(:call) ? @auth_header.call : @auth_header
    end

    def build_session_options(timeout:, max_response_bytes:, bounded:, disable_proxy:, resolver_class:, response_class:, headers:)
      options = {
        debug_redact: true,
        ssl: @ssl.merge(alpn_protocols: ["http/1.1"]),
        timeout: normalize_timeout(timeout),
        headers: headers
      }

      if @socket
        options[:transport] = "unix"
        options[:addresses] = [@socket]
      elsif @ip_families
        options[:ip_families] = @ip_families
      end

      if bounded
        options[:http1_class] = BoundedHttp1
        options[:decompress_response_body] = false
        options[:max_response_body_size] = max_response_bytes if max_response_bytes
        options[:body_threshold_size] = @body_threshold_size unless @body_threshold_size.nil?
      end

      if disable_proxy
        options[:proxy] = {uri: "http://proxy-disabled.invalid", no_proxy: "*"}
      end

      options[:resolver_class] = resolver_class if resolver_class
      options[:response_class] = response_class if response_class
      options[:debug_level] = @debug_level unless @debug_level.nil?
      options[:debug] = @debug unless @debug.nil?
      options
    end

    def normalize_timeout(timeout)
      case timeout
      when nil
        {connect_timeout: @connect_timeout, total_request_timeout: @total_timeout}
      when Numeric
        {connect_timeout: [@connect_timeout, timeout].min, total_request_timeout: timeout}
      when Hash
        {connect_timeout: @connect_timeout, total_request_timeout: @total_timeout}.merge(timeout)
      else
        raise ArgumentError, "unsupported timeout: #{timeout.inspect}"
      end
    end

    def normalize_headers(raw_headers)
      return {} unless raw_headers

      result = {}
      raw_headers.each do |key, value|
        result[key.to_s.downcase] = value
      end
      result
    end

    def raise_transport_error(error)
      if retryable_connect_error?(error)
        raise PreConnectError, error.message
      end

      raise TransportError, error ? error.message : "HTTP transport error"
    end

    def retryable_connect_error?(error)
      return false unless error

      error.is_a?(HTTPX::ConnectionError) ||
        error.is_a?(Errno::ECONNREFUSED) ||
        error.is_a?(Errno::ENOENT) ||
        error.is_a?(Errno::ECONNRESET) ||
        (error.respond_to?(:cause) && retryable_connect_error?(error.cause))
    end
  end
end

HttpClient = AgentPlaneShared::HttpClient
