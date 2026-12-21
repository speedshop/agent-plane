# frozen_string_literal: true

require "httpx"

class BoundedHttp1 < HTTPX::Connection::HTTP1
  def initialize(buffer, pending, options)
    super
    @parser = Parser.new(self, options)
    @remaining = options.max_response_body_size + 16 * 1024
  end

  def <<(data)
    @remaining -= data.bytesize
    raise HTTPX::Error, "response wire limit exceeded" if @remaining.negative?
    super
  end

  class Parser < HTTPX::Parser::HTTP1
    def initialize(observer, options)
      super(observer, options.max_response_headers, options.max_response_header_value_size)
      @max_body_size = options.max_response_body_size
    end

    private

    def prepare_data(headers)
      super
      if @buffer.is_a?(HTTPX::Transcoder::Chunker::Decoder)
        @buffer = ChunkDecoder.new(@buffer.to_s, @_has_trailers, @max_body_size)
      end
    end
  end

  class ChunkDecoder < HTTPX::Transcoder::Chunker::Decoder
    def initialize(buffer, trailers, max_body_size)
      super(buffer, trailers)
      @remaining = @max_body_size = max_body_size
    end

    def each
      super
      if @state == :length && @buffer.bytesize > @max_body_size
        raise HTTPX::Error, "maximum chunk size line length exceeded"
      end
    end

    private

    def nextstate(state)
      if state == :data
        @remaining -= @chunk_length
        raise HTTPX::Error, "maximum response body size exceeded" if @remaining.negative?
      end
      super
    end
  end
end
