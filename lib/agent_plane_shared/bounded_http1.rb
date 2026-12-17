require "httpx"

class BoundedHttp1 < HTTPX::Connection::HTTP1
  def initialize(buffer, pending, options)
    super
    @remaining = options.max_response_body_size + 16 * 1024
  end

  def <<(data)
    @remaining -= data.bytesize
    raise HTTPX::Error, "response wire limit exceeded" if @remaining.negative?
    super
  end
end
