require "socket"

class LoopbackProvisioner
  Request = Data.define(:method, :path, :headers, :body)

  attr_reader :origin, :requests, :replies

  def initialize(ssl_context: nil, &default_reply)
    @server = TCPServer.new("127.0.0.1", 0)
    listener = ssl_context ? OpenSSL::SSL::SSLServer.new(@server, ssl_context) : @server
    @origin = "#{ssl_context ? 'https' : 'http'}://127.0.0.1:#{@server.local_address.ip_port}"
    @requests = Queue.new
    @replies = Queue.new
    @thread = Thread.new do
      loop do
        socket = begin
          listener.accept
        rescue OpenSSL::SSL::SSLError, Errno::ECONNRESET
          next
        rescue IOError
          break
        end
        begin
          line = socket.gets
          next unless line
          method, path = line.split
          headers = {}
          while (line = socket.gets) && line != "\r\n"
            key, value = line.split(":", 2)
            headers[key.downcase] = value.strip
          end
          body = socket.read(Integer(headers.fetch("content-length", 0)))
          parsed_body = if body.empty?
            nil
          elsif headers["content-type"]&.include?("application/octet-stream")
            body
          else
            JSON.parse(body)
          end
          request = Request.new(method, path, headers, parsed_body)
          @requests << request
          reply = @replies.empty? ? default_reply : @replies.pop
          status, content, extra_headers = reply.call(request)
          next unless status
          headers = {"Content-Type" => "application/json", "Content-Length" => content.bytesize, "Connection" => "close"}
          headers.merge!(extra_headers) if extra_headers
          wire_headers = headers.map { |key, value| "#{key}: #{value}\r\n" }.join
          socket.write("HTTP/1.1 #{status}\r\n#{wire_headers}\r\n#{content}")
        rescue OpenSSL::SSL::SSLError, Errno::ECONNRESET, Errno::EPIPE
          raise unless ssl_context
        ensure
          socket.close
        end
      end
    end
  end

  def stop
    @server.close
    @thread.value
  end
end
