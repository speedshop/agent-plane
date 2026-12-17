require "base64"
require "json"
require "openssl"

module CompactJws
  HEADER = {"alg" => "EdDSA", "typ" => "JWT"}.freeze
  MAX_LAUNCH_BYTES = 48 * 1024
  SEGMENT = /\A[A-Za-z0-9_-]+\z/

  class Invalid < StandardError; end

  def self.verify(token, key, type: "JWT", allow_comments: true)
    raise Invalid unless token.is_a?(String) && token.bytesize <= MAX_LAUNCH_BYTES

    parts = token.split(".", -1)
    raise Invalid unless parts.size == 3 && parts.all? { |part| SEGMENT.match?(part) }

    header, payload, signature = parts.map { |part| Base64.urlsafe_decode64(part) }
    raise Invalid unless signature.bytesize == 64 && key.verify(nil, signature, parts.first(2).join("."))
    raise Invalid unless parse_json(header, allow_comments: allow_comments) == HEADER.merge("typ" => type)

    parse_json(payload, allow_comments: allow_comments)
  rescue ArgumentError, JSON::ParserError, OpenSSL::PKey::PKeyError
    raise Invalid
  end

  def self.sign(payload, key, type: "JWT")
    input = [HEADER.merge("typ" => type), payload].map { |object| encode(JSON.generate(object)) }.join(".")
    "#{input}.#{encode(key.sign(nil, input))}"
  end

  def self.parse_json(json, allow_comments: true, max_nesting: 4)
    JSON.parse(json, allow_comments: allow_comments, allow_duplicate_key: false, max_nesting: max_nesting)
  end

  def self.encode(bytes)
    Base64.urlsafe_encode64(bytes, padding: false)
  end
  private_class_method :encode
end
