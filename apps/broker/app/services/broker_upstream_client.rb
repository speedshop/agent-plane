# frozen_string_literal: true

require "base64"
require "ipaddr"
require "net/http"
require "socket"
require "uri"

class BrokerUpstreamClient
  class Error < StandardError; end
  class BlockedTargetError < Error; end
  class UpstreamError < Error; end

  ALLOWED_METHODS = %w[GET POST PUT PATCH DELETE HEAD OPTIONS].freeze

  UNCONDITIONALLY_BLOCKED_CIDRS = [
    IPAddr.new("0.0.0.0/8"),
    IPAddr.new("169.254.0.0/16"),
    IPAddr.new("224.0.0.0/4"),
    IPAddr.new("240.0.0.0/4"),
    IPAddr.new("::/128"),
    IPAddr.new("fe80::/10"),
    IPAddr.new("ff00::/8")
  ].freeze

  LOOPBACK_CIDRS = [
    IPAddr.new("127.0.0.0/8"),
    IPAddr.new("::1/128")
  ].freeze

  PRIVATE_CIDRS = [
    IPAddr.new("10.0.0.0/8"),
    IPAddr.new("172.16.0.0/12"),
    IPAddr.new("192.168.0.0/16"),
    IPAddr.new("100.64.0.0/10"),
    IPAddr.new("fc00::/7")
  ].freeze

  CONNECT_FAILOVER_ERRORS = [
    Errno::ENETUNREACH,
    Errno::EHOSTUNREACH,
    Errno::EADDRNOTAVAIL,
    Errno::EAFNOSUPPORT,
    Errno::ECONNREFUSED,
    Net::OpenTimeout
  ].freeze

  Result = Data.define(:status, :headers, :body, :host)

  def self.request(
    method:,
    origin: nil,
    path: nil,
    url: nil,
    headers: {},
    body: nil,
    sealed_authorization: nil,
    auth_mode: "bearer",
    auth_header_name: "Authorization",
    sealed_header_line: nil,
    sealed_headers: nil,
    allow_private_ips: false,
    allow_loopback: BrokerSettings.current&.allow_loopback_upstreams? || false,
    open_timeout: 10,
    read_timeout: 30
  )
    normalized_method = method.to_s.strip.upcase
    unless ALLOWED_METHODS.include?(normalized_method)
      raise BlockedTargetError, "disallowed HTTP method"
    end

    uri = resolve_uri(origin: origin, path: path, url: url)
    validated_ips = validate_and_resolve_targets!(
      uri,
      allow_private_ips: allow_private_ips,
      allow_loopback: allow_loopback
    )

    req_class = Net::HTTP.const_get(normalized_method.capitalize)
    upstream_req = req_class.new(uri.request_uri)

    headers.each do |name, value|
      next if value.nil? || value.to_s.empty?
      upstream_req[name.to_s] = value.to_s
    end

    secrets_for_redaction = []

    if sealed_authorization.is_a?(SealedSecret)
      sealed_authorization.expose do |raw_auth|
        token_part = raw_auth.sub(/\ABearer\s+/i, "").strip
        secrets_for_redaction << token_part if token_part.bytesize >= 8
        secrets_for_redaction << raw_auth if raw_auth.bytesize >= 8 && raw_auth != token_part

        upstream_req[auth_header_name] = case auth_mode.to_s.downcase
        when "basic"
          "Basic #{Base64.strict_encode64("x-access-token:#{token_part}")}"
        when "raw_token"
          token_part
        else
          raw_auth
        end
      end
    end

    if sealed_header_line.is_a?(SealedSecret)
      sealed_header_line.expose do |raw_header|
        name, value = raw_header.split(":", 2)
        if name.present? && value.present?
          stripped_val = value.strip
          upstream_req[name.strip] = stripped_val
          token_part = stripped_val.sub(/\A\S+\s+/, "").strip
          secrets_for_redaction << stripped_val if stripped_val.bytesize >= 8
          secrets_for_redaction << token_part if token_part.bytesize >= 8 && token_part != stripped_val
        end
      end
    end

    if sealed_headers.is_a?(SealedSecret)
      sealed_headers.expose do |raw_json|
        parsed = JSON.parse(raw_json)
        if parsed.is_a?(Hash)
          parsed.each do |header_name, header_val|
            next unless header_name.is_a?(String) && header_val.is_a?(String)
            upstream_req[header_name] = header_val
            token_part = header_val.sub(/\A\S+\s+/, "").strip
            secrets_for_redaction << header_val if header_val.bytesize >= 8
            secrets_for_redaction << token_part if token_part.bytesize >= 8 && token_part != header_val
          end
        end
      end
    elsif sealed_headers.is_a?(Hash)
      sealed_headers.each do |header_name, sealed_val|
        next unless sealed_val.is_a?(SealedSecret)
        sealed_val.expose do |raw_val|
          upstream_req[header_name.to_s] = raw_val
          secrets_for_redaction << raw_val if raw_val.bytesize >= 8
        end
      end
    end

    upstream_req.body = body if body && !body.empty?

    http = open_validated_connection(uri, validated_ips, open_timeout: open_timeout, read_timeout: read_timeout)
    upstream_resp = begin
      http.request(upstream_req)
    ensure
      http.finish if http.started?
    end

    resp_body = redact_secrets(upstream_resp.body.to_s, secrets_for_redaction)

    resp_headers = {}
    upstream_resp.each_header { |k, v| resp_headers[k] = v }

    Result.new(
      status: upstream_resp.code.to_i,
      headers: resp_headers,
      body: resp_body,
      host: uri.hostname
    )
  rescue BlockedTargetError
    raise
  rescue URI::InvalidURIError
    raise BlockedTargetError, "invalid upstream URI"
  rescue SocketError, SystemCallError, IOError, Timeout::Error, OpenSSL::SSL::SSLError => e
    raise UpstreamError, "#{e.class}: #{e.message}"
  end

  def self.open_validated_connection(uri, validated_ips, open_timeout:, read_timeout:)
    last_error = nil
    validated_ips.each do |candidate_ip|
      http = Net::HTTP.new(uri.hostname, uri.port, nil)
      http.ipaddr = candidate_ip
      http.use_ssl = uri.scheme == "https"
      http.open_timeout = open_timeout
      http.read_timeout = read_timeout
      begin
        http.start
        return http
      rescue *CONNECT_FAILOVER_ERRORS => e
        http.finish if http.started?
        last_error = e
      end
    end
    raise last_error
  end

  def self.redact_secrets(body, secrets)
    result = body
    binary = result.encoding == Encoding::BINARY
    replacement = binary ? "[REDACTED]".b : "[REDACTED]"
    secrets.uniq.each do |secret|
      next if secret.nil? || secret.empty?

      needle = binary ? secret.b : secret
      result = result.gsub(needle, replacement) if result.include?(needle)
    end
    result
  end

  def self.resolve_uri(origin:, path:, url:)
    if url.present?
      raise BlockedTargetError, "cannot specify both url and origin" if origin.present?
      uri = URI.parse(url.to_s.strip)
      validate_uri_shape!(uri)
      return uri
    end

    raise BlockedTargetError, "missing upstream origin" if origin.blank?
    base = URI.parse(origin.to_s.strip)
    validate_uri_shape!(base)

    rel = path.to_s
    if rel.empty? || !rel.start_with?("/") || rel.start_with?("//") ||
        rel.include?("\r") || rel.include?("\n") || rel.include?("\0") || rel.include?("\\")
      raise BlockedTargetError, "invalid relative path"
    end

    parsed_rel = URI.parse(rel)
    if parsed_rel.scheme || parsed_rel.host || parsed_rel.userinfo
      raise BlockedTargetError, "path must be relative"
    end
    if parsed_rel.path.to_s.split("/").any? { |segment| segment == ".." }
      raise BlockedTargetError, "path traversal is not allowed"
    end

    base_path = base.path.to_s.sub(%r{/\z}, "")
    joined = base.dup
    joined.path = "#{base_path}#{parsed_rel.path}"
    joined.query = parsed_rel.query
    joined.fragment = nil
    joined
  end

  def self.validate_uri_shape!(uri)
    unless (uri.is_a?(URI::HTTP) || uri.is_a?(URI::HTTPS)) && uri.hostname.present? && !uri.userinfo
      raise BlockedTargetError, "invalid upstream URI"
    end
  end

  def self.validate_and_resolve_targets!(uri, allow_private_ips:, allow_loopback:)
    addresses = resolve_host_addresses(uri.hostname)
    raise BlockedTargetError, "upstream host did not resolve" if addresses.empty?

    is_https = uri.scheme == "https"
    ipv4_targets = []
    ipv6_targets = []

    addresses.each do |addr_str|
      ip = normalize_ip(IPAddr.new(addr_str))

      if UNCONDITIONALLY_BLOCKED_CIDRS.any? { |cidr| cidr.include?(ip) }
        raise BlockedTargetError, "upstream IP is unconditionally blocked"
      end

      if LOOPBACK_CIDRS.any? { |cidr| cidr.include?(ip) }
        raise BlockedTargetError, "loopback upstream is not allowed" unless allow_loopback
      elsif PRIVATE_CIDRS.any? { |cidr| cidr.include?(ip) }
        raise BlockedTargetError, "private IP upstream is not allowed" unless allow_private_ips
      else
        raise BlockedTargetError, "public upstream requires HTTPS" unless is_https
      end

      if ip.ipv4?
        ipv4_targets << ip.to_s
      else
        ipv6_targets << ip.to_s
      end
    end

    (ipv4_targets + ipv6_targets).uniq
  end

  def self.resolve_host_addresses(hostname)
    stripped = hostname.to_s.strip.delete_prefix("[").delete_suffix("]")
    begin
      IPAddr.new(stripped)
      return [stripped]
    rescue IPAddr::InvalidAddressError
    end

    Addrinfo.getaddrinfo(stripped, nil, nil, :STREAM).map(&:ip_address).uniq
  rescue SocketError
    []
  end

  def self.normalize_ip(ip)
    ip.ipv4_mapped? ? ip.native : ip
  end

  private_class_method :open_validated_connection, :redact_secrets, :resolve_uri,
    :validate_uri_shape!, :validate_and_resolve_targets!, :resolve_host_addresses, :normalize_ip
end
