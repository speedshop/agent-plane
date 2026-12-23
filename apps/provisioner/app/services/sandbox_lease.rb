require "ipaddr"

class SandboxLease < SignedLease
  REPOSITORY = /\A[A-Za-z0-9-]{1,39}\/[A-Za-z0-9_.-]{1,100}\z/
  REPOLESS_PROJECT = /\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/
  COMMON_CLAIMS = %w[aud cpus exp iat jti memory_mib repository sub].freeze
  OPTIONAL_CLAIMS = %w[egress_attestation git network setup_script resume_script skip_setup surfaces tier].freeze
  MAX_SCRIPT_BYTES = 65_536
  MAX_COMPACT_BYTES = 262_144
  COMMAND = (COMMON_CLAIMS + %w[command]).sort.freeze
  SNAPSHOT_COMMAND = (COMMAND + %w[snapshot]).sort.freeze
  SNAPSHOT_BUILD = (COMMON_CLAIMS + %w[snapshot]).sort.freeze
  WORKSPACE = (COMMON_CLAIMS + %w[workspace]).sort.freeze
  BINDINGS = %w[compartment id project resume_from session_id token_sha256].freeze
  OPTIONAL_BINDINGS = %w[git].freeze
  GIT_KEYS = %w[author committer stand_in_token].freeze
  STAND_IN_TOKEN = /\Aap_si_[0-9a-f]{16,128}\z/
  GIT_IDENTITY_KEYS = %w[email name].freeze
  SNAPSHOT_BINDINGS = %w[build compartment project].freeze
  NETWORK_KEYS = %w[allow_hosts allow_patterns allow_private deny_cidrs mode].freeze
  NETWORK_MODES = %w[none public allowlist].freeze
  SURFACE_ID = /\A[a-z0-9][a-z0-9._-]{0,63}\z/
  SURFACE_TIERS = %w[owned elastic].freeze
  DNS_LABEL = /\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/
  CIDR_PREFIX = /\A(?:0|[1-9]\d{0,2})\z/
  FORBIDDEN_PRIVATE_CIDRS = %w[
    127.0.0.0/8
    0.0.0.0/8
    169.254.0.0/16
    ::1/128
    ::/128
    fe80::/10
    ::ffff:127.0.0.0/104
    ::ffff:0.0.0.0/104
    ::ffff:169.254.0.0/112
  ].map { |cidr| IPAddr.new(cidr) }.freeze

  def self.verify_lifecycle(compact, configuration, action, sandbox_id)
    raise Invalid unless %w[suspend archive].include?(action)

    claims = decode_grant(compact, configuration, "ap-#{action}+jwt")
    raise Invalid unless claims.keys.sort == %w[aud exp iat sub] && claims["sub"] == sandbox_id

    verify_window(claims, 60)
  end

  def self.verify_cancel(compact, configuration, sandbox_id)
    claims = decode_grant(compact, configuration, "ap-cancel+jwt", allow_comments: false)
    raise Invalid unless claims.keys.sort == %w[aud exp iat sub] && claims["sub"] == sandbox_id

    verify_window(claims, 60)
  end

  def self.verify(compact, configuration)
    claims = decode_grant(compact, configuration, "JWT", max_bytes: MAX_COMPACT_BYTES)
    case (claims.keys - OPTIONAL_CLAIMS).sort
    when COMMAND, SNAPSHOT_COMMAND
      command = claims.fetch("command")
      raise Invalid unless command.is_a?(String) && command.present? && command.bytesize <= 32_768 && !command.include?("\0")
      verify_snapshot(claims.fetch("snapshot"), build: false) if claims.key?("snapshot")
    when SNAPSHOT_BUILD
      verify_snapshot(claims.fetch("snapshot"), build: true)
    when WORKSPACE
      verify_workspace(claims.fetch("workspace"), claims.fetch("sub"))
    else
      raise Invalid
    end
    verify_git(claims["git"]) if claims.key?("git")
    verify_network(claims["network"]) if claims.key?("network")
    verify_egress_attestation(claims["egress_attestation"], configuration, claims.fetch("sub")) if claims.key?("egress_attestation")
    verify_script(claims["setup_script"]) if claims.key?("setup_script")
    verify_script(claims["resume_script"]) if claims.key?("resume_script")
    if claims.key?("skip_setup") && ![true, false].include?(claims["skip_setup"])
      raise Invalid
    end
    if claims.key?("surfaces")
      surfaces = claims["surfaces"]
      raise Invalid unless surfaces.is_a?(Array) && surfaces.all? { |s| s.is_a?(String) && SURFACE_ID.match?(s) }
    end
    if claims.key?("tier")
      raise Invalid unless SURFACE_TIERS.include?(claims["tier"].to_s)
    end
    raise Invalid unless claims.values_at("jti", "sub").all? { |value| valid_id?(value) }
    raise Invalid unless valid_repository?(claims["repository"], workspace: claims["workspace"])
    raise Invalid unless integer_between?(claims["cpus"], SandboxGrant::CPU_RANGE.min, SandboxGrant::CPU_RANGE.max) &&
      integer_between?(claims["memory_mib"], SandboxGrant::MEMORY_RANGE.min, SandboxGrant::MEMORY_RANGE.max)

    verify_window(claims, 3600)
  end

  def self.verify_workspace(space, placement)
    raise Invalid unless space.is_a?(Hash) && (space.keys - OPTIONAL_BINDINGS).sort == BINDINGS
    raise Invalid unless space.values_at("id", "session_id").all? { |value| valid_id?(value) }
    raise Invalid unless space.values_at("project", "compartment").all? { |value| scope_name?(value) }
    raise Invalid unless space["token_sha256"].is_a?(String) && /\A[0-9a-f]{64}\z/.match?(space["token_sha256"])
    verify_git(space["git"]) if space.key?("git")

    previous = space["resume_from"]
    if previous.nil?
      raise Invalid unless space["id"] == placement
    else
      raise Invalid unless valid_id?(previous) && previous != placement && space["id"] != placement
    end
  end

  def self.verify_git(git)
    raise Invalid unless git.is_a?(Hash) && !git.empty? && (git.keys - GIT_KEYS).empty?
    raise Invalid if git.key?("committer") && !git.key?("author")

    git.each do |key, value|
      if key == "stand_in_token"
        raise Invalid unless value.is_a?(String) && STAND_IN_TOKEN.match?(value)
        next
      end
      raise Invalid unless value.is_a?(Hash) && value.keys.sort == GIT_IDENTITY_KEYS
      value.each_value do |field|
        raise Invalid unless field.is_a?(String) && field.valid_encoding? && !field.strip.empty? &&
          field.bytesize <= 256 && !field.match?(/[<>\r\n\0]/)
      end
    end
  end

  def self.verify_snapshot(snapshot, build:)
    raise Invalid unless snapshot.is_a?(Hash) && snapshot.keys.sort == SNAPSHOT_BINDINGS && snapshot["build"] == build
    raise Invalid unless snapshot.values_at("project", "compartment").all? { |value| scope_name?(value) }
  end

  def self.verify_script(value)
    raise Invalid unless value.is_a?(String) && value.valid_encoding? &&
      (value.encoding == Encoding::UTF_8 || value.ascii_only?) &&
      value.present? && value.bytesize <= MAX_SCRIPT_BYTES && !value.include?("\0")
  end

  def self.verify_egress_attestation(value, configuration, expected_sub)
    raise Invalid unless value.is_a?(String) && value.bytesize <= 2048 && COMPACT_JWS.match?(value)

    header, payload, signature = value.split(".")
    signature_bytes = decode(signature)
    raise Invalid unless signature_bytes.bytesize == 64 &&
      configuration.lease_public_key.verify(nil, signature_bytes, "#{header}.#{payload}")
    opts = {allow_comments: false, allow_duplicate_key: false}
    raise Invalid unless JSON.parse(decode(header), **opts) == {"alg" => "EdDSA", "typ" => "ap-egress+jwt"}

    claims = JSON.parse(decode(payload), **opts)
    raise Invalid unless claims.is_a?(Hash) &&
      claims["aud"] == "egress" &&
      claims["sub"] == expected_sub &&
      claims["iat"].is_a?(Integer) &&
      claims["exp"].is_a?(Integer) &&
      claims["exp"] > claims["iat"]
  rescue JSON::ParserError, ArgumentError, OpenSSL::PKey::PKeyError
    raise Invalid, cause: nil
  end

  def self.verify_network(network)
    raise Invalid unless network.is_a?(Hash) && network.keys.sort == NETWORK_KEYS

    mode = network["mode"]
    raise Invalid unless NETWORK_MODES.include?(mode)

    allow_hosts, allow_patterns, allow_private, deny_cidrs =
      network.values_at("allow_hosts", "allow_patterns", "allow_private", "deny_cidrs")
    raise Invalid unless [allow_hosts, allow_patterns, allow_private, deny_cidrs].all? { |list|
      list.is_a?(Array) && list.all? { |item| item.is_a?(String) }
    }

    raise Invalid unless allow_hosts.all? { |host| valid_dns_host?(host) }
    raise Invalid unless allow_patterns.all? { |pattern| valid_dns_pattern?(pattern) }

    allow_private.each do |cidr|
      parsed = parse_cidr(cidr)
      raise Invalid unless parsed && !forbidden_private_cidr?(parsed)
    end

    deny_cidrs.each do |cidr|
      raise Invalid unless parse_cidr(cidr)
    end

    if mode == "none"
      raise Invalid unless allow_hosts.empty? && allow_patterns.empty? && allow_private.empty?
    elsif mode == "public"
      raise Invalid unless allow_hosts.empty? && allow_patterns.empty?
    end
  end

  def self.valid_dns_host?(value)
    return false unless value.is_a?(String) && value.ascii_only? && value.bytesize.between?(1, 253)
    return false unless /\A[a-z0-9.-]+\z/.match?(value)

    labels = value.split(".", -1)
    return false if labels.any? { |label| !DNS_LABEL.match?(label) }
    return false if /\A\d+\z/.match?(labels.last)

    true
  end

  def self.valid_dns_pattern?(value)
    return false unless value.is_a?(String) && value.start_with?("*.")

    domain = value.delete_prefix("*.")
    return false unless domain.include?(".")

    valid_dns_host?(domain)
  end

  def self.parse_cidr(value)
    return nil unless value.is_a?(String) && value.ascii_only?

    parts = value.split("/", -1)
    return nil unless parts.length == 2

    addr_str, prefix_str = parts
    return nil if addr_str.empty? || addr_str.match?(/[\s%]/) || !CIDR_PREFIX.match?(prefix_str)

    ip = IPAddr.new(addr_str)
    prefix = prefix_str.to_i
    max_prefix = ip.ipv4? ? 32 : 128
    return nil unless prefix.between?(0, max_prefix)

    IPAddr.new("#{addr_str}/#{prefix}")
  rescue IPAddr::Error
    nil
  end

  def self.forbidden_private_cidr?(parsed_cidr)
    FORBIDDEN_PRIVATE_CIDRS.any? { |forbidden| parsed_cidr.ipv4? == forbidden.ipv4? && (parsed_cidr.include?(forbidden) || forbidden.include?(parsed_cidr)) }
  end

  def self.valid_repository?(value, workspace: nil)
    return false unless value.is_a?(String)

    if REPOSITORY.match?(value) && !%w[. ..].include?(value.split("/").last)
      return true
    end

    workspace.is_a?(Hash) &&
      value == workspace["project"] &&
      REPOLESS_PROJECT.match?(value) &&
      !%w[. ..].include?(value)
  end

  private_class_method :verify_workspace, :verify_git, :verify_snapshot, :verify_script, :verify_egress_attestation, :verify_network,
    :valid_dns_host?, :valid_dns_pattern?, :parse_cidr, :forbidden_private_cidr?, :valid_repository?
end
