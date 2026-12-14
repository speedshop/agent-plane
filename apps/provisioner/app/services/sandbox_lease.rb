class SandboxLease < SignedLease
  REPOSITORY = /\A[A-Za-z0-9-]{1,39}\/[A-Za-z0-9_.-]{1,100}\z/
  COMMON_CLAIMS = %w[aud cpus exp iat jti memory_mib repository sub].freeze
  COMMAND = (COMMON_CLAIMS + %w[command]).sort.freeze
  SNAPSHOT_COMMAND = (COMMAND + %w[snapshot]).sort.freeze
  SNAPSHOT_BUILD = (COMMON_CLAIMS + %w[snapshot]).sort.freeze
  WORKSPACE = (COMMON_CLAIMS + %w[workspace]).sort.freeze
  BINDINGS = %w[compartment id project resume_from session_id token_sha256].freeze
  OPTIONAL_BINDINGS = %w[git].freeze
  GIT_KEYS = %w[author co_author committer stand_in_token].freeze
  STAND_IN_TOKEN = /\Aap_si_[0-9a-f]{16,128}\z/
  GIT_IDENTITY_KEYS = %w[email name].freeze
  SNAPSHOT_BINDINGS = %w[build compartment project].freeze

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
    claims = decode_grant(compact, configuration, "JWT")
    case claims.keys.sort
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
    raise Invalid unless claims.values_at("jti", "sub").all? { |value| valid_id?(value) }
    raise Invalid unless claims["repository"].is_a?(String) && REPOSITORY.match?(claims["repository"]) &&
      !%w[. ..].include?(claims["repository"].split("/").last)
    raise Invalid unless integer_between?(claims["cpus"], 1, 4) && integer_between?(claims["memory_mib"], 256, 4096)
    raise Invalid if configuration.nomad? && claims.values_at("cpus", "memory_mib") != [1, 512]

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

  private_class_method :verify_workspace, :verify_git, :verify_snapshot
end
