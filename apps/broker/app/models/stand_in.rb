require "digest"
require "securerandom"

class StandIn < ActiveRecord::Base
  TOKEN_PREFIX = "ap_si_".freeze
  TOKEN_DIGEST_FORMAT = /\A[0-9a-f]{64}\z/
  SANDBOX_ID_FORMAT = /\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\z/
  ENV_VAR_FORMAT = /\A[A-Z_][A-Z0-9_]{0,127}\z/
  MAX_COMPARTMENT_BYTES = 256
  DEFAULT_TTL_SECONDS = 3600
  MIN_TTL_SECONDS = 1
  MAX_TTL_SECONDS = 86_400
  MINTED_TOKEN_REFRESH_BUFFER_SECONDS = 60
  INSTALLATION_WIDE_REPOSITORIES = %w[all *].freeze
  VALID_PERMISSION_LEVELS = %w[none read write admin].freeze

  class UnscopedTokenDisallowed < StandardError; end

  self.filter_attributes += [:minted_token]

  scope :active, ->(at: Time.current) { where(revoked_at: nil).where("expires_at > ?", at) }
  scope :for_sandbox, ->(sandbox_id) { where(sandbox_id: sandbox_id) }
  scope :for_session, ->(session_id) { where(session_id: session_id) }
  scope :for_compartment, ->(compartment) { where(compartment: compartment) }

  validates :token_digest, presence: true, uniqueness: true, format: {with: TOKEN_DIGEST_FORMAT}
  validates :sandbox_id, presence: true, format: {with: SANDBOX_ID_FORMAT}
  validates :compartment, presence: true
  validates :env_var, presence: true, format: {with: ENV_VAR_FORMAT}
  validates :connection_name, presence: true, length: {maximum: Connection::MAX_NAME_LENGTH}, format: {with: Connection::NAME_SLUG}
  validates :expires_at, presence: true

  validate :validate_compartment
  validate :validate_repository
  validate :validate_permissions
  validate :validate_repositories

  def self.digest(token)
    return nil unless token.is_a?(String) && !token.empty? && token.valid_encoding?

    Digest::SHA256.hexdigest(token)
  end

  def self.issue!(sandbox_id:, compartment:, env_var:, connection_name:, repository: nil, repositories: nil, permissions: nil, session_id: nil, renewal_operation_id: nil, ttl_seconds: nil, max_ttl_seconds: MAX_TTL_SECONDS)
    connection = Connection.resolve!(name: connection_name, compartment: compartment)
    raise UnscopedTokenDisallowed, "unscoped personal tokens cannot be issued as sandbox stand-ins" if connection.unscoped_for_sandbox?

    ttl = ttl_seconds.nil? ? [DEFAULT_TTL_SECONDS, max_ttl_seconds].min : ttl_seconds
    unless ttl.is_a?(Integer) && ttl.between?(MIN_TTL_SECONDS, max_ttl_seconds)
      record = new
      record.errors.add(:expires_at, "ttl_seconds must be an integer between #{MIN_TTL_SECONDS} and #{max_ttl_seconds}")
      raise ActiveRecord::RecordInvalid, record
    end

    resolved_session_id = session_id.presence
    if resolved_session_id.nil? && ActiveRecord::Base.connection.data_source_exists?("sandbox_leases")
      lease = SandboxLease.find_by(sandbox_id: sandbox_id)
      resolved_session_id = lease&.parent_session_id.presence || lease&.session_id.presence
    end

    raw_token = "#{TOKEN_PREFIX}#{SecureRandom.hex(32)}"
    attrs = {
      token_digest: digest(raw_token),
      sandbox_id: sandbox_id,
      session_id: resolved_session_id,
      compartment: compartment,
      env_var: env_var,
      connection_name: connection_name,
      repository: repository,
      renewal_operation_id: renewal_operation_id,
      expires_at: Time.current + ttl.seconds
    }
    stand_in = new(attrs)
    stand_in.repositories = repositories unless repositories.nil?
    stand_in.permissions = permissions unless permissions.nil?
    stand_in.save!

    [stand_in, raw_token]
  end

  def self.authenticate(token)
    token_hash = digest(token)
    return nil unless token_hash

    find_by(token_digest: token_hash)
  end

  def self.revoke_sandbox!(sandbox_id:, compartment: nil)
    scope = where(sandbox_id: sandbox_id, revoked_at: nil)
    scope = scope.where(compartment: compartment) if compartment.present?
    revoke_records!(scope.to_a)
  end

  def self.revoke_session!(session_id, compartment: nil)
    return 0 if session_id.blank?

    child_sandbox_ids = if ActiveRecord::Base.connection.data_source_exists?("sandbox_leases")
      lease_scope = SandboxLease.where("session_id = :sid OR parent_session_id = :sid", sid: session_id)
      lease_scope = lease_scope.where(compartment: compartment) if compartment.present?
      lease_scope.pluck(:sandbox_id)
    else
      []
    end

    scope = where(revoked_at: nil)
    scope = scope.where(compartment: compartment) if compartment.present?
    scope = if child_sandbox_ids.any?
      scope.where("session_id = :sid OR sandbox_id IN (:sids)", sid: session_id, sids: child_sandbox_ids)
    else
      scope.where(session_id: session_id)
    end

    revoke_records!(scope.to_a)
  end

  def self.revoke_records!(active_records)
    return 0 if active_records.empty?

    now = Time.current
    active_records.each do |record|
      next if record.minted_token.blank?

      GithubAppMinter.revoke!(
        token: record.minted_token,
        api_base_url: record.minted_api_base_url.presence || GithubAppMinter::DEFAULT_API_BASE_URL
      )
    rescue GithubAppMinter::MintError => e
      Rails.logger.warn("stand_in minted token revocation failed sandbox_id=#{record.sandbox_id} error=#{e.message}")
    end

    where(id: active_records.map(&:id), revoked_at: nil)
      .update_all(revoked_at: now, minted_token: nil, minted_token_expires_at: nil, updated_at: now)
  end
  private_class_method :revoke_records!

  def record_minted_token!(token:, expires_at:, api_base_url:)
    parsed_expiry = expires_at.is_a?(String) ? Time.iso8601(expires_at) : expires_at
    update_columns(
      minted_token: token,
      minted_token_expires_at: parsed_expiry,
      minted_api_base_url: api_base_url,
      updated_at: Time.current
    )
  rescue ArgumentError
    update_columns(
      minted_token: token,
      minted_token_expires_at: nil,
      minted_api_base_url: api_base_url,
      updated_at: Time.current
    )
  end

  def revoked?
    revoked_at.present?
  end

  def expired?(at: Time.current)
    expires_at <= at
  end

  def active?(at: Time.current)
    !revoked? && !expired?(at: at)
  end

  def permissions
    return nil if permissions_json.blank?

    JSON.parse(permissions_json)
  rescue JSON::ParserError
    nil
  end

  def permissions=(value)
    @permissions_invalid = false
    if value.nil?
      self.permissions_json = nil
      return
    end

    if value.is_a?(Hash) && !value.empty? && value.all? { |k, v| valid_permission_entry?(k, v) }
      normalized = value.each_with_object({}) { |(k, v), acc| acc[k.to_s.strip] = v.to_s.strip.downcase }
      self.permissions_json = JSON.generate(normalized)
    else
      @permissions_invalid = true
      self.permissions_json = nil
    end
  end

  def repositories
    return nil if repositories_json.nil?

    JSON.parse(repositories_json)
  rescue JSON::ParserError
    nil
  end

  def repositories=(value)
    @repositories_invalid = false
    if value.nil?
      self.repositories_json = nil
      return
    end

    if value.is_a?(String) && INSTALLATION_WIDE_REPOSITORIES.include?(value.strip.downcase)
      self.repositories_json = "[]"
      return
    end

    if value.is_a?(Array)
      if value.empty? || (value.length == 1 && value.first.is_a?(String) && INSTALLATION_WIDE_REPOSITORIES.include?(value.first.strip.downcase))
        self.repositories_json = "[]"
      elsif value.all? { |entry| valid_github_repository?(entry) }
        self.repositories_json = JSON.generate(value.map(&:strip).uniq)
      else
        @repositories_invalid = true
        self.repositories_json = nil
      end
      return
    end

    @repositories_invalid = true
    self.repositories_json = nil
  end

  def effective_repositories
    return repositories unless repositories_json.nil?

    repository.present? ? [repository] : []
  end

  def reusable_minted_token(buffer_seconds: MINTED_TOKEN_REFRESH_BUFFER_SECONDS, now: Time.current)
    return nil if minted_token.blank? || minted_token_expires_at.nil?
    return nil if minted_token_expires_at <= now + buffer_seconds.seconds

    minted_token
  end

  def resolve_connection!
    Connection.resolve!(name: connection_name, compartment: compartment)
  end

  def to_api_hash
    hash = {
      "sandbox_id" => sandbox_id,
      "session_id" => session_id,
      "compartment" => compartment,
      "env_var" => env_var,
      "connection_name" => connection_name,
      "repository" => repository,
      "status" => revoked? ? "revoked" : (expired? ? "expired" : "active"),
      "expires_at" => expires_at&.utc&.iso8601,
      "revoked_at" => revoked_at&.utc&.iso8601,
      "created_at" => created_at&.utc&.iso8601
    }
    hash["repositories"] = repositories unless repositories_json.nil?
    hash["permissions"] = permissions unless permissions_json.nil?
    hash
  end

  def as_json(_options = nil)
    to_api_hash
  end

  private

  def validate_compartment
    return if compartment.blank?

    if !compartment.is_a?(String) || !compartment.valid_encoding? || compartment.bytesize > MAX_COMPARTMENT_BYTES || compartment.strip.empty?
      errors.add(:compartment, "is invalid")
    end
  end

  def validate_repository
    return if repository.nil?

    errors.add(:repository, "must be owner/repo") unless valid_github_repository?(repository)
  end

  def validate_permissions
    errors.add(:permissions_json, "must be a non-empty map of GitHub permissions") if @permissions_invalid
  end

  def validate_repositories
    errors.add(:repositories_json, "must be an array of owner/repo or 'all'") if @repositories_invalid
  end

  def valid_github_repository?(value)
    return false unless value.is_a?(String) && value.valid_encoding?

    owner, repo = value.strip.split("/", 2)
    !!(owner && repo &&
      owner.bytesize <= 39 &&
      BrokerSettings::GITHUB_OWNER.match?(owner) &&
      BrokerSettings::GITHUB_REPO.match?(repo) &&
      !%w[. ..].include?(repo))
  end

  def valid_permission_entry?(key, value)
    k = key.is_a?(String) || key.is_a?(Symbol) ? key.to_s.strip : nil
    v = value.is_a?(String) || value.is_a?(Symbol) ? value.to_s.strip.downcase : nil
    !!(k && !k.empty? && /\A[a-z0-9_]+\z/.match?(k) && v && VALID_PERMISSION_LEVELS.include?(v))
  end
end
