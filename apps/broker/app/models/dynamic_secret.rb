require "securerandom"

class DynamicSecret < ActiveRecord::Base
  STATUSES = %w[active revoked].freeze
  CLEANUP_STATUSES = %w[pending deleted failed].freeze
  DEFAULT_TTL_SECONDS = 900
  MAX_TTL_SECONDS = 86_400

  class NotFound < ActiveRecord::RecordNotFound; end

  scope :active, -> { where(status: "active") }
  scope :for_session, ->(session_id) { where(session_id: session_id) }

  validates :secret_id, presence: true, uniqueness: true
  validates :session_id, presence: true
  validates :compartment, presence: true
  validates :credential_name, presence: true
  validates :provider, presence: true
  validates :username, presence: true
  validates :role, presence: true
  validates :status, inclusion: {in: STATUSES}
  validates :cleanup_status, inclusion: {in: CLEANUP_STATUSES}
  validates :expires_at, presence: true

  def self.issue!(session_id:, sandbox_id: nil, compartment:, credential_name:, provider:, engine: nil, database_name: nil, role:, ttl_seconds: nil)
    ttl = ttl_seconds.nil? ? DEFAULT_TTL_SECONDS : ttl_seconds.to_i
    if ttl <= 0 || ttl > MAX_TTL_SECONDS
      raise NativeScopeValidator::InvalidScopeError, "ttl_seconds must be between 1 and #{MAX_TTL_SECONDS}"
    end

    scope_hash = {"role" => role, "ttl_seconds" => ttl}
    scope_hash["engine"] = engine if engine.present?
    scope_hash["database"] = database_name if database_name.present?
    NativeScopeValidator.validate!(capability: "dynamic_secret", scope: scope_hash)

    secret_id = "dyn_#{SecureRandom.hex(12)}"
    session_slug = session_id.to_s.gsub(/[^a-zA-Z0-9]/, "")[0, 12].downcase
    session_slug = "sess" if session_slug.empty?
    username = "ap_#{session_slug}_#{SecureRandom.hex(4)}"
    ephemeral_password = "ap_dyn_#{SecureRandom.urlsafe_base64(24)}"

    record = create!(
      secret_id: secret_id,
      session_id: session_id,
      sandbox_id: sandbox_id,
      compartment: compartment,
      credential_name: credential_name,
      provider: provider,
      engine: engine,
      database_name: database_name,
      username: username,
      role: role,
      status: "active",
      expires_at: Time.current + ttl.seconds,
      cleanup_status: "pending"
    )

    [record, ephemeral_password]
  end

  def self.revoke_session!(session_id, compartment: nil)
    scope = active.where(session_id: session_id)
    scope = scope.where(compartment: compartment) if compartment.present?
    now = Time.current
    scope.update_all(status: "revoked", revoked_at: now, cleanup_status: "deleted", updated_at: now)
  end

  def self.revoke_sandbox!(sandbox_id:, compartment: nil)
    return 0 if sandbox_id.blank?

    scope = active.where(sandbox_id: sandbox_id)
    scope = scope.where(compartment: compartment) if compartment.present?
    now = Time.current
    scope.update_all(status: "revoked", revoked_at: now, cleanup_status: "deleted", updated_at: now)
  end

  def active?(now = Time.current)
    status == "active" && expires_at > now
  end

  def revoked?
    status == "revoked"
  end

  def revoke!(cleanup_status: "deleted")
    return self if revoked?

    update!(
      status: "revoked",
      revoked_at: Time.current,
      cleanup_status: cleanup_status
    )
    self
  end

  def to_api_hash
    {
      "secret_id" => secret_id,
      "session_id" => session_id,
      "sandbox_id" => sandbox_id,
      "compartment" => compartment,
      "credential_name" => credential_name,
      "provider" => provider,
      "engine" => engine,
      "database" => database_name,
      "username" => username,
      "role" => role,
      "status" => status,
      "expires_at" => expires_at&.utc&.iso8601,
      "revoked_at" => revoked_at&.utc&.iso8601,
      "cleanup_status" => cleanup_status,
      "created_at" => created_at&.utc&.iso8601
    }
  end
end
