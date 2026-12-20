class OauthRouteToken < ActiveRecord::Base
  MAX_ROUTE_NAME_LENGTH = 64
  ROUTE_NAME_PATTERN = /\A[a-z0-9][a-z0-9._-]{0,63}\z/
  DIGEST_PATTERN = /\A[0-9a-f]{64}\z/

  self.filter_attributes += [:encrypted_access_token, :encrypted_refresh_token]

  validates :route_name, presence: true, uniqueness: true, length: {maximum: MAX_ROUTE_NAME_LENGTH}, format: {with: ROUTE_NAME_PATTERN}
  validates :source_digest, presence: true, format: {with: DIGEST_PATTERN}
  validates :encrypted_access_token, presence: true

  def access_token
    Connection.decrypt_secret(encrypted_access_token)
  end

  def access_token=(value)
    self.encrypted_access_token = value.nil? ? nil : Connection.encrypt_secret(value.to_s)
  end

  def refresh_token
    Connection.decrypt_secret(encrypted_refresh_token)
  end

  def refresh_token=(value)
    self.encrypted_refresh_token = value.nil? ? nil : Connection.encrypt_secret(value.to_s)
  end
end
