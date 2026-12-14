class SandboxArtifact < ActiveRecord::Base
  validates :sandbox_id, presence: true
  validates :session_id, presence: true
  validates :path, presence: true, uniqueness: {scope: :sandbox_id}
  validates :size_bytes, presence: true, numericality: {only_integer: true, greater_than_or_equal_to: 0}
  validates :sha256, presence: true
  validates :content_type, presence: true
  validates :storage_path, presence: true
end
