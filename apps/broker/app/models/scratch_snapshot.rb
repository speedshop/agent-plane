class ScratchSnapshot < ActiveRecord::Base
  REF_PATTERN = /\Arefs\/scratch\/[A-Za-z0-9._-]{1,128}\z/

  validates :session_id, presence: true
  validates :git_ref, presence: true, format: {with: REF_PATTERN}
  validates :scratch_git_url, presence: true

  def self.revoke_session!(session_id)
    return 0 if session_id.blank?
    return 0 unless ActiveRecord::Base.connection.data_source_exists?("scratch_snapshots")

    where(session_id: session_id).delete_all
  end
end
