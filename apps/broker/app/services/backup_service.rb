# frozen_string_literal: true

require_relative "../../../../ops/backup/control_plane_backup"

# Rails service entry point for operator-managed durable control-plane backups
# and automated restore verification (SEC-P26-DURABLE-BACKUPS).
class BackupService
  def self.backup!(broker_db_path: default_broker_db_path, dispatcher_db_path:, destination_dir:, bundle_id: nil, untrusted_roots: [])
    ControlPlaneBackup.backup!(
      broker_db_path: broker_db_path,
      dispatcher_db_path: dispatcher_db_path,
      destination_dir: destination_dir,
      bundle_id: bundle_id,
      untrusted_roots: untrusted_roots
    )
  end

  def self.verify_restore!(bundle_dir:, transcript_encryption_key: nil)
    ControlPlaneBackup.verify_restore!(
      bundle_dir: bundle_dir,
      transcript_encryption_key: transcript_encryption_key
    )
  end

  def self.default_broker_db_path
    ActiveRecord::Base.connection_db_config.database
  end
end
