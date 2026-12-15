class AddArchiveAndSnapshotFieldsToManagedSandboxes < ActiveRecord::Migration[8.1]
  def change
    change_table :managed_sandboxes, bulk: true do |t|
      t.integer :archive_timeout_seconds
      t.string :archive_reason
      t.string :pinned_snapshot_id
      t.string :harness_state_dir
      t.string :transcript_source_path
      t.datetime :transcript_preserved_at
      t.integer :disk_usage_mb
    end
  end
end
