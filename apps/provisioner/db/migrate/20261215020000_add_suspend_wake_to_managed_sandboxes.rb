class AddSuspendWakeToManagedSandboxes < ActiveRecord::Migration[8.1]
  def change
    change_table :managed_sandboxes, bulk: true do |t|
      t.datetime :last_activity_at
      t.datetime :suspended_at
      t.datetime :archived_at
      t.integer :idle_timeout_seconds
    end
  end
end
