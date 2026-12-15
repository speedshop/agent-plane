class AddLifecycleTrackingToHostedPlacements < ActiveRecord::Migration[8.1]
  def change
    add_column :hosted_placements, :attached_clients_count, :integer, default: 0, null: false
    add_column :hosted_placements, :sandbox_state, :string
    add_column :hosted_placements, :harness_state, :string
    add_column :hosted_placements, :last_sandbox_activity_at, :datetime
    add_column :hosted_placements, :last_harness_activity_at, :datetime
    add_column :hosted_placements, :sandbox_suspended_at, :datetime
    add_column :hosted_placements, :harness_suspended_at, :datetime
    add_column :hosted_placements, :ended_at, :datetime
    add_column :hosted_placements, :end_reason, :string
    add_column :hosted_placements, :ended_by, :string
    add_column :hosted_placements, :identity_closed_at, :datetime
    add_column :hosted_placements, :sandbox_identity_closed_at, :datetime
  end
end
