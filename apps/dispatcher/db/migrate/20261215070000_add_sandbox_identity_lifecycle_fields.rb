class AddSandboxIdentityLifecycleFields < ActiveRecord::Migration[8.1]
  def change
    add_column :sandbox_operations, :identity_state, :string
    add_column :sandbox_operations, :identity_closed_at, :datetime
    add_column :sandbox_operations, :sandbox_grants_json, :text
    add_column :sandbox_operations, :role, :string
    add_index :sandbox_operations, [:broker_id, :session_id, :identity_state], name: "index_sandbox_ops_on_broker_session_identity_state"
  end
end
