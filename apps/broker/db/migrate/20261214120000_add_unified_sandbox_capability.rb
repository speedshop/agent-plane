class AddUnifiedSandboxCapability < ActiveRecord::Migration[8.1]
  def up
    add_column :sandbox_leases, :parent_session_id, :string
    add_column :sandbox_leases, :parent_harness_id, :string
    add_column :sandbox_leases, :supersede_key, :string
    add_column :sandbox_leases, :name, :string
    add_column :sandbox_leases, :features_json, :text
    add_column :sandbox_leases, :priority, :string
    add_column :sandbox_leases, :artifacts_globs_json, :text

    add_index :sandbox_leases, :parent_session_id
    add_index :sandbox_leases, :parent_harness_id
    add_index :sandbox_leases, :supersede_key

    remove_check_constraint :sandbox_leases, name: "sandbox_lease_status"
    add_check_constraint :sandbox_leases, <<~SQL, name: "sandbox_lease_status"
      (status = 'reserved' AND signed_lease IS NOT NULL) OR
      (status IN ('starting', 'running', 'expired', 'exited', 'suspended', 'archiving', 'archived', 'cancelled') AND signed_lease IS NULL)
    SQL

    add_column :stand_ins, :session_id, :string
    add_index :stand_ins, :session_id

    add_column :mcp_tokens, :metadata_json, :text
    change_column_null :mcp_tokens, :connection_name, true
  end

  def down
    change_column_null :mcp_tokens, :connection_name, false
    remove_column :mcp_tokens, :metadata_json

    remove_index :stand_ins, :session_id
    remove_column :stand_ins, :session_id

    remove_check_constraint :sandbox_leases, name: "sandbox_lease_status"
    add_check_constraint :sandbox_leases, <<~SQL, name: "sandbox_lease_status"
      (status = 'reserved' AND signed_lease IS NOT NULL) OR
      (status IN ('starting', 'running', 'expired', 'exited', 'suspended', 'archiving', 'archived') AND signed_lease IS NULL)
    SQL

    remove_index :sandbox_leases, :supersede_key
    remove_index :sandbox_leases, :parent_harness_id
    remove_index :sandbox_leases, :parent_session_id

    remove_column :sandbox_leases, :artifacts_globs_json
    remove_column :sandbox_leases, :priority
    remove_column :sandbox_leases, :features_json
    remove_column :sandbox_leases, :name
    remove_column :sandbox_leases, :supersede_key
    remove_column :sandbox_leases, :parent_harness_id
    remove_column :sandbox_leases, :parent_session_id
  end
end
