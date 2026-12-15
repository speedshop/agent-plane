class CreatePinnedSessionPolicies < ActiveRecord::Migration[8.1]
  def change
    create_table :pinned_session_policies do |t|
      t.string :session_id, null: false
      t.string :compartment, null: false
      t.string :project, null: false
      t.string :repository, null: false
      t.string :policy_revision, null: false
      t.string :template_name
      t.text :resolved_grants_json, null: false, default: "{}"
      t.text :sandbox_grants_json, null: false, default: "{}"
      t.text :spent_approvals_json, null: false, default: "[]"
      t.text :reservations_json, null: false, default: "{}"
      t.datetime :pinned_at, null: false
      t.timestamps
    end

    add_index :pinned_session_policies, :session_id, unique: true
    add_index :pinned_session_policies, :policy_revision
  end
end
