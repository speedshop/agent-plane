class CreateCapabilityGrants < ActiveRecord::Migration[8.1]
  def change
    create_table :capability_grants do |t|
      t.string :grant_id, null: false
      t.string :identity_type, null: false
      t.string :identity_id, null: false
      t.string :session_id
      t.string :compartment, null: false, default: "default"
      t.string :capability, null: false
      t.text :scope_json, null: false, default: "{}"
      t.string :source, null: false, default: "template"
      t.datetime :expires_at
      t.datetime :revoked_at
      t.string :transferred_from_identity_id
      t.timestamps
    end

    add_index :capability_grants, :grant_id, unique: true
    add_index :capability_grants, [:identity_type, :identity_id]
    add_index :capability_grants, [:session_id, :revoked_at]
    add_index :capability_grants, [:capability, :revoked_at]
    add_index :capability_grants, :compartment
  end
end
