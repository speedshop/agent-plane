class CreateIdentityTokensAndServiceIdentities < ActiveRecord::Migration[8.1]
  def change
    create_table :identity_tokens do |t|
      t.string :token_id, null: false
      t.string :token_digest, null: false
      t.string :identity_type, null: false
      t.string :identity_id, null: false
      t.string :session_id
      t.string :compartment, null: false, default: "default"
      t.string :audience, null: false
      t.string :act_as_gateway
      t.datetime :expires_at, null: false
      t.datetime :revoked_at
      t.timestamps
    end

    add_index :identity_tokens, :token_id, unique: true
    add_index :identity_tokens, :token_digest, unique: true
    add_index :identity_tokens, [:identity_type, :identity_id]
    add_index :identity_tokens, [:session_id, :revoked_at]
    add_index :identity_tokens, [:act_as_gateway, :revoked_at]
    add_index :identity_tokens, :audience

    create_table :service_identities do |t|
      t.string :service_id, null: false
      t.string :service_kind, null: false
      t.string :compartment, null: false, default: "default"
      t.string :token_digest, null: false
      t.text :allowed_audiences_json, null: false, default: "[]"
      t.string :status, null: false, default: "active"
      t.datetime :revoked_at
      t.timestamps
    end

    add_index :service_identities, :service_id, unique: true
    add_index :service_identities, :token_digest, unique: true
    add_index :service_identities, [:service_kind, :status]
  end
end
