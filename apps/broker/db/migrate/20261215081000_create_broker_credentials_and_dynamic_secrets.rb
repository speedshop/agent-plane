class CreateBrokerCredentialsAndDynamicSecrets < ActiveRecord::Migration[8.1]
  def change
    create_table :registered_credentials do |t|
      t.string :name, null: false
      t.string :compartment, null: false, default: "default"
      t.string :provider, null: false
      t.string :kind, null: false, default: "static"
      t.text :encrypted_secret
      t.string :secret_digest
      t.text :declared_scopes_json
      t.string :introspection_url
      t.datetime :expires_at
      t.boolean :operator_disclosed_only, null: false, default: true
      t.datetime :revoked_at
      t.timestamps
    end

    add_index :registered_credentials, :name, unique: true
    add_index :registered_credentials, [:compartment, :provider]
    add_index :registered_credentials, :kind

    create_table :dynamic_secrets do |t|
      t.string :secret_id, null: false
      t.string :session_id, null: false
      t.string :sandbox_id
      t.string :compartment, null: false, default: "default"
      t.string :credential_name, null: false
      t.string :provider, null: false
      t.string :engine
      t.string :database_name
      t.string :username, null: false
      t.string :role, null: false
      t.string :status, null: false, default: "active"
      t.datetime :expires_at, null: false
      t.datetime :revoked_at
      t.string :cleanup_status, null: false, default: "pending"
      t.timestamps
    end

    add_index :dynamic_secrets, :secret_id, unique: true
    add_index :dynamic_secrets, [:session_id, :status]
    add_index :dynamic_secrets, [:sandbox_id, :status]
    add_index :dynamic_secrets, :credential_name
  end
end
