class CreateAccessRequestsAndHardwareAuthenticators < ActiveRecord::Migration[8.1]
  def change
    create_table :hardware_authenticators do |t|
      t.string :credential_id, null: false
      t.string :operator_id, null: false
      t.string :label, null: false
      t.text :public_key_pem, null: false
      t.integer :sign_count, null: false, default: 0
      t.string :aaguid
      t.datetime :revoked_at
      t.timestamps
    end

    add_index :hardware_authenticators, :credential_id, unique: true
    add_index :hardware_authenticators, [:operator_id, :revoked_at]

    create_table :access_requests do |t|
      t.string :request_id, null: false
      t.string :session_id, null: false
      t.string :identity_id, null: false
      t.string :project, null: false
      t.string :compartment, null: false, default: "default"
      t.string :capability, null: false
      t.string :tool_name
      t.text :arguments_json, null: false, default: "{}"
      t.string :arguments_sha256, null: false
      t.text :requested_scope_json, null: false, default: "{}"
      t.string :grant_mode, null: false, default: "single_use"
      t.integer :ttl_seconds
      t.string :status, null: false, default: "pending"
      t.string :approval_provider, null: false, default: "webauthn"
      t.string :external_challenge_id
      t.string :approval_url
      t.string :challenge_nonce, null: false
      t.string :approved_grant_id
      t.string :decided_by_authenticator_id
      t.datetime :decided_at
      t.datetime :consumed_at
      t.datetime :expires_at, null: false
      t.timestamps
    end

    add_index :access_requests, :request_id, unique: true
    add_index :access_requests, [:session_id, :created_at]
    add_index :access_requests, [:status, :expires_at]
    add_index :access_requests, :approved_grant_id

    add_column :capability_grants, :single_use, :boolean, null: false, default: false
    add_column :capability_grants, :tool_name, :string
    add_column :capability_grants, :arguments_sha256, :string
    add_column :capability_grants, :consumed_at, :datetime
    add_column :capability_grants, :access_request_id, :string
    add_index :capability_grants, :access_request_id
  end
end
