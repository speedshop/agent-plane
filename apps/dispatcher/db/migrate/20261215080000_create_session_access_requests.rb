class CreateSessionAccessRequests < ActiveRecord::Migration[8.1]
  def change
    create_table :session_access_requests do |t|
      t.string :owner, null: false
      t.string :broker_id, null: false
      t.string :session_id, null: false
      t.string :invocation_id
      t.string :request_id, null: false
      t.string :status, null: false, default: "pending"
      t.string :approval_url
      t.string :capability
      t.string :tool_name
      t.datetime :expires_at
      t.datetime :decided_at
      t.timestamps
    end

    add_index :session_access_requests, [:broker_id, :request_id], unique: true
    add_index :session_access_requests, [:owner, :broker_id, :session_id, :status], name: "idx_session_access_requests_lookup"
  end
end
