# frozen_string_literal: true

class CreateRemoteHarnessSessions < ActiveRecord::Migration[8.1]
  def change
    create_table :remote_harness_sessions do |t|
      t.string :harness_id, null: false
      t.string :surface_id, null: false
      t.string :session_id, null: false
      t.string :status, null: false, default: "starting"
      t.string :guest_token_sha256, null: false
      t.text :inbound_bytes_b64, null: false, default: ""
      t.boolean :inbound_eof, null: false, default: false
      t.text :outbound_bytes_b64, null: false, default: ""
      t.boolean :outbound_eof, null: false, default: false
      t.boolean :stop_requested, null: false, default: false
      t.integer :exit_code
      t.datetime :expires_at
      t.timestamps
    end
    add_index :remote_harness_sessions, :harness_id, unique: true
    add_index :remote_harness_sessions, :guest_token_sha256, unique: true
    add_index :remote_harness_sessions, :surface_id
  end
end
