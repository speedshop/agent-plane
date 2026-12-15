class CreateAuditEntries < ActiveRecord::Migration[8.1]
  def up
    create_table :audit_entries do |t|
      t.integer :sequence, null: false
      t.string :event_type, null: false
      t.string :session_id
      t.string :actor, null: false
      t.string :capability
      t.string :action
      t.string :outcome, null: false
      t.text :details_json, null: false, default: "{}"
      t.string :prev_hash, null: false
      t.string :entry_hash, null: false
      t.string :created_at, null: false
    end

    add_index :audit_entries, :sequence, unique: true
    add_index :audit_entries, :entry_hash, unique: true
    add_index :audit_entries, :session_id
    add_index :audit_entries, :event_type
    add_index :audit_entries, :created_at

    execute <<~SQL
      CREATE TRIGGER audit_entries_no_update
      BEFORE UPDATE ON audit_entries
      BEGIN
        SELECT RAISE(ABORT, 'audit_entries is append-only');
      END;
    SQL

    execute <<~SQL
      CREATE TRIGGER audit_entries_no_delete
      BEFORE DELETE ON audit_entries
      BEGIN
        SELECT RAISE(ABORT, 'audit_entries is append-only');
      END;
    SQL
  end

  def down
    execute "DROP TRIGGER IF EXISTS audit_entries_no_delete;"
    execute "DROP TRIGGER IF EXISTS audit_entries_no_update;"
    drop_table :audit_entries
  end
end
