class CreateSessionTranscriptsAndLineage < ActiveRecord::Migration[8.1]
  def change
    create_table :session_transcripts do |t|
      t.string :session_id, null: false
      t.string :broker_id, null: false
      t.string :owner, null: false
      t.integer :sequence, null: false
      t.string :role, null: false
      t.string :harness
      t.string :invocation_id
      t.text :ciphertext, null: false
      t.string :key_fingerprint, null: false
      t.timestamps
    end

    add_index :session_transcripts, :session_id
    add_index :session_transcripts, %i[session_id sequence], unique: true
    add_check_constraint :session_transcripts, "sequence >= 0", name: "session_transcripts_sequence_non_negative"

    add_column :hosted_placements, :forked_from_session_id, :string
    add_index :hosted_placements, :forked_from_session_id
    add_column :hosted_placements, :handed_off_from_harness, :string
    add_column :hosted_placements, :sandbox_endpoint_id, :string
  end
end
