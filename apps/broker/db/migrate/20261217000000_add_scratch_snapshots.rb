class AddScratchSnapshots < ActiveRecord::Migration[8.1]
  def change
    create_table :scratch_snapshots do |t|
      t.string :session_id, null: false
      t.string :git_ref, null: false
      t.string :scratch_git_url, null: false
      t.string :branch
      t.timestamps
    end

    add_index :scratch_snapshots, [:session_id, :git_ref], unique: true
    add_index :scratch_snapshots, :session_id

    add_column :harness_leases, :git_ref, :string
  end
end
