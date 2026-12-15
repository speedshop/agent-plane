class CreateCatalogProposals < ActiveRecord::Migration[8.1]
  def change
    create_table :catalog_proposals do |t|
      t.string :proposal_id, null: false, index: {unique: true}
      t.string :session_id, null: false, index: true
      t.string :compartment, null: false
      t.string :project, null: false
      t.string :template, null: false
      t.string :target_kind, null: false
      t.string :target_path, null: false
      t.text :changes_json, null: false
      t.text :diff_preview, null: false
      t.text :reason, null: false
      t.string :status, null: false, default: "pending"
      t.string :commit_sha
      t.boolean :snapshot_rebuild_queued, null: false, default: false
      t.datetime :decided_at
      t.timestamps
    end

    add_index :catalog_proposals, :status
  end
end
