# frozen_string_literal: true

class CreateSurfaceSnapshots < ActiveRecord::Migration[8.1]
  def change
    create_table :surface_snapshots do |t|
      t.string :snapshot_id, null: false
      t.string :surface_id, null: false
      t.string :project, null: false
      t.string :compartment, null: false
      t.string :runtime, null: false
      t.string :status, null: false, default: "candidate"
      t.datetime :published_at
      t.datetime :retired_at
      t.timestamps
    end
    add_index :surface_snapshots, :snapshot_id, unique: true
    add_index :surface_snapshots, %i[surface_id project runtime status], name: "index_surface_snapshots_lookup"
  end
end
