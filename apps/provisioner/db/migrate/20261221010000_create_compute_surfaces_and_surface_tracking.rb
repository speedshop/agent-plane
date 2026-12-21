# frozen_string_literal: true

class CreateComputeSurfacesAndSurfaceTracking < ActiveRecord::Migration[8.1]
  def change
    create_table :compute_surfaces do |t|
      t.string :surface_id, null: false
      t.text :descriptor_json, null: false
      t.timestamps
    end
    add_index :compute_surfaces, :surface_id, unique: true

    change_table :sandbox_operations, bulk: true do |t|
      t.string :surface_id
      t.datetime :expires_at
    end
    add_index :sandbox_operations, :surface_id

    change_table :harness_operations, bulk: true do |t|
      t.string :surface_id
      t.datetime :expires_at
    end
    add_index :harness_operations, :surface_id

    change_table :managed_sandboxes, bulk: true do |t|
      t.datetime :expires_at
    end
  end
end
