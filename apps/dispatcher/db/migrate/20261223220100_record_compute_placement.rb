class RecordComputePlacement < ActiveRecord::Migration[8.1]
  def change
    add_column :hosted_placements, :placement_metadata_json, :text
    add_column :sandbox_operations, :placement_metadata_json, :text
  end
end
