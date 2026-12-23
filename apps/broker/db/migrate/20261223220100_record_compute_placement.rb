class RecordComputePlacement < ActiveRecord::Migration[8.1]
  def change
    add_column :sandbox_leases, :placement_metadata_json, :text
    add_column :harness_leases, :placement_metadata_json, :text
  end
end
