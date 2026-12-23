class RecordHarnessModelSelection < ActiveRecord::Migration[8.1]
  def change
    add_column :harness_leases, :model_selection, :json
  end
end
