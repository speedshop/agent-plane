class AddPermissionsAndRepositoriesToStandIns < ActiveRecord::Migration[8.1]
  def change
    add_column :stand_ins, :permissions_json, :text
    add_column :stand_ins, :repositories_json, :text
  end
end
