class PinSandboxPermissions < ActiveRecord::Migration[8.1]
  def change
    add_column :hosted_placements, :sandbox_permissions_json, :text
  end
end
