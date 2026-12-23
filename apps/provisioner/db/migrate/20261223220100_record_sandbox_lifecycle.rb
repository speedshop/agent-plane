class RecordSandboxLifecycle < ActiveRecord::Migration[8.1]
  def change
    add_column :managed_sandboxes, :template_lifecycle_json, :text
  end
end
