class AddRegistryFieldsToSessionsAndSandboxes < ActiveRecord::Migration[8.1]
  def change
    add_column :hosted_placements, :repositories_json, :text
    add_column :hosted_placements, :harness_host, :string
    add_column :hosted_placements, :sandbox_runtime, :string
    add_column :hosted_placements, :compute_surface, :string
    add_column :hosted_placements, :started_by_type, :string
    add_column :hosted_placements, :started_by_id, :string
    add_column :hosted_placements, :started_by_client, :string

    add_column :sandbox_operations, :repositories_json, :text
    add_column :sandbox_operations, :sandbox_runtime, :string
    add_column :sandbox_operations, :compute_surface, :string
    add_column :sandbox_operations, :started_by_type, :string
    add_column :sandbox_operations, :started_by_id, :string
    add_column :sandbox_operations, :started_by_client, :string

    add_column :session_usages, :request_count, :integer, default: 0, null: false
    add_check_constraint :session_usages, "request_count >= 0", name: "session_usages_request_count_non_negative"
  end
end
