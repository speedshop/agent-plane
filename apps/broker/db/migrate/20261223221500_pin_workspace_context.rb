class PinWorkspaceContext < ActiveRecord::Migration[8.1]
  def change
    add_column :pinned_session_policies, :workspace_context, :json
    add_column :sandbox_leases, :setup_digest, :string
  end
end
