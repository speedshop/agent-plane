class BindHostedRenewals < ActiveRecord::Migration[8.1]
  def change
    add_column :harness_leases, :lease_seconds, :integer
    add_column :stand_ins, :renewal_operation_id, :string
    add_column :mcp_tokens, :renewal_operation_id, :string
  end
end
