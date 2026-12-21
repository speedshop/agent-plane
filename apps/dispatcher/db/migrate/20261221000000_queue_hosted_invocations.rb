class QueueHostedInvocations < ActiveRecord::Migration[8.1]
  def change
    add_column :session_invocations, :bridge_pending, :boolean
    add_column :session_invocations, :previous_model_id, :string
    add_index :session_invocations, [:broker_id, :bridge_pending, :status], name: "invocation_delivery"
  end
end
