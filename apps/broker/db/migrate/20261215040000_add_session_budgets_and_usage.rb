class AddSessionBudgetsAndUsage < ActiveRecord::Migration[8.1]
  def change
    add_column :harness_leases, :token_budget, :integer
    add_column :harness_leases, :spend_budget_usd_micros, :integer

    add_column :inference_calls, :cache_read_tokens, :integer, default: 0, null: false
    add_column :inference_calls, :cost_usd_micros, :integer, default: 0, null: false

    create_table :session_usages do |t|
      t.string :session_id, null: false
      t.integer :request_count, default: 0, null: false
      t.integer :input_tokens, default: 0, null: false
      t.integer :output_tokens, default: 0, null: false
      t.integer :cache_read_tokens, default: 0, null: false
      t.integer :total_tokens, default: 0, null: false
      t.integer :cost_usd_micros, default: 0, null: false
      t.datetime :last_reported_at
      t.timestamps

      t.index :session_id, unique: true
    end

    add_check_constraint :session_usages,
      "request_count >= 0 AND input_tokens >= 0 AND output_tokens >= 0 AND cache_read_tokens >= 0 AND total_tokens >= 0 AND cost_usd_micros >= 0",
      name: "broker_session_usages_non_negative"
  end
end
