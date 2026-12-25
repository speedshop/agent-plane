class AddCacheCreationTokens < ActiveRecord::Migration[8.1]
  def change
    add_column :inference_calls, :cache_creation_tokens, :integer, default: 0, null: false
    add_column :session_usages, :cache_creation_tokens, :integer, default: 0, null: false
    add_check_constraint :session_usages,
      "cache_creation_tokens >= 0",
      name: "broker_session_usages_cache_creation_non_negative"
  end
end
