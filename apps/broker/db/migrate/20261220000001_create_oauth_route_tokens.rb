class CreateOauthRouteTokens < ActiveRecord::Migration[8.1]
  def change
    create_table :oauth_route_tokens do |t|
      t.string :route_name, null: false
      t.string :source_digest, null: false
      t.text :encrypted_access_token, null: false
      t.text :encrypted_refresh_token
      t.datetime :expires_at
      t.datetime :refreshed_at
      t.string :last_refresh_error
      t.timestamps
    end

    add_index :oauth_route_tokens, :route_name, unique: true
  end
end
