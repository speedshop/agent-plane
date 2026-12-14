class AddSecretAndMintedTokenColumns < ActiveRecord::Migration[8.1]
  def change
    add_column :connections, :secret_value, :text

    add_column :stand_ins, :minted_token, :text
    add_column :stand_ins, :minted_token_expires_at, :datetime
    add_column :stand_ins, :minted_api_base_url, :string
  end
end
