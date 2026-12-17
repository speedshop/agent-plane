class CreateEnrolledSurfaces < ActiveRecord::Migration[8.1]
  def change
    create_table :enrolled_surfaces do |t|
      t.string :name, null: false
      t.string :compartment, null: false
      t.string :kind, null: false
      t.string :provider, null: false
      t.string :tier, null: false
      t.string :os, null: false, default: "linux"
      t.string :arch, null: false, default: "amd64"
      t.text :runtimes_json, null: false, default: "[]"
      t.text :features_json, null: false, default: "[]"
      t.text :workloads_json, null: false, default: "[\"sandbox\",\"harness\"]"
      t.text :optional_operations_json, null: false, default: "[]"
      t.text :plugin_json
      t.text :encrypted_credential
      t.string :credential_digest
      t.datetime :revoked_at
      t.timestamps
    end

    add_index :enrolled_surfaces, :name, unique: true
    add_index :enrolled_surfaces, [:compartment, :name]
  end
end
