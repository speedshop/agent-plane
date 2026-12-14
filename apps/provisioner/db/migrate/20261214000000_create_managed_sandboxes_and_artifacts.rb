class CreateManagedSandboxesAndArtifacts < ActiveRecord::Migration[8.1]
  def change
    create_table :managed_sandboxes do |t|
      t.string :sandbox_id, null: false, index: {unique: true}
      t.string :session_id, null: false, index: true
      t.string :compartment
      t.string :project
      t.string :repository
      t.string :name
      t.string :mode, null: false, default: "oneshot"
      t.string :status, null: false, default: "queued"
      t.text :command
      t.string :git_ref
      t.string :supersede_key, index: true
      t.text :features_json
      t.text :resources_json
      t.string :priority
      t.text :artifacts_globs_json
      t.text :artifacts_manifest_json
      t.integer :exit_code
      t.text :output_log, default: ""
      t.string :workspace_dir
      t.string :endpoint_url
      t.boolean :is_default, default: false, null: false
      t.datetime :started_at
      t.datetime :finished_at

      t.timestamps
    end

    create_table :sandbox_artifacts do |t|
      t.string :sandbox_id, null: false, index: true
      t.string :session_id, null: false, index: true
      t.string :path, null: false
      t.integer :size_bytes, null: false
      t.string :sha256, null: false
      t.string :content_type, null: false, default: "application/octet-stream"
      t.string :storage_path, null: false

      t.timestamps
    end

    add_index :sandbox_artifacts, %i[sandbox_id path], unique: true
  end
end
