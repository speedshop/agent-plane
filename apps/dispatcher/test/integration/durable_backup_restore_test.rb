# frozen_string_literal: true

require "test_helper"
require "fileutils"
require "sqlite3"
require "tmpdir"
require_relative "../../../../ops/backup/control_plane_backup"

class DurableBackupRestoreTest < ActionDispatch::IntegrationTest
  self.use_transactional_tests = false

  setup do
    @work_dir = Dir.mktmpdir("dispatcher-durable-backup-")
    @broker_dir = File.join(@work_dir, "broker-state")
    @backup_dir = File.join(@work_dir, "operator-backups")
    FileUtils.mkdir_p(@broker_dir)
    @broker_db_path = File.join(@broker_dir, "broker.sqlite3")
    seed_broker_db!(@broker_db_path)

    @previous_enc_key = ENV["DISPATCHER_ENCRYPTION_KEY"]
    @enc_key = "dispatcher-backup-test-key-abcdef0123456789"
    ENV["DISPATCHER_ENCRYPTION_KEY"] = @enc_key

    @created_session_ids = []
    SessionTranscript.delete_all
  end

  teardown do
    if @created_session_ids.any?
      SessionTranscript.where(session_id: @created_session_ids).delete_all
      HostedPlacement.where(session_id: @created_session_ids).delete_all
    end
    if @previous_enc_key.nil?
      ENV.delete("DISPATCHER_ENCRYPTION_KEY")
    else
      ENV["DISPATCHER_ENCRYPTION_KEY"] = @previous_enc_key
    end
    if @work_dir && Dir.exist?(@work_dir)
      make_writable_recursive(@work_dir)
      FileUtils.rm_rf(@work_dir)
    end
  end

  test "backs up live dispatcher encrypted transcripts and broker state and verifies end-to-end decryption on restore" do
    session_id = "sess-backup-#{SecureRandom.hex(4)}"
    @created_session_ids << session_id

    placement = HostedPlacement.create!(
      owner: "operator-1",
      broker_id: "test-broker",
      project: "acme/app",
      compartment: "default",
      policy_revision: "rev-1",
      repository: "acme/app",
      operation_id: SecureRandom.hex(16),
      launch_digest: SecureRandom.hex(32),
      session_id: session_id,
      harness: "pi",
      interface: "pane",
      model_id: "claude-sonnet-4-5",
      status: "running"
    )

    SessionTranscript.append!(placement: placement, role: "user", content: "Confidential prompt payload")
    SessionTranscript.append!(placement: placement, role: "assistant", content: "Confidential response payload")

    dispatcher_db_path = ActiveRecord::Base.connection_db_config.database
    result = ControlPlaneBackup.backup!(
      broker_db_path: @broker_db_path,
      dispatcher_db_path: dispatcher_db_path,
      destination_dir: @backup_dir,
      bundle_id: "dispatcher-bundle-1"
    )

    report = ControlPlaneBackup.verify_restore!(
      bundle_dir: result.fetch("bundle_dir"),
      transcript_encryption_key: @enc_key
    )
    assert_equal true, report.fetch("verified")
    assert_operator report.fetch("transcripts_verified"), :>=, 2
    assert_equal "ok", report.dig("databases", "dispatcher", "integrity")
    assert_equal "ok", report.dig("databases", "broker", "integrity")
    assert_equal 1, report.dig("databases", "broker", "tables", "sandbox_leases")
  end

  private

  def seed_broker_db!(path)
    db = SQLite3::Database.new(path)
    db.execute(<<~SQL)
      CREATE TABLE sandbox_leases (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sandbox_id TEXT NOT NULL,
        compartment TEXT NOT NULL
      )
    SQL
    db.execute("INSERT INTO sandbox_leases (sandbox_id, compartment) VALUES (?, ?)", ["sb-1", "default"])
  ensure
    db&.close
  end

  def make_writable_recursive(path)
    return if File.symlink?(path)

    if File.directory?(path)
      File.chmod(0o700, path)
      Dir.children(path).each { |child| make_writable_recursive(File.join(path, child)) }
    elsif File.file?(path)
      File.chmod(0o600, path)
    end
  end
end
