# frozen_string_literal: true

require "test_helper"
require "base64"
require "digest"
require "fileutils"
require "json"
require "openssl"
require "sqlite3"
require "tmpdir"
require_relative "../../../../ops/backup/control_plane_backup"

class DurableBackupRestoreTest < ActionDispatch::IntegrationTest
  self.use_transactional_tests = false

  setup do
    @work_dir = Dir.mktmpdir("broker-durable-backup-")
    @dispatcher_dir = File.join(@work_dir, "dispatcher-state")
    @backup_dir = File.join(@work_dir, "operator-backups")
    FileUtils.mkdir_p(@dispatcher_dir)
    @dispatcher_db_path = File.join(@dispatcher_dir, "dispatcher.sqlite3")
    @transcript_key = "test-transcript-encryption-secret-0123456789"
    @created_connection_names = []
    seed_dispatcher_db!(@dispatcher_db_path, @transcript_key)
  end

  teardown do
    Connection.where(name: @created_connection_names).delete_all if @created_connection_names.any?
    if @work_dir && Dir.exist?(@work_dir)
      make_writable_recursive(@work_dir)
      FileUtils.rm_rf(@work_dir)
    end
  end

  test "backs up broker and dispatcher databases with immutable permissions and verifies clean restore including encrypted transcripts" do
    conn_name = "backup-test-github-#{SecureRandom.hex(4)}"
    @created_connection_names << conn_name
    Connection.create!(
      name: conn_name,
      compartment: "default",
      kind: "static_token",
      service: "github",
      secret_digest: Digest::SHA256.hexdigest("token-value")
    )

    result = BackupService.backup!(
      dispatcher_db_path: @dispatcher_db_path,
      destination_dir: @backup_dir,
      bundle_id: "bundle-v1"
    )

    bundle_dir = result.fetch("bundle_dir")
    assert File.directory?(bundle_dir)
    assert_equal 0o700, File.stat(@backup_dir).mode & 0o777
    assert_equal 0o500, File.stat(bundle_dir).mode & 0o777
    assert_equal 0o400, File.stat(File.join(bundle_dir, "broker.sqlite3")).mode & 0o777
    assert_equal 0o400, File.stat(File.join(bundle_dir, "dispatcher.sqlite3")).mode & 0o777
    assert_equal 0o400, File.stat(File.join(bundle_dir, "manifest.json")).mode & 0o777

    # Refuses to overwrite an existing immutable backup bundle.
    assert_raises(ControlPlaneBackup::ImmutabilityError) do
      BackupService.backup!(
        dispatcher_db_path: @dispatcher_db_path,
        destination_dir: @backup_dir,
        bundle_id: "bundle-v1"
      )
    end

    # Automated restore verification into a clean temporary directory succeeds.
    report = BackupService.verify_restore!(
      bundle_dir: bundle_dir,
      transcript_encryption_key: @transcript_key
    )
    assert_equal true, report.fetch("verified")
    assert_equal "bundle-v1", report.fetch("bundle_id")
    assert_equal "ok", report.dig("databases", "broker", "integrity")
    assert_equal "ok", report.dig("databases", "dispatcher", "integrity")
    assert_operator report.dig("databases", "broker", "tables", "connections"), :>=, 1
    assert_equal 2, report.dig("databases", "dispatcher", "tables", "session_transcripts")
    assert_equal 2, report.fetch("transcripts_verified")

    # Wrong encryption key fails transcript restore verification loudly.
    assert_raises(ControlPlaneBackup::VerificationError) do
      BackupService.verify_restore!(
        bundle_dir: bundle_dir,
        transcript_encryption_key: "wrong-encryption-key"
      )
    end
  end

  test "detects tampering in backed-up database or manifest during restore verification" do
    result = BackupService.backup!(
      dispatcher_db_path: @dispatcher_db_path,
      destination_dir: @backup_dir,
      bundle_id: "tamper-test"
    )
    bundle_dir = result.fetch("bundle_dir")

    # Simulate an attacker corrupting a byte of the backed-up broker database.
    File.chmod(0o700, bundle_dir)
    broker_backup = File.join(bundle_dir, "broker.sqlite3")
    File.chmod(0o600, broker_backup)
    bytes = File.binread(broker_backup)
    bytes.setbyte(bytes.bytesize - 1, bytes.getbyte(bytes.bytesize - 1) ^ 0xFF)
    File.binwrite(broker_backup, bytes)
    File.chmod(0o400, broker_backup)
    File.chmod(0o500, bundle_dir)

    assert_raises(ControlPlaneBackup::TamperError) do
      BackupService.verify_restore!(
        bundle_dir: bundle_dir,
        transcript_encryption_key: @transcript_key
      )
    end
  end

  test "rejects backup destinations inside sandbox, workspace, harness, or symlinked paths" do
    [
      File.join(@work_dir, "sandboxes", "sb-1"),
      File.join(@work_dir, "workspaces", "ws-1"),
      File.join(@work_dir, "harnesses", "h-1"),
      File.join(@work_dir, "snapshots", "snap-1"),
      File.join(@work_dir, "jobs", "j-1")
    ].each do |untrusted_dest|
      assert_raises(ControlPlaneBackup::UntrustedDestinationError) do
        BackupService.backup!(
          dispatcher_db_path: @dispatcher_db_path,
          destination_dir: untrusted_dest
        )
      end
    end

    custom_untrusted = File.join(@work_dir, "compute-surface-mount")
    FileUtils.mkdir_p(custom_untrusted)
    assert_raises(ControlPlaneBackup::UntrustedDestinationError) do
      BackupService.backup!(
        dispatcher_db_path: @dispatcher_db_path,
        destination_dir: File.join(custom_untrusted, "nested"),
        untrusted_roots: [custom_untrusted]
      )
    end

    # Rejects symlinked backup destination.
    real_dir = File.join(@work_dir, "real-dest")
    symlink_dir = File.join(@work_dir, "symlink-dest")
    FileUtils.mkdir_p(real_dir)
    File.symlink(real_dir, symlink_dir)
    assert_raises(ControlPlaneBackup::UntrustedDestinationError) do
      BackupService.backup!(
        dispatcher_db_path: @dispatcher_db_path,
        destination_dir: symlink_dir
      )
    end
  end

  private

  def seed_dispatcher_db!(path, raw_secret)
    key = Digest::SHA256.digest(raw_secret)
    fingerprint = Digest::SHA256.hexdigest(key)[0, 16]

    db = SQLite3::Database.new(path)
    db.execute(<<~SQL)
      CREATE TABLE session_transcripts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        broker_id TEXT NOT NULL,
        owner TEXT NOT NULL,
        sequence INTEGER NOT NULL,
        role TEXT NOT NULL,
        ciphertext TEXT NOT NULL,
        key_fingerprint TEXT NOT NULL
      )
    SQL
    [
      ["sess-1", "broker-1", "op-1", 1, "user", encrypt_payload({"content" => "Inspect repo"}, key)],
      ["sess-1", "broker-1", "op-1", 2, "assistant", encrypt_payload({"content" => "All checks pass"}, key)]
    ].each do |row|
      db.execute(
        "INSERT INTO session_transcripts (session_id, broker_id, owner, sequence, role, ciphertext, key_fingerprint) VALUES (?, ?, ?, ?, ?, ?, ?)",
        row + [fingerprint]
      )
    end
  ensure
    db&.close
  end

  def encrypt_payload(hash, key)
    cipher = OpenSSL::Cipher.new("aes-256-gcm")
    cipher.encrypt
    iv = OpenSSL::Random.random_bytes(12)
    cipher.key = key
    cipher.iv = iv
    cipher.auth_data = ""
    encrypted = cipher.update(JSON.generate(hash).b) + cipher.final
    tag = cipher.auth_tag(16)
    Base64.strict_encode64(iv + encrypted + tag)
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
