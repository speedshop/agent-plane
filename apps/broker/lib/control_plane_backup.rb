#!/usr/bin/env ruby
# frozen_string_literal: true

require "base64"
require "digest"
require "fileutils"
require "json"
require "openssl"
require "securerandom"
require "sqlite3"
require "time"
require "tmpdir"

# Consistent online SQLite backup and automated restore verification for the
# agent-plane control plane (access broker DB + dispatcher DB with encrypted
# session transcripts).
#
# Enforces SEC-P26-DURABLE-BACKUPS:
# - Rejects backup destinations inside sandbox/workspace/runtime/harness paths
#   or symlinked/group-or-world-writable directories.
# - Writes immutable timestamped bundles (0500 bundle dir, 0400 artifacts) so no
#   session or untrusted component can overwrite or delete them.
# - Tests restores into a clean temporary directory: verifies SHA-256 checksums,
#   SQLite PRAGMA integrity_check & foreign_key_check, table row counts, and
#   end-to-end AES-256-GCM decryption of persisted session transcripts.
module ControlPlaneBackup
  SCHEMA_VERSION = 1
  BUNDLE_ID_PATTERN = /\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\z/
  UNTRUSTED_PATH_SEGMENTS = %w[
    sandboxes
    sandbox
    workspaces
    workspace
    spaces
    jobs
    harnesses
    harness
    snapshots
    sandbox-base
  ].freeze
  CIPHER_NAME = "aes-256-gcm"
  IV_BYTES = 12
  TAG_BYTES = 16

  class BackupError < StandardError; end
  class UntrustedDestinationError < BackupError; end
  class ImmutabilityError < BackupError; end
  class VerificationError < BackupError; end
  class TamperError < VerificationError; end

  class << self
    def backup!(broker_db_path:, dispatcher_db_path:, destination_dir:, bundle_id: nil, untrusted_roots: [])
      broker_src = validate_source_db!(broker_db_path, "broker")
      dispatcher_src = validate_source_db!(dispatcher_db_path, "dispatcher")

      dest = validate_destination!(
        destination_dir,
        source_dirs: [File.dirname(broker_src), File.dirname(dispatcher_src)],
        untrusted_roots: untrusted_roots
      )

      resolved_bundle_id = bundle_id || "#{Time.now.utc.strftime("%Y%m%dT%H%M%S.%6NZ")}-#{SecureRandom.hex(4)}"
      validate_bundle_id!(resolved_bundle_id)

      final_bundle_dir = File.join(dest, resolved_bundle_id)
      if File.exist?(final_bundle_dir) || File.symlink?(final_bundle_dir)
        raise ImmutabilityError, "refusing to overwrite existing backup bundle: #{final_bundle_dir}"
      end

      stage_dir = Dir.mktmpdir(".staging-", dest)
      File.chmod(0o700, stage_dir)

      begin
        broker_meta = backup_sqlite_db!(broker_src, File.join(stage_dir, "broker.sqlite3"), "broker.sqlite3")
        dispatcher_meta = backup_sqlite_db!(dispatcher_src, File.join(stage_dir, "dispatcher.sqlite3"), "dispatcher.sqlite3")

        manifest = {
          "schema_version" => SCHEMA_VERSION,
          "bundle_id" => resolved_bundle_id,
          "created_at" => Time.now.utc.iso8601(6),
          "databases" => {
            "broker" => broker_meta,
            "dispatcher" => dispatcher_meta
          }
        }

        manifest_path = File.join(stage_dir, "manifest.json")
        File.open(manifest_path, "wx", 0o400) do |f|
          f.write(JSON.pretty_generate(manifest))
          f.fsync
        end

        File.chmod(0o400, File.join(stage_dir, "broker.sqlite3"))
        File.chmod(0o400, File.join(stage_dir, "dispatcher.sqlite3"))
        File.chmod(0o500, stage_dir)

        File.rename(stage_dir, final_bundle_dir)
        sync_directory(dest)

        {
          "bundle_id" => resolved_bundle_id,
          "bundle_dir" => final_bundle_dir,
          "manifest_path" => File.join(final_bundle_dir, "manifest.json"),
          "manifest" => manifest
        }
      rescue StandardError
        if Dir.exist?(stage_dir)
          make_writable_recursive(stage_dir)
          FileUtils.rm_rf(stage_dir)
        end
        raise
      end
    end

    def verify_restore!(bundle_dir:, transcript_encryption_key: nil)
      raise VerificationError, "backup bundle directory is required" if bundle_dir.nil? || bundle_dir.to_s.strip.empty?
      raise VerificationError, "backup bundle must not be a symlink" if File.symlink?(bundle_dir)
      raise VerificationError, "backup bundle not found: #{bundle_dir}" unless File.directory?(bundle_dir)

      restore_root = Dir.mktmpdir("ap-restore-verify-")
      File.chmod(0o700, restore_root)

      begin
        manifest_src = File.join(bundle_dir, "manifest.json")
        raise TamperError, "missing manifest.json in backup bundle" unless File.file?(manifest_src)

        manifest = parse_manifest!(manifest_src)
        db_reports = {}
        transcripts_verified = 0

        %w[broker dispatcher].each do |name|
          entry = manifest.fetch("databases").fetch(name) do
            raise TamperError, "manifest missing database entry: #{name}"
          end
          filename = entry.fetch("filename")
          if filename.include?("/") || filename.include?("\\") || filename.include?("..")
            raise TamperError, "invalid backup filename in manifest: #{filename}"
          end

          src_file = File.join(bundle_dir, filename)
          raise TamperError, "missing database artifact: #{filename}" unless File.file?(src_file) && !File.symlink?(src_file)

          restored_file = File.join(restore_root, filename)
          FileUtils.cp(src_file, restored_file)
          File.chmod(0o600, restored_file)

          actual_bytes = File.size(restored_file)
          if actual_bytes != entry.fetch("bytes")
            raise TamperError, "#{name} size mismatch: expected #{entry.fetch("bytes")}, got #{actual_bytes}"
          end

          actual_sha256 = Digest::SHA256.file(restored_file).hexdigest
          if actual_sha256 != entry.fetch("sha256")
            raise TamperError, "#{name} SHA-256 mismatch: expected #{entry.fetch("sha256")}, got #{actual_sha256}"
          end

          db_reports[name] = verify_sqlite_db!(restored_file, name, entry.fetch("tables"))

          if name == "dispatcher" && !transcript_encryption_key.nil? && !transcript_encryption_key.to_s.empty?
            transcripts_verified = verify_encrypted_transcripts!(restored_file, transcript_encryption_key.to_s)
          end
        end

        {
          "verified" => true,
          "bundle_id" => manifest.fetch("bundle_id"),
          "databases" => db_reports,
          "transcripts_verified" => transcripts_verified,
          "verified_at" => Time.now.utc.iso8601(6)
        }
      ensure
        FileUtils.rm_rf(restore_root) if restore_root && Dir.exist?(restore_root)
      end
    end

    def validate_destination!(destination_dir, source_dirs: [], untrusted_roots: [])
      if destination_dir.nil? || destination_dir.to_s.strip.empty?
        raise UntrustedDestinationError, "backup destination directory is required"
      end

      raw = destination_dir.to_s
      raise UntrustedDestinationError, "backup destination must not be a symlink" if File.symlink?(raw)

      expanded = File.expand_path(raw)
      segments = expanded.split(File::SEPARATOR).reject(&:empty?).map(&:downcase)
      if segments.any? { |seg| UNTRUSTED_PATH_SEGMENTS.include?(seg) }
        raise UntrustedDestinationError,
          "backup destination #{expanded} is inside a sandbox/workspace/runtime-accessible path"
      end

      untrusted_roots.each do |root|
        next if root.nil? || root.to_s.strip.empty?

        expanded_root = File.expand_path(root.to_s)
        if expanded == expanded_root || expanded.start_with?("#{expanded_root}#{File::SEPARATOR}")
          raise UntrustedDestinationError,
            "backup destination #{expanded} overlaps untrusted root #{expanded_root}"
        end
      end

      source_dirs.each do |src_dir|
        expanded_src = File.expand_path(src_dir)
        if expanded == expanded_src || expanded.start_with?("#{expanded_src}#{File::SEPARATOR}")
          raise UntrustedDestinationError,
            "backup destination #{expanded} must be separate from live database directory #{expanded_src}"
        end
      end

      if File.exist?(expanded)
        raise UntrustedDestinationError, "backup destination is not a directory" unless File.directory?(expanded)

        stat = File.stat(expanded)
        if (stat.mode & 0o077) != 0
          File.chmod(0o700, expanded)
          stat = File.stat(expanded)
          if (stat.mode & 0o077) != 0
            raise UntrustedDestinationError, "backup destination #{expanded} must have 0700 permissions"
          end
        end
      else
        FileUtils.mkdir_p(expanded)
        File.chmod(0o700, expanded)
      end

      expanded
    end

    private

    def validate_source_db!(path, label)
      if path.nil? || path.to_s.strip.empty?
        raise BackupError, "#{label} database path is required"
      end

      expanded = File.expand_path(path.to_s)
      unless File.file?(expanded)
        raise BackupError, "#{label} database not found at #{expanded}"
      end

      expanded
    end

    def validate_bundle_id!(bundle_id)
      unless bundle_id.is_a?(String) && bundle_id.match?(BUNDLE_ID_PATTERN) && !bundle_id.include?("..")
        raise BackupError, "invalid backup bundle_id: #{bundle_id}"
      end
    end

    def backup_sqlite_db!(source_path, dest_path, filename)
      src_db = SQLite3::Database.new(source_path, readonly: true)
      dst_db = SQLite3::Database.new(dest_path)
      begin
        backup = SQLite3::Backup.new(dst_db, "main", src_db, "main")
        begin
          backup.step(-1)
        ensure
          backup.finish
        end
      ensure
        dst_db.close
        src_db.close
      end

      verify_db = SQLite3::Database.new(dest_path, readonly: true)
      begin
        integrity = verify_db.execute("PRAGMA integrity_check")
        unless integrity == [["ok"]]
          raise BackupError, "SQLite integrity_check failed for #{filename}: #{integrity.inspect}"
        end

        tables = collect_table_counts(verify_db)
      ensure
        verify_db.close
      end

      {
        "filename" => filename,
        "sha256" => Digest::SHA256.file(dest_path).hexdigest,
        "bytes" => File.size(dest_path),
        "tables" => tables
      }
    end

    def collect_table_counts(db)
      names = db.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").flatten
      names.each_with_object({}) do |table, counts|
        quoted = %("#{table.gsub('"', '""')}")
        counts[table] = db.get_first_value("SELECT COUNT(*) FROM #{quoted}").to_i
      end
    end

    def parse_manifest!(path)
      manifest = JSON.parse(File.read(path))
      unless manifest.is_a?(Hash) && manifest["schema_version"] == SCHEMA_VERSION && manifest["databases"].is_a?(Hash)
        raise TamperError, "invalid backup manifest format"
      end

      manifest
    rescue JSON::ParserError => e
      raise TamperError, "corrupted manifest.json: #{e.message}"
    end

    def verify_sqlite_db!(restored_path, name, expected_tables)
      db = SQLite3::Database.new(restored_path, readonly: true)
      begin
        integrity = db.execute("PRAGMA integrity_check")
        unless integrity == [["ok"]]
          raise TamperError, "#{name} SQLite integrity_check failed: #{integrity.inspect}"
        end

        fk_violations = db.execute("PRAGMA foreign_key_check")
        unless fk_violations.empty?
          raise VerificationError, "#{name} SQLite foreign_key_check failed: #{fk_violations.inspect}"
        end

        actual_tables = collect_table_counts(db)
        if actual_tables != expected_tables
          raise TamperError,
            "#{name} table counts mismatch: expected #{expected_tables.inspect}, got #{actual_tables.inspect}"
        end

        {
          "integrity" => "ok",
          "tables" => actual_tables
        }
      rescue SQLite3::Exception => e
        raise TamperError, "#{name} SQLite error during restore verification: #{e.message}"
      ensure
        db&.close
      end
    end

    def verify_encrypted_transcripts!(dispatcher_db_path, raw_secret)
      key = Digest::SHA256.digest(raw_secret)
      expected_fingerprint = Digest::SHA256.hexdigest(key)[0, 16]

      db = SQLite3::Database.new(dispatcher_db_path, readonly: true)
      begin
        has_table = db.get_first_value(
          "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'session_transcripts'"
        )
        return 0 unless has_table

        rows = db.execute("SELECT id, ciphertext, key_fingerprint FROM session_transcripts ORDER BY id")
        rows.each do |id, ciphertext, fingerprint|
          if fingerprint != expected_fingerprint
            raise VerificationError,
              "transcript #{id} key_fingerprint mismatch: expected #{expected_fingerprint}, got #{fingerprint}"
          end

          plaintext = decrypt_transcript(ciphertext, key)
          parsed = JSON.parse(plaintext)
          unless parsed.is_a?(Hash) && parsed.key?("content")
            raise VerificationError, "transcript #{id} decrypted payload missing content field"
          end
        end
        rows.size
      rescue JSON::ParserError => e
        raise VerificationError, "failed to parse decrypted transcript JSON: #{e.message}"
      ensure
        db&.close
      end
    end

    def decrypt_transcript(encoded, key)
      raise VerificationError, "transcript ciphertext is empty" unless encoded.is_a?(String) && !encoded.empty?

      raw = Base64.strict_decode64(encoded)
      if raw.bytesize < IV_BYTES + TAG_BYTES
        raise VerificationError, "transcript ciphertext is truncated"
      end

      iv = raw.byteslice(0, IV_BYTES)
      tag = raw.byteslice(raw.bytesize - TAG_BYTES, TAG_BYTES)
      encrypted = raw.byteslice(IV_BYTES, raw.bytesize - IV_BYTES - TAG_BYTES)

      cipher = OpenSSL::Cipher.new(CIPHER_NAME)
      cipher.decrypt
      cipher.key = key
      cipher.iv = iv
      cipher.auth_tag = tag
      cipher.auth_data = ""

      plaintext = cipher.update(encrypted) + cipher.final
      plaintext.force_encoding(Encoding::UTF_8)
    rescue ArgumentError, OpenSSL::Cipher::CipherError => e
      raise VerificationError, "failed to decrypt transcript ciphertext: #{e.message}"
    end

    def sync_directory(dir)
      File.open(dir) { |f| f.fsync }
    rescue Errno::EINVAL, Errno::EBADF
      nil
    end

    def make_writable_recursive(path)
      if File.directory?(path)
        File.chmod(0o700, path)
        Dir.children(path).each { |child| make_writable_recursive(File.join(path, child)) }
      elsif File.file?(path)
        File.chmod(0o600, path)
      end
    end
  end
end

if $PROGRAM_NAME == __FILE__
  command = ARGV.shift
  case command
  when "backup"
    broker_db = ENV["BROKER_DB_PATH"]
    dispatcher_db = ENV["DISPATCHER_DB_PATH"]
    dest_dir = ENV["AP_BACKUP_DIR"]
    until ARGV.empty?
      flag = ARGV.shift
      case flag
      when "--broker-db" then broker_db = ARGV.shift
      when "--dispatcher-db" then dispatcher_db = ARGV.shift
      when "--dest" then dest_dir = ARGV.shift
      else
        warn "Unknown option: #{flag}"
        exit 2
      end
    end
    result = ControlPlaneBackup.backup!(
      broker_db_path: broker_db,
      dispatcher_db_path: dispatcher_db,
      destination_dir: dest_dir
    )
    puts JSON.pretty_generate(result)
  when "verify"
    bundle_dir = nil
    key = ENV["DISPATCHER_ENCRYPTION_KEY"] || ENV["DISPATCHER_TRANSCRIPT_KEY"]
    until ARGV.empty?
      flag = ARGV.shift
      case flag
      when "--bundle" then bundle_dir = ARGV.shift
      when "--transcript-key" then key = ARGV.shift
      else
        warn "Unknown option: #{flag}"
        exit 2
      end
    end
    result = ControlPlaneBackup.verify_restore!(
      bundle_dir: bundle_dir,
      transcript_encryption_key: key
    )
    puts JSON.pretty_generate(result)
  else
    warn "Usage: #{$PROGRAM_NAME} backup --broker-db PATH --dispatcher-db PATH --dest DIR | verify --bundle DIR [--transcript-key KEY]"
    exit 2
  end
end
