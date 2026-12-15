#!/usr/bin/env ruby
# frozen_string_literal: true

require_relative "../../apps/broker/lib/control_plane_backup"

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
