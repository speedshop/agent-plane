#!/usr/bin/env ruby
# frozen_string_literal: true

errors = []

Dir.glob("apps/*/db/migrate").sort.each do |migrate_dir|
  by_version = Hash.new { |h, k| h[k] = [] }
  Dir.glob(File.join(migrate_dir, "*.rb")).sort.each do |file|
    if File.basename(file) =~ /\A(\d+)_/
      by_version[Regexp.last_match(1)] << File.basename(file)
    end
  end
  by_version.each do |version, files|
    next if files.size <= 1

    errors << "#{migrate_dir}: duplicate ActiveRecord migration version #{version}: #{files.join(', ')}"
  end
end

unless errors.empty?
  errors.each { |e| warn "structure-lint error: #{e}" }
  exit 1
end
