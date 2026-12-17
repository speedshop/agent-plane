#!/usr/bin/env ruby
# frozen_string_literal: true

# Filesystem structural checks that do not belong to a language linter.
errors = []

# 1. Keep vendored apps/dispatcher/lib/adapter/* in sync with harnesses/adapter/*.
%w[index.mjs config_layout.mjs bin/ap-adapter.mjs].each do |rel|
  canonical = File.join("harnesses/adapter", rel)
  vendored = File.join("apps/dispatcher/lib/adapter", rel)
  if File.file?(canonical) && File.file?(vendored) && File.read(canonical) != File.read(vendored)
    errors << "#{vendored}: drifted out of sync with #{canonical} (copy canonical adapter)"
  end
end

# 2. Rails apps must never have duplicate ActiveRecord migration version prefixes.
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
