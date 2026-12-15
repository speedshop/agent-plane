#!/usr/bin/env ruby
# frozen_string_literal: true

errors = []

# 1. Rails: only apps/*/test/integration/ may hold tests (plus test_helper.rb & support/ helpers).
Dir.glob("apps/*/test").sort.each do |test_dir|
  Dir.children(test_dir).sort.each do |entry|
    path = File.join(test_dir, entry)
    if File.directory?(path) && !%w[integration support].include?(entry)
      errors << "disallowed Rails test directory: #{path} (only integration/ and support/ are allowed)"
    end
  end
  Dir.glob(File.join(test_dir, "**", "*_test.rb")).sort.each do |file|
    unless file.start_with?("#{test_dir}/integration/")
      errors << "disallowed Rails test file outside integration/: #{file}"
    end
  end
end

# 2. Rust: ban #[cfg(test)] and #[test] in src/ (integration tests belong in tests/).
# Existing files are grandfathered until migrated; no new src/ unit tests may be added.
rust_legacy = %w[
  ap/src/client.rs
  ap/src/client/pane.rs
  ap/src/daemon.rs
  ap/src/ergonomics.rs
  ap/src/existing.rs
  ap/src/preview_ingress.rs
  ap/src/services.rs
  ap/src/trust.rs
  ap/src/worker.rs
  harnesses/guest/src/container.rs
  runtime/src/engine.rs
  runtime/src/harness/pane.rs
  runtime/src/harness/relay.rs
]
Dir.glob("{ap,crates/*,runtime,harnesses/guest}/src/**/*.rs").sort.each do |file|
  next if file.include?("/tests/") || file.end_with?("/tests.rs")
  body = File.read(file)
  if body.match?(/#\[\s*(cfg\(\s*test\s*\)|test)\s*\]/) && !rust_legacy.include?(file)
    errors << "disallowed Rust unit test in src/: #{file} (put integration tests in tests/)"
  end
end

# 3. Go: require black-box external test packages (`package <name>_test`).
go_legacy = %w[
  gateways/preview/browser_test.go
  gateways/preview/proxy_test.go
  gateways/preview/tunnel/registry_test.go
  gateways/preview/tunnel/tokens_test.go
]
Dir.glob("gateways/**/*_test.go").sort.each do |file|
  pkg = File.read(file)[/^\s*package\s+(\w+)/, 1]
  if pkg && !pkg.end_with?("_test") && !go_legacy.include?(file)
    errors << "disallowed Go white-box unit test: #{file} (use black-box `package #{pkg}_test`)"
  end
end

unless errors.empty?
  errors.each { |e| warn "error: #{e}" }
  exit 1
end
