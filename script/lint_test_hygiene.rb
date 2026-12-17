#!/usr/bin/env ruby
# frozen_string_literal: true

errors = []

Dir.glob("{ap,runtime,harnesses/guest}/tests/**/*.rs").sort.each do |file|
  lines = File.readlines(file)
  lines.each_with_index do |line, idx|
    if line.match?(/\bwrite!\s*\([^;]*HTTP\/1\.1/)
      errors << "#{file}:#{idx + 1}: use format!(...) + write_all(...) instead of write!(...HTTP/1.1...) to avoid multi-syscall BrokenPipe races"
    end

    if line.match?(/while\s+![^\n]*\.exists\(\)/)
      window = lines[(idx + 1)..(idx + 10)]&.join.to_s
      if window.include?("read_to_string")
        errors << "#{file}:#{idx + 1}: do not poll .exists() before fs::read_to_string; poll until content is readable and non-empty (and write atomically via temp file + rename)"
      end
    end
  end
end

scripts_rs = "runtime/src/scripts.rs"
if File.exist?(scripts_rs)
  in_spawn_script = false
  File.readlines(scripts_rs).each_with_index do |line, idx|
    if line.match?(/^\s*(?:pub\s+)?async\s+fn\s+spawn_script\b/)
      in_spawn_script = true
    elsif in_spawn_script && line.start_with?("}")
      in_spawn_script = false
    elsif !in_spawn_script && line.include?("Command::new(")
      unless line.include?('Command::new("/bin/sh")')
        errors << "#{scripts_rs}:#{idx + 1}: use spawn_script() instead of raw Command::new() so Linux ETXTBSY is retried"
      end
    end
  end
end

Dir.glob("apps/*/test/**/*.rb").sort.each do |file|
  File.readlines(file).each_with_index do |line, idx|
    if line.match?(/"exp"\s*=>\s*Time\.now\.to_i\s*\+\s*60\b/)
      errors << "#{file}:#{idx + 1}: derive 60s exp from the same iat/now variable (e.g., base.fetch(\"iat\") + 60) instead of a second Time.now.to_i call"
    end

    if line.match?(/\.gets\.split\b/)
      errors << "#{file}:#{idx + 1}: guard socket.gets against nil before calling .split so empty connections do not kill mock server threads"
    end
  end
end

unless errors.empty?
  errors.each { |e| warn "error: #{e}" }
  exit 1
end
