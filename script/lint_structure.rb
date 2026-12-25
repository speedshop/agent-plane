#!/usr/bin/env ruby
# frozen_string_literal: true

require "json"
require "set"

MANIFEST_PATH = "deploy/images.json"
VALID_KINDS = %w[service harness helper].freeze
VALID_HOSTS = %w[work-vm sfactory].freeze
ALLOWED_IMAGE_KEYS = %w[image kind host harness dockerfile context target watch_paths].freeze
EXCLUDED_DOCKERFILE_DIR_RE = %r{(?:\A|/)(?:\.git|\.worktrees|node_modules|target|tmp)/}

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

def valid_relative_path?(value)
  value.is_a?(String) &&
    !value.empty? &&
    !value.start_with?("/") &&
    !value.split("/").include?("..")
end

def dockerfile_stages(path)
  File.readlines(path, chomp: true).filter_map do |line|
    match = line.match(/\A\s*FROM\s+.+\s+AS\s+([^\s#]+)/i)
    match && match[1]
  end
end

def validate_images_manifest(errors)
  unless File.file?(MANIFEST_PATH)
    errors << "#{MANIFEST_PATH}: missing image build manifest"
    return
  end

  manifest = begin
    JSON.parse(File.read(MANIFEST_PATH))
  rescue JSON::ParserError => e
    errors << "#{MANIFEST_PATH}: invalid JSON (#{e.message})"
    return
  end

  unless manifest.is_a?(Hash)
    errors << "#{MANIFEST_PATH}: top-level value must be a JSON object"
    return
  end

  unless manifest["version"] == 1
    errors << "#{MANIFEST_PATH}: version must be 1"
  end

  images = manifest["images"]
  unless images.is_a?(Hash) && !images.empty?
    errors << "#{MANIFEST_PATH}: images must be a non-empty object"
    return
  end

  declared_dockerfiles = Set.new
  stage_cache = {}

  images.each do |name, entry|
    prefix = "#{MANIFEST_PATH}: images.#{name}"
    unless entry.is_a?(Hash)
      errors << "#{prefix}: entry must be an object"
      next
    end

    unknown_keys = entry.keys - ALLOWED_IMAGE_KEYS
    unless unknown_keys.empty?
      errors << "#{prefix}: unknown keys #{unknown_keys.sort.join(', ')}"
    end

    unless entry["image"].is_a?(String) && !entry["image"].empty?
      errors << "#{prefix}: image must be a non-empty string"
    end

    kind = entry["kind"]
    unless VALID_KINDS.include?(kind)
      errors << "#{prefix}: kind must be one of #{VALID_KINDS.join(', ')}"
    end

    if %w[service harness].include?(kind)
      unless VALID_HOSTS.include?(entry["host"])
        errors << "#{prefix}: host must be one of #{VALID_HOSTS.join(', ')} for kind=#{kind}"
      end
    elsif entry.key?("host") && !VALID_HOSTS.include?(entry["host"])
      errors << "#{prefix}: host must be one of #{VALID_HOSTS.join(', ')}"
    end

    if kind == "harness"
      unless entry["harness"].is_a?(String) && !entry["harness"].empty?
        errors << "#{prefix}: harness must be a non-empty string for kind=harness"
      end
    end

    dockerfile = entry["dockerfile"]
    if !valid_relative_path?(dockerfile) || !File.file?(dockerfile)
      errors << "#{prefix}: dockerfile #{dockerfile.inspect} does not exist"
    else
      declared_dockerfiles << dockerfile
      if entry.key?("target")
        target = entry["target"]
        if !target.is_a?(String) || target.empty?
          errors << "#{prefix}: target must be a non-empty string when present"
        else
          stage_cache[dockerfile] ||= dockerfile_stages(dockerfile)
          unless stage_cache[dockerfile].include?(target)
            errors << "#{prefix}: target #{target.inspect} not found as a FROM ... AS stage in #{dockerfile}"
          end
        end
      end
    end

    context = entry["context"]
    if !valid_relative_path?(context) || !File.directory?(context)
      errors << "#{prefix}: context #{context.inspect} is not an existing directory"
    end

    watch_paths = entry["watch_paths"]
    if !watch_paths.is_a?(Array) || watch_paths.empty?
      errors << "#{prefix}: watch_paths must be a non-empty array"
    else
      watch_paths.each do |wp|
        if !valid_relative_path?(wp) || wp.end_with?("/") || !File.exist?(wp)
          errors << "#{prefix}: watch_paths entry #{wp.inspect} must be an existing relative path without trailing slash"
        end
      end
    end
  end

  repo_dockerfiles = Dir.glob("**/Dockerfile").reject { |p| p.match?(EXCLUDED_DOCKERFILE_DIR_RE) }.sort
  orphan_dockerfiles = repo_dockerfiles - declared_dockerfiles.to_a
  orphan_dockerfiles.each do |df|
    errors << "#{MANIFEST_PATH}: orphan Dockerfile #{df} is not declared in images"
  end
end

validate_images_manifest(errors)

profile = JSON.parse(File.read("harnesses/profile.json"))
job = File.read("deploy/nomad/harness.nomad.hcl")
unless job.match?(/^\s*memory_max\s*=\s*#{profile.fetch("memory_mib")}\s*$/)
  errors << "Nomad harness memory_max must match harnesses/profile.json"
end

Dir.glob("apps/broker/app/controllers/**/*.rb").sort.each do |controller_path|
  content = File.read(controller_path)
  if content.match?(/\bNet::HTTP\.(?:new|start)\b/)
    errors << "#{controller_path}: controllers must not instantiate Net::HTTP directly; route outbound credentialed HTTP through BrokerUpstreamClient"
  end
end

unless errors.empty?
  errors.each { |e| warn "structure-lint error: #{e}" }
  exit 1
end
