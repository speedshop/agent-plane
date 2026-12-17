#!/usr/bin/env ruby
# frozen_string_literal: true

require "set"
require "yaml"

FORBIDDEN_HOSTS = Set.new(%w[
  docker.io
  index.docker.io
  registry-1.docker.io
  registry.hub.docker.com
]).freeze

LOCAL_IMAGE_PREFIXES = %w[ap-].freeze

def tracked_files
  `git ls-files`.lines(chomp: true).select { |f| File.file?(f) }
end

def valid_external_ref?(ref)
  first_segment = ref.split("/", 2).first.to_s
  has_host = ref.include?("/") && (first_segment.include?(".") || first_segment.include?(":") || first_segment == "localhost")
  has_host && !FORBIDDEN_HOSTS.include?(first_segment.downcase)
end

def check_dockerfile_lines(path, lines, errors)
  args = {}
  stages = Set.new

  lines.each_with_index do |raw, idx|
    lineno = idx + 1
    line = raw.strip
    next if line.empty? || line.start_with?("#")

    if line =~ /\AARG\s+([A-Za-z_][A-Za-z0-9_]*)(?:=(.*))?\z/i
      name = Regexp.last_match(1)
      val = Regexp.last_match(2).to_s.strip.gsub(/\A["']|["']\z/, "")
      args[name] = val unless val.empty?
      next
    end

    next unless line =~ /\AFROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?/i

    raw_ref = Regexp.last_match(1)
    stage_name = Regexp.last_match(2)
    stages.add(stage_name.downcase) if stage_name

    resolved = raw_ref.gsub(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/) do
      key = Regexp.last_match(1) || Regexp.last_match(2)
      args.fetch(key, Regexp.last_match(0))
    end

    next if resolved.downcase == "scratch"
    next if stages.include?(resolved.downcase)
    next if valid_external_ref?(resolved)

    errors << "#{path}:#{lineno}: FROM #{raw_ref} resolves to Docker Hub or unqualified image (#{resolved}); use mirror.gcr.io/library/... or ghcr.io/..."
  end
end

def check_compose(path, errors)
  doc = YAML.safe_load(File.read(path), aliases: true)
  return unless doc.is_a?(Hash) && doc["services"].is_a?(Hash)

  doc["services"].each do |service_name, cfg|
    next unless cfg.is_a?(Hash)

    image = cfg["image"].to_s.strip
    next if image.empty?
    next if !image.include?("/") && LOCAL_IMAGE_PREFIXES.any? { |p| image.start_with?(p) }
    next if valid_external_ref?(image)

    errors << "#{path}: service #{service_name.inspect} uses Docker Hub or unqualified image #{image.inspect}; use mirror.gcr.io/library/... or ghcr.io/..."
  end
end

def check_workflow(path, errors)
  content = File.read(path)
  check_dockerfile_lines(path, content.lines, errors)

  doc = YAML.safe_load(content, aliases: true)
  return unless doc.is_a?(Hash) && doc["jobs"].is_a?(Hash)

  doc["jobs"].each do |job_id, job|
    next unless job.is_a?(Hash) && job["steps"].is_a?(Array)

    job["steps"].each_with_index do |step, idx|
      next unless step.is_a?(Hash)

      uses = step["uses"].to_s
      next unless uses.start_with?("docker/setup-buildx-action@")

      with_cfg = step["with"].is_a?(Hash) ? step["with"] : {}
      next if with_cfg["driver"].to_s.strip == "docker"

      driver_opts = with_cfg["driver-opts"].to_s
      image_opt = driver_opts.lines.map(&:strip).find { |l| l.start_with?("image=") }
      image_ref = image_opt&.sub(/\Aimage=/, "").to_s.strip

      if image_ref.empty? || !valid_external_ref?(image_ref)
        errors << "#{path}: job #{job_id} step #{idx + 1} (docker/setup-buildx-action) must set driver-opts: image=mirror.gcr.io/moby/buildkit:... to avoid Docker Hub pulls"
      end
    end
  end
end

def check_base_images_manifest(path, errors)
  File.readlines(path, chomp: true).each_with_index do |raw, idx|
    lineno = idx + 1
    line = raw.strip
    next if line.empty? || line.start_with?("#")

    src, dst = line.split(/\s+/, 2)
    next if src.to_s.empty? || dst.to_s.empty?

    unless valid_external_ref?(src)
      errors << "#{path}:#{lineno}: source #{src} must not pull from Docker Hub"
    end

    if src.include?("@sha256:") && src.split("@", 2).first.include?(":")
      errors << "#{path}:#{lineno}: source #{src} combines both :tag and @sha256:, which skopeo rejects (drop :tag when pinning by digest)"
    end
  end
end

errors = []
files = tracked_files

files.each do |path|
  base = File.basename(path)
  if base == "Dockerfile" || base.start_with?("Dockerfile.") || base.end_with?(".Dockerfile")
    check_dockerfile_lines(path, File.readlines(path), errors)
  elsif base.match?(/\Adocker-compose.*\.ya?ml\z/)
    check_compose(path, errors)
  elsif path.start_with?(".github/workflows/") && path.end_with?(".yml", ".yaml")
    check_workflow(path, errors)
  elsif path == "script/base-images.txt"
    check_base_images_manifest(path, errors)
  end
end

unless errors.empty?
  errors.each { |e| warn "docker-registry-lint error: #{e}" }
  exit 1
end
