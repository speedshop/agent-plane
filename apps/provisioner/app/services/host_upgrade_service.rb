# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "tmpdir"

# Manages non-disruptive compute host runtime and harness image upgrades.
#
# Each release is stored under an immutable versioned directory
# (<root>/releases/<version>/release.json) and switched atomically via
# <root>/current.json. Running sandboxes stay pinned to their original release
# and copy-on-write snapshot clones, while new snapshot builds and newly
# launched sandboxes automatically resolve the upgraded `current` release.
# Old releases are only eligible for GC once zero running sandboxes pin them.
class HostUpgradeService
  class UpgradeError < StandardError; end
  class ValidationError < UpgradeError; end

  IDENTIFIER_PATTERN = /\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\z/
  SHA256_PATTERN = /\A[0-9a-f]{64}\z/
  HARNESS_IMAGE_PATTERN = /\Asha256:[0-9a-f]{64}\z/

  def self.default_root
    ENV["PROVISIONER_HOST_RELEASES_DIR"].presence || Rails.root.join("storage", "host_releases").to_s
  end

  def initialize(root: self.class.default_root)
    @root = File.expand_path(root)
    ensure_layout!
  end

  attr_reader :root

  def current_release
    pointer_path = File.join(@root, "current.json")
    return nil unless File.file?(pointer_path)

    pointer = JSON.parse(File.read(pointer_path))
    load_release(pointer.fetch("version"))
  end

  def upgrade!(version:, runtime_sha256:, sandbox_image_sha256:, harness_images:)
    validate_release!(
      version: version,
      runtime_sha256: runtime_sha256,
      sandbox_image_sha256: sandbox_image_sha256,
      harness_images: harness_images
    )

    previous = current_release
    release_dir = File.join(@root, "releases", version)
    manifest = {
      "version" => version,
      "runtime_sha256" => runtime_sha256,
      "sandbox_image_sha256" => sandbox_image_sha256,
      "harness_images" => harness_images.transform_keys(&:to_s).sort.to_h,
      "installed_at" => Time.now.utc.iso8601(6)
    }

    if Dir.exist?(release_dir)
      existing = load_release(version)
      unless existing["runtime_sha256"] == manifest["runtime_sha256"] &&
          existing["sandbox_image_sha256"] == manifest["sandbox_image_sha256"] &&
          existing["harness_images"] == manifest["harness_images"]
        raise ValidationError, "release #{version} already exists with different digests"
      end
    else
      stage_dir = Dir.mktmpdir(".stage-", File.join(@root, "releases"))
      begin
        manifest_path = File.join(stage_dir, "release.json")
        File.write(manifest_path, JSON.pretty_generate(manifest))
        File.chmod(0o400, manifest_path)
        File.chmod(0o500, stage_dir)
        File.rename(stage_dir, release_dir)
      rescue StandardError
        make_writable_recursive(stage_dir) if Dir.exist?(stage_dir)
        FileUtils.rm_rf(stage_dir)
        raise
      end
    end

    write_atomic_json(File.join(@root, "current.json"), {"version" => version})

    {
      "previous_version" => previous&.fetch("version", nil),
      "active_version" => version,
      "release" => load_release(version),
      "untouched_running_sandboxes" => running_sandboxes.map { |pin| pin.fetch("sandbox_id") }
    }
  end

  def pin_sandbox!(sandbox_id:, cow_clone_path:, snapshot_scope: nil)
    validate_identifier!(sandbox_id, "sandbox_id")
    release = current_release
    raise UpgradeError, "no active host release installed" if release.nil?

    pin = {
      "sandbox_id" => sandbox_id,
      "release_version" => release.fetch("version"),
      "runtime_sha256" => release.fetch("runtime_sha256"),
      "sandbox_image_sha256" => release.fetch("sandbox_image_sha256"),
      "harness_images" => release.fetch("harness_images"),
      "snapshot_scope" => snapshot_scope,
      "cow_clone_path" => cow_clone_path.to_s,
      "running" => true
    }
    write_atomic_json(sandbox_pin_path(sandbox_id), pin)
    pin
  end

  def stop_sandbox!(sandbox_id:)
    validate_identifier!(sandbox_id, "sandbox_id")
    pin = sandbox_pin(sandbox_id)
    raise UpgradeError, "unknown sandbox #{sandbox_id}" if pin.nil?

    pin["running"] = false
    write_atomic_json(sandbox_pin_path(sandbox_id), pin)
    pin
  end

  def sandbox_pin(sandbox_id)
    validate_identifier!(sandbox_id, "sandbox_id")
    path = sandbox_pin_path(sandbox_id)
    return nil unless File.file?(path)

    JSON.parse(File.read(path))
  end

  def running_sandboxes
    Dir.glob(File.join(@root, "sandboxes", "*.json")).sort.filter_map do |path|
      pin = JSON.parse(File.read(path))
      pin if pin["running"] == true
    end
  end

  def gc_unreferenced_releases!
    pinned_versions = running_sandboxes.map { |pin| pin.fetch("release_version") }.uniq
    active = current_release
    pinned_versions << active.fetch("version") if active

    removed = []
    releases_root = File.join(@root, "releases")
    Dir.children(releases_root).sort.each do |entry|
      next if entry.start_with?(".")
      next if pinned_versions.include?(entry)

      dir = File.join(releases_root, entry)
      next unless File.directory?(dir)

      make_writable_recursive(dir)
      FileUtils.rm_rf(dir)
      removed << entry
    end

    {
      "removed_versions" => removed,
      "retained_versions" => pinned_versions.uniq.sort
    }
  end

  def snapshot_scope_for(project:, compartment:, repository:, release: current_release)
    raise UpgradeError, "no active host release installed" if release.nil?

    Digest::SHA256.hexdigest(JSON.generate([
      "ap-snapshot-v2",
      project.to_s,
      compartment.to_s,
      repository.to_s,
      release.fetch("runtime_sha256"),
      release.fetch("sandbox_image_sha256")
    ]))
  end

  private

  def ensure_layout!
    FileUtils.mkdir_p(@root)
    File.chmod(0o700, @root)
    %w[releases sandboxes].each do |sub|
      dir = File.join(@root, sub)
      FileUtils.mkdir_p(dir)
      File.chmod(0o700, dir)
    end
  end

  def load_release(version)
    validate_identifier!(version, "version")
    path = File.join(@root, "releases", version, "release.json")
    raise UpgradeError, "release #{version} not found" unless File.file?(path)

    JSON.parse(File.read(path))
  end

  def sandbox_pin_path(sandbox_id)
    File.join(@root, "sandboxes", "#{sandbox_id}.json")
  end

  def validate_release!(version:, runtime_sha256:, sandbox_image_sha256:, harness_images:)
    validate_identifier!(version, "version")
    unless runtime_sha256.is_a?(String) && runtime_sha256.match?(SHA256_PATTERN)
      raise ValidationError, "runtime_sha256 must be 64 lowercase hex characters"
    end
    unless sandbox_image_sha256.is_a?(String) && sandbox_image_sha256.match?(SHA256_PATTERN)
      raise ValidationError, "sandbox_image_sha256 must be 64 lowercase hex characters"
    end
    unless harness_images.is_a?(Hash) && !harness_images.empty?
      raise ValidationError, "harness_images must be a non-empty object"
    end

    harness_images.each do |name, digest|
      validate_identifier!(name.to_s, "harness name")
      unless digest.is_a?(String) && digest.match?(HARNESS_IMAGE_PATTERN)
        raise ValidationError, "harness image #{name} must be sha256:<64-hex>"
      end
    end
  end

  def validate_identifier!(value, label)
    unless value.is_a?(String) && value.match?(IDENTIFIER_PATTERN) && !value.include?("..")
      raise ValidationError, "invalid #{label}"
    end
  end

  def write_atomic_json(path, payload)
    dir = File.dirname(path)
    tmp = File.join(dir, ".#{File.basename(path)}.tmp.#{Process.pid}.#{SecureRandom.hex(6)}")
    File.open(tmp, "wx", 0o600) do |f|
      f.write(JSON.pretty_generate(payload))
      f.fsync
    end
    File.rename(tmp, path)
  rescue StandardError
    FileUtils.rm_f(tmp) if tmp
    raise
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
