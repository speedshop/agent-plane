require "base64"
require "digest"
require "fileutils"

class ArtifactStore
  class Error < StandardError; end
  class NotFound < Error; end
  class InvalidPath < Error; end

  DEFAULT_MAX_TOTAL_BYTES = 50 * 1024 * 1024
  DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024

  CONTENT_TYPES = {
    ".txt" => "text/plain",
    ".log" => "text/plain",
    ".md" => "text/markdown",
    ".json" => "application/json",
    ".xml" => "application/xml",
    ".html" => "text/html",
    ".htm" => "text/html",
    ".csv" => "text/csv",
    ".yml" => "application/yaml",
    ".yaml" => "application/yaml",
    ".png" => "image/png",
    ".jpg" => "image/jpeg",
    ".jpeg" => "image/jpeg",
    ".gif" => "image/gif",
    ".webp" => "image/webp",
    ".svg" => "image/svg+xml",
    ".pdf" => "application/pdf"
  }.freeze

  BINARY_PREFIXES = %w[image/ application/pdf application/octet-stream].freeze

  def self.data_dir
    ENV["PROVISIONER_DATA_DIR"].presence || Rails.root.join("storage").to_s
  end

  def self.max_total_bytes
    raw = ENV["PROVISIONER_MAX_ARTIFACT_BYTES"]
    raw.present? ? raw.to_i : DEFAULT_MAX_TOTAL_BYTES
  end

  def self.max_file_bytes
    raw = ENV["PROVISIONER_MAX_ARTIFACT_FILE_BYTES"]
    raw.present? ? raw.to_i : DEFAULT_MAX_FILE_BYTES
  end

  def self.capture!(sandbox:, workspace_dir:, globs:)
    return [] if globs.nil? || globs.empty? || workspace_dir.nil? || !Dir.exist?(workspace_dir)

    workspace_real = File.realpath(workspace_dir)
    dest_root = File.join(data_dir, "artifacts", sanitize_id(sandbox.sandbox_id))
    total_cap = max_total_bytes
    file_cap = [max_file_bytes, total_cap].min

    matched_paths = []
    Array(globs).each do |glob|
      next unless glob.is_a?(String)
      pattern = glob.strip
      next if pattern.empty?
      next if unsafe_relative_path?(pattern)

      Dir.glob(pattern, File::FNM_DOTMATCH, base: workspace_real).sort.each do |rel|
        clean = rel.sub(%r{\A\./}, "")
        next if clean.empty? || clean == "." || clean == ".."
        next if unsafe_relative_path?(clean)
        matched_paths << clean
      end
    end
    matched_paths.uniq!

    manifest = []
    total_bytes = 0

    matched_paths.each do |rel_path|
      candidate = File.join(workspace_real, rel_path)
      next unless File.exist?(candidate) || File.symlink?(candidate)

      begin
        real_path = File.realpath(candidate)
      rescue Errno::ENOENT, Errno::ELOOP
        next
      end

      # Reject symlinks or paths resolving outside workspace_real.
      next unless within_root?(workspace_real, real_path)
      next unless File.file?(real_path)

      size = File.size(real_path)
      if size > file_cap
        manifest << {
          "warning" => "artifact_file_size_cap_exceeded",
          "path" => rel_path,
          "size_bytes" => size,
          "max_file_bytes" => file_cap
        }
        next
      end

      if total_bytes + size > total_cap
        manifest << {
          "warning" => "artifact_size_cap_exceeded",
          "path" => rel_path,
          "size_bytes" => size,
          "max_total_bytes" => total_cap
        }
        break
      end

      dest_path = File.join(dest_root, rel_path)
      FileUtils.mkdir_p(File.dirname(dest_path))
      FileUtils.cp(real_path, dest_path)

      sha256 = Digest::SHA256.file(dest_path).hexdigest
      content_type = detect_content_type(rel_path)

      record = SandboxArtifact.find_or_initialize_by(
        sandbox_id: sandbox.sandbox_id,
        path: rel_path
      )
      record.update!(
        session_id: sandbox.session_id,
        size_bytes: size,
        sha256: sha256,
        content_type: content_type,
        storage_path: dest_path
      )

      total_bytes += size
      manifest << {
        "path" => rel_path,
        "size_bytes" => size,
        "sha256" => sha256,
        "content_type" => content_type
      }
    end

    manifest
  end

  def self.read_artifact(sandbox_id:, session_id:, path:)
    raise InvalidPath, "artifact path is required" unless path.is_a?(String) && !path.strip.empty?
    clean_path = path.sub(%r{\A\./}, "")
    raise InvalidPath, "invalid artifact path" if unsafe_relative_path?(clean_path)

    artifact = SandboxArtifact.find_by(
      sandbox_id: sandbox_id,
      session_id: session_id,
      path: clean_path
    )
    raise NotFound, "artifact not found: #{clean_path}" unless artifact
    raise NotFound, "artifact file missing on disk" unless File.file?(artifact.storage_path)

    sandbox_artifacts_root = File.realpath(File.join(data_dir, "artifacts", sanitize_id(sandbox_id)))
    real_storage = File.realpath(artifact.storage_path)
    raise InvalidPath, "artifact path escapes storage root" unless within_root?(sandbox_artifacts_root, real_storage)

    raw = File.binread(real_storage)
    encoding, content = encode_content(raw, artifact.content_type)

    {
      "path" => artifact.path,
      "size_bytes" => artifact.size_bytes,
      "sha256" => artifact.sha256,
      "content_type" => artifact.content_type,
      "encoding" => encoding,
      "content" => content,
      "untrusted" => true
    }
  end

  def self.unsafe_relative_path?(path)
    return true if path.include?("\0")
    return true if path.start_with?("/")
    path.split("/").include?("..")
  end

  def self.within_root?(root_real, target_real)
    target_real.start_with?("#{root_real}/")
  end

  def self.sanitize_id(id)
    id.to_s.gsub(/[^A-Za-z0-9._-]/, "_")
  end

  def self.detect_content_type(path)
    ext = File.extname(path).downcase
    CONTENT_TYPES.fetch(ext, "application/octet-stream")
  end

  def self.encode_content(raw, content_type)
    force_binary = content_type.start_with?("image/") || content_type == "application/pdf"
    unless force_binary || raw.include?("\0")
      utf8 = raw.dup.force_encoding(Encoding::UTF_8)
      return ["utf-8", utf8] if utf8.valid_encoding?
    end
    ["base64", Base64.strict_encode64(raw)]
  end
end
