require "fileutils"
require "open3"
require "openssl"
require "securerandom"
require "tmpdir"

class ScratchGitStore
  class Error < StandardError; end
  class NotFound < Error; end

  MAX_BUNDLE_BYTES = 32 * 1024 * 1024
  BUNDLE_HEADERS = ["# v2 git bundle\n", "# v3 git bundle\n"].freeze
  REF_PATTERN = /\Arefs\/scratch\/[A-Za-z0-9._-]+\z/

  GIT_IDENTITY_ENV = {
    "GIT_AUTHOR_NAME" => "agent-plane",
    "GIT_AUTHOR_EMAIL" => "sandbox@agent-plane.local",
    "GIT_COMMITTER_NAME" => "agent-plane",
    "GIT_COMMITTER_EMAIL" => "sandbox@agent-plane.local"
  }.freeze

  def self.data_dir
    ENV["PROVISIONER_DATA_DIR"].presence || Rails.root.join("storage").to_s
  end

  def self.bare_repo_path(session_id)
    raise Error, "invalid session_id" unless session_id.is_a?(String) && !session_id.strip.empty?
    sanitized = session_id.gsub(/[^A-Za-z0-9._-]/, "_")
    raise Error, "invalid session_id" if sanitized.empty? || sanitized == "." || sanitized == ".."

    File.join(data_dir, "scratch_git", "#{sanitized}.git")
  end

  def self.ensure_bare_repo!(session_id)
    repo_path = bare_repo_path(session_id)
    unless File.exist?(File.join(repo_path, "HEAD"))
      FileUtils.mkdir_p(File.dirname(repo_path))
      run_git!({}, "git", "init", "--bare", "--quiet", repo_path)
    end
    repo_path
  end

  def self.snapshot_workspace!(session_id:, workspace_dir:)
    raise Error, "workspace_dir does not exist" unless workspace_dir.present? && Dir.exist?(workspace_dir)

    repo_path = ensure_bare_repo!(session_id)
    snapshot_id = SecureRandom.hex(12)
    ref = "refs/scratch/#{snapshot_id}"

    Dir.mktmpdir("ap-scratch-idx-") do |tmp_dir|
      tmp_index = File.join(tmp_dir, "index")

      if File.exist?(File.join(workspace_dir, ".git"))
        env = GIT_IDENTITY_ENV.merge("GIT_INDEX_FILE" => tmp_index)
        run_git!(env, "git", "-C", workspace_dir, "add", "-A")
        tree = run_git!(env, "git", "-C", workspace_dir, "write-tree").strip

        has_head = system("git", "-C", workspace_dir, "rev-parse", "--verify", "--quiet", "HEAD", out: File::NULL, err: File::NULL)
        commit = if has_head
          run_git!(env, "git", "-C", workspace_dir, "commit-tree", tree, "-p", "HEAD", "-m", "scratch snapshot #{snapshot_id}").strip
        else
          run_git!(env, "git", "-C", workspace_dir, "commit-tree", tree, "-m", "scratch snapshot #{snapshot_id}").strip
        end

        run_git!(env, "git", "-C", workspace_dir, "push", "--quiet", repo_path, "#{commit}:#{ref}")
      else
        tmp_git_dir = File.join(tmp_dir, "gitdir")
        run_git!({}, "git", "init", "--bare", "--quiet", tmp_git_dir)
        env = GIT_IDENTITY_ENV.merge(
          "GIT_DIR" => tmp_git_dir,
          "GIT_WORK_TREE" => workspace_dir,
          "GIT_INDEX_FILE" => tmp_index
        )
        run_git!(env, "git", "add", "-A")
        tree = run_git!(env, "git", "write-tree").strip
        commit = run_git!(env, "git", "commit-tree", tree, "-m", "scratch snapshot #{snapshot_id}").strip
        run_git!(env, "git", "push", "--quiet", repo_path, "#{commit}:#{ref}")
      end
    end

    {ref: ref, bare_repo_path: repo_path}
  end

  def self.import_bundle!(session_id:, bundle_bytes:, branch: nil)
    raise Error, "bundle payload is empty" unless bundle_bytes.is_a?(String) && !bundle_bytes.empty?
    raise Error, "bundle exceeds maximum size" if bundle_bytes.bytesize > MAX_BUNDLE_BYTES
    unless BUNDLE_HEADERS.any? { |header| bundle_bytes.b.start_with?(header.b) }
      raise Error, "invalid git bundle header"
    end

    repo_path = ensure_bare_repo!(session_id)
    snapshot_id = SecureRandom.hex(12)
    ref = "refs/scratch/#{snapshot_id}"

    Dir.mktmpdir("ap-scratch-import-") do |tmp_dir|
      bundle_path = File.join(tmp_dir, "upload.bundle")
      File.binwrite(bundle_path, bundle_bytes)
      run_git!({}, "git", "-C", repo_path, "fetch", "--quiet", bundle_path, "refs/scratch/upload:#{ref}")
    end

    {ref: ref, snapshot_id: snapshot_id, bare_repo_path: repo_path, branch: branch}
  end

  def self.export_bundle!(session_id:, ref:)
    repo_path = bare_repo_path(session_id)
    raise NotFound, "scratch git store not found for session" unless File.exist?(File.join(repo_path, "HEAD"))
    raise Error, "invalid scratch ref" unless ref.is_a?(String) && REF_PATTERN.match?(ref)

    exists = system("git", "-C", repo_path, "rev-parse", "--verify", "--quiet", ref, out: File::NULL, err: File::NULL)
    raise NotFound, "scratch ref not found" unless exists

    Dir.mktmpdir("ap-scratch-export-") do |tmp_dir|
      bundle_path = File.join(tmp_dir, "export.bundle")
      run_git!({}, "git", "-C", repo_path, "bundle", "create", bundle_path, ref)
      File.binread(bundle_path)
    end
  end

  def self.sign_read_token(session_id:, ref:, secret:)
    raise Error, "missing signing secret" unless secret.is_a?(String) && !secret.empty?

    OpenSSL::HMAC.hexdigest("SHA256", secret, "ap-scratch-git-v1:#{session_id}:#{ref}")
  end

  def self.verify_read_token(token, session_id:, ref:, secret:)
    return false unless token.is_a?(String) && !token.empty? && secret.is_a?(String) && !secret.empty?

    expected = sign_read_token(session_id: session_id, ref: ref, secret: secret)
    ActiveSupport::SecurityUtils.secure_compare(token, expected)
  end

  def self.checkout_snapshot!(session_id:, ref:, target_dir:)
    repo_path = bare_repo_path(session_id)
    raise Error, "scratch git store not found for session" unless File.exist?(File.join(repo_path, "HEAD"))
    raise Error, "invalid scratch ref" unless ref.is_a?(String) && /\Arefs\/scratch\/[A-Za-z0-9._-]+\z/.match?(ref)

    FileUtils.mkdir_p(target_dir)
    run_git!({}, "git", "-C", target_dir, "init", "--quiet")
    run_git!({}, "git", "-C", target_dir, "fetch", "--quiet", "--depth=1", repo_path, ref)
    run_git!({}, "git", "-C", target_dir, "checkout", "--quiet", "--detach", "FETCH_HEAD")
    target_dir
  end

  def self.cleanup_session!(session_id:)
    repo_path = bare_repo_path(session_id)
    FileUtils.rm_rf(repo_path) if File.exist?(repo_path)
    true
  end

  def self.run_git!(env, *cmd)
    stdout, stderr, status = Open3.capture3(env, *cmd)
    unless status.success?
      raise Error, "git command failed (#{cmd.join(" ")}): #{stderr.strip}"
    end
    stdout
  end
end
