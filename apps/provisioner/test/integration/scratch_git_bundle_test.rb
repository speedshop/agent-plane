require "test_helper"
require "fileutils"
require "open3"

class ScratchGitBundleTest < ActionDispatch::IntegrationTest
  PROVISIONER_TOKEN = "prov-scratch-bundle-test-token-1234567890".freeze
  AUTH = {"Authorization" => "Bearer #{PROVISIONER_TOKEN}"}.freeze

  setup do
    @prev_token = ENV["PROVISIONER_TOKEN"]
    @prev_data_dir = ENV["PROVISIONER_DATA_DIR"]
    @tmp_dir = Dir.mktmpdir("ap-prov-scratch-bundle-")
    ENV["PROVISIONER_TOKEN"] = PROVISIONER_TOKEN
    ENV["PROVISIONER_DATA_DIR"] = @tmp_dir
  end

  teardown do
    FileUtils.rm_rf(@tmp_dir) if @tmp_dir
    @prev_token.nil? ? ENV.delete("PROVISIONER_TOKEN") : ENV["PROVISIONER_TOKEN"] = @prev_token
    @prev_data_dir.nil? ? ENV.delete("PROVISIONER_DATA_DIR") : ENV["PROVISIONER_DATA_DIR"] = @prev_data_dir
  end

  def create_test_bundle(files)
    Dir.mktmpdir("ap-test-bundle-src-") do |dir|
      run_git!(dir, "init", "--quiet", "-b", "main")
      files.each do |rel, content|
        full = File.join(dir, rel)
        FileUtils.mkdir_p(File.dirname(full))
        File.write(full, content)
      end
      run_git!(dir, "add", "-A")
      run_git!(dir, "commit", "--quiet", "-m", "snapshot")
      run_git!(dir, "update-ref", "refs/scratch/upload", "HEAD")
      bundle_path = File.join(dir, "upload.bundle")
      run_git!(dir, "bundle", "create", bundle_path, "refs/scratch/upload")
      File.binread(bundle_path)
    end
  end

  def run_git!(dir, *args)
    env = {
      "GIT_AUTHOR_NAME" => "Test",
      "GIT_AUTHOR_EMAIL" => "test@example.com",
      "GIT_COMMITTER_NAME" => "Test",
      "GIT_COMMITTER_EMAIL" => "test@example.com"
    }
    out, err, status = Open3.capture3(env, "git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end

  test "POST /v1/sessions/:session_id/scratch_snapshot imports bundle, serves signed GET, and cleans up on revoke" do
    session_id = SecureRandom.hex(16)
    bundle = create_test_bundle("hello.txt" => "dirty tree content\n", "nested/file.rb" => "puts :ok\n")

    post "/v1/sessions/#{session_id}/scratch_snapshot",
      params: bundle,
      headers: AUTH.merge("CONTENT_TYPE" => "application/octet-stream", "X-Agent-Plane-Scratch-Branch" => "feat/dirty")

    assert_response :created
    body = response.parsed_body
    assert_equal session_id, body["session_id"]
    assert_match(/\Arefs\/scratch\/[a-f0-9]+\z/, body["ref"])
    assert body["scratch_git_url"].present?

    uri = URI.parse(body["scratch_git_url"])

    # Unauthenticated request without token is rejected
    get uri.path
    assert_response :unauthorized

    # Tampered token is rejected
    get "#{uri.path}?token=deadbeef"
    assert_response :unauthorized

    # Cross-session access with valid token from session A is rejected
    other_session = SecureRandom.hex(16)
    get uri.request_uri.sub(session_id, other_session)
    assert_response :unauthorized

    # Valid signed URL returns the bundle
    get uri.request_uri
    assert_response :ok
    assert_equal "application/octet-stream", response.media_type

    # Unpack returned bundle and verify exact files
    Dir.mktmpdir("ap-test-bundle-dst-") do |dst|
      downloaded = File.join(dst, "dl.bundle")
      File.binwrite(downloaded, response.body)
      checkout = File.join(dst, "repo")
      FileUtils.mkdir_p(checkout)
      run_git!(checkout, "init", "--quiet")
      run_git!(checkout, "fetch", "--quiet", downloaded, body["ref"])
      run_git!(checkout, "checkout", "--quiet", "FETCH_HEAD")
      assert_equal "dirty tree content\n", File.read(File.join(checkout, "hello.txt"))
      assert_equal "puts :ok\n", File.read(File.join(checkout, "nested/file.rb"))
    end

    # Session revoke deletes the scratch git store
    post "/v1/sessions/#{session_id}/revoke", headers: AUTH
    assert_response :ok

    get uri.request_uri
    assert_response :not_found
  end

  test "POST /v1/sessions/:session_id/scratch_snapshot rejects non-bundle payloads" do
    session_id = SecureRandom.hex(16)
    post "/v1/sessions/#{session_id}/scratch_snapshot",
      params: "not a git bundle",
      headers: AUTH.merge("CONTENT_TYPE" => "application/octet-stream")

    assert_response :bad_request
  end
end
