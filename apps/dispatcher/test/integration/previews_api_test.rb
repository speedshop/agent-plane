require "test_helper"

class PreviewsApiTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  PATH = "/v1/previews"
  SESSION = "3" * 32
  ID = "4" * 32

  setup do
    @scope = launch_claims.slice("aud", "project", "repository", "compartment", "policy_revision", "iat")
      .merge("exp" => Time.now.to_i + 30, "session_id" => SESSION)
    @claims = @scope.merge("jti" => ID, "sub" => SANDBOX_ID, "port" => 3000, "audience" => "operator", "lease_seconds" => 300)
    @result = {"preview_id" => ID, "sandbox_id" => SANDBOX_ID, "port" => 3000,
      "audience" => "operator", "expires_at" => Time.now.to_i + 120, "status" => "connected"}
    @workspace = SandboxOperation.create!(@scope.except("aud", "iat", "exp").merge(owner: "operator",
      broker_id: "test-broker", operation_id: OPERATION_ID, sandbox_id: SANDBOX_ID, launch_digest: "digest", status: "running"))
  end

  test "authenticates operator and requires exact signed scope, live placement and private audience" do
    with_broker do
      post PATH, params: {launch: token}, as: :json
      assert_response :unauthorized
      post "#{PATH}/#{ID}/revoke", params: {launch: revoke_token}, as: :json
      assert_response :unauthorized
      [{"sub" => ID}, {"session_id" => ID}, {"project" => "other"}, {"port" => 3000.0}, {"port" => 0},
        {"audience" => "public"}, {"exp" => Time.now.to_i - 1}, {"url" => "http://elsewhere"}].each do |change|
        submit(token(change))
        assert_response :forbidden
      end
      submit(sign(@claims))
      assert_response :forbidden
      @workspace.update!(owner: "other")
      submit(token)
      assert_response :forbidden
      @workspace.update!(owner: "operator", status: "suspended")
      submit(token)
      assert_response :forbidden
      assert_equal 0, PreviewOperation.count
      assert @broker_requests.empty?
    end
  end

  test "records the exact operation before forwarding, retries without a retarget, and revokes after suspension" do
    with_broker(unix: true) do
      launch = token
      reply nil
      submit(launch)
      assert_response :bad_gateway
      operation = PreviewOperation.sole
      assert_equal Digest::SHA256.hexdigest(launch), operation.launch_digest
      assert_nil operation.expires_at
      submit(token("port" => 4000))
      assert_response :conflict
      reply 200, @result
      travel(35.seconds) { submit(launch) }
      assert_response :ok
      assert_equal @result, response.parsed_body
      assert_equal "no-store", response.headers["Cache-Control"]
      assert_equal @result["expires_at"], operation.reload.expires_at
      2.times { assert_forwarded(PATH, launch) }
      @workspace.update!(status: "suspended")
      revoke(revoke_token("session_id" => OPERATION_ID))
      assert_response :forbidden
      reply 200, preview_id: ID, status: "revoked"
      revoke(revoke_token)
      assert_response :ok
      assert_forwarded("#{PATH}/#{ID}/revoke", revoke_token)
      assert operation.reload.revoked_at
      @workspace.update!(status: "running")
      submit(launch)
      assert_response :conflict
      assert @broker_requests.empty?
    end
  end

  test "a late first confirmation cannot extend the original authorization or race suspension" do
    with_broker do
      reply nil
      submit(token)
      assert_response :bad_gateway
      travel 350.seconds do
        reply 200, @result.merge("expires_at" => Time.now.to_i + 50)
        submit(token)
        assert_response :bad_gateway
        assert_nil PreviewOperation.sole.expires_at
      end
      preview = PreviewOperation.sole
      preview.sandbox_operation
      @workspace.update!(status: "suspended")
      assert_raises(PreviewOperation::Conflict) { preview.confirm!(@result, 300, @claims.fetch("exp")) }
      assert_nil preview.reload.expires_at
    end
  end

  test "comments cannot disguise non-JSON preview receipts" do
    with_broker do
      reply 200, "/*note*/#{JSON.generate(@result)}"
      submit(token)
      assert_response :bad_gateway
      assert_nil PreviewOperation.sole.expires_at
      reply 200, "/*note*/#{JSON.generate(preview_id: ID, status: "revoked")}"
      revoke(revoke_token)
      assert_response :bad_gateway
      assert_nil PreviewOperation.sole.revoked_at
    end
  end

  test "rejects contradictory or overbroad receipts without returning secrets" do
    with_broker do
      [{"preview_id" => SESSION}, {"sandbox_id" => ID}, {"port" => 3000.0}, {"audience" => "public"},
        {"expires_at" => Time.now.to_i + 400}, {"lease" => "secret"}].each do |change|
        reply 200, @result.merge(change)
        submit(token)
        assert_response :bad_gateway
        assert_equal({"error" => "broker_unconfirmed"}, response.parsed_body)
        assert_nil PreviewOperation.sole.expires_at
      end
      reply 503, error: "preview_busy"
      submit(token)
      assert_response :service_unavailable
      reply 200, preview_id: SESSION, status: "revoked"
      revoke(revoke_token)
      assert_response :bad_gateway
      assert_nil PreviewOperation.sole.revoked_at
    end
  end

  test "discovery requires the operator bearer, lowercase path ids, and no query" do
    with_broker(unix: true) do
      get discovery_path
      assert_response :unauthorized
      assert_equal "Bearer", response.headers["WWW-Authenticate"]
      get discovery_path, headers: {"Authorization" => "Bearer #{BROKER_TOKEN}"}
      assert_response :unauthorized
      get "#{discovery_path}?sandbox_id=#{SANDBOX_ID}", headers: AUTH
      assert_response :bad_request
      assert_equal({"error" => "invalid_request"}, response.parsed_body)

      [["A" * 32, SANDBOX_ID], [SESSION, "A" * 32], [SESSION[1..], SANDBOX_ID], [SESSION, "2" * 33]].each do |ids|
        get discovery_path(*ids), headers: AUTH
        assert_response :not_found
      end

      get discovery_path, headers: AUTH
      assert_response :ok
      assert_equal({"session_id" => SESSION, "sandbox_id" => SANDBOX_ID, "previews" => []}, response.parsed_body)
      assert_empty @broker_requests
    end
  end

  test "discovery only recognizes confirmed running workspaces in the current placement" do
    with_broker(unix: true) do
      record_preview(ID, expires_at: @result.fetch("expires_at"))
      mismatches = {owner: "other", broker_id: "other", project: "other", repository: "other/repo",
        compartment: "other", policy_revision: "other", session_id: ID, sandbox_id: nil}
      mismatches.each do |field, value|
        previous = @workspace[field]
        @workspace.update!(field => value)
        assert_unknown_sandbox
        @workspace.update!(field => previous)
      end
      %w[starting suspended expired exited archived].each do |status|
        @workspace.update!(status: status)
        assert_unknown_sandbox
      end
      @workspace.update!(status: "running", session_id: nil)
      assert_unknown_sandbox
      @workspace.update!(session_id: SESSION)
      assert_unknown_sandbox(discovery_path(SESSION, ID))
      assert_empty @broker_requests
    end
  end

  test "discovery returns only unexpired confirmed receipts for the exact sandbox without mutating records" do
    with_broker(unix: true) do
      freeze_time
      now = Time.now.to_i
      later_id = "a" * 32
      record_preview(later_id, port: 8080, expires_at: now + 90)
      record_preview(ID, expires_at: now + 30)
      record_preview("5" * 32, expires_at: now - 1)
      record_preview("6" * 32, expires_at: now)
      record_preview("7" * 32, expires_at: now + 120, revoked_at: Time.now)
      record_preview("8" * 32)
      other = SandboxOperation.create!(@workspace.attributes.except("id").merge(
        operation_id: "9" * 32, sandbox_id: "b" * 32, status: "suspended"))
      record_preview("c" * 32, workspace: other, expires_at: now + 120)
      preview_records = PreviewOperation.order(:id).map(&:attributes)
      workspace_records = SandboxOperation.order(:id).map(&:attributes)

      get discovery_path, headers: AUTH
      assert_response :ok
      assert_equal "application/json", response.media_type
      assert_equal "no-store", response.headers["Cache-Control"]
      expected = {"session_id" => SESSION, "sandbox_id" => SANDBOX_ID, "previews" => [
        {"preview_id" => ID, "port" => 3000, "expires_at" => now + 30},
        {"preview_id" => later_id, "port" => 8080, "expires_at" => now + 90}
      ]}
      assert expected.eql?(response.parsed_body)
      assert_unknown_sandbox(discovery_path(SESSION, other.sandbox_id))

      travel 90.seconds
      get discovery_path, headers: AUTH
      assert_response :ok
      assert_equal expected.merge("previews" => []), response.parsed_body
      assert_equal preview_records, PreviewOperation.order(:id).map(&:attributes)
      assert_equal workspace_records, SandboxOperation.order(:id).map(&:attributes)
      assert_empty @broker_requests
    end
  end

  test "discovery accepts eight eligible receipts and fails closed instead of truncating overflow" do
    with_broker(unix: true) do
      expiry = @result.fetch("expires_at")
      other = SandboxOperation.create!(@workspace.attributes.except("id").merge(operation_id: "9" * 32, sandbox_id: "b" * 32))
      record_preview("c" * 32, workspace: other, expires_at: expiry)
      8.times { |number| record_preview(format("%032x", number), expires_at: expiry) }

      get discovery_path, headers: AUTH
      assert_response :ok
      assert_equal 8, response.parsed_body.fetch("previews").size

      record_preview(ID, expires_at: expiry)
      get discovery_path, headers: AUTH
      assert_response :bad_gateway
      assert_equal({"error" => "broker_unconfirmed"}, response.parsed_body)
      assert_empty @broker_requests
    end
  end

  test "catalog mode lists, creates, and revokes previews for non-default catalog projects" do
    catalog_dir = Dir.mktmpdir("ap-disp-preview-catalog-")
    begin
      rev = init_catalog_git_repo(catalog_dir)
      with_broker do
        configure(@broker_url,
          "DISPATCHER_CATALOG_PATH" => catalog_dir,
          "DISPATCHER_POLICY_REVISION" => rev)
        other_session = "a" * 32
        other_sandbox = "b" * 32
        other_workspace = SandboxOperation.create!(
          owner: "operator",
          broker_id: "test-broker",
          project: "acme/web",
          compartment: "acme",
          repository: "acme/web",
          policy_revision: rev,
          operation_id: "c" * 32,
          sandbox_id: other_sandbox,
          session_id: other_session,
          launch_digest: "digest-other",
          status: "running"
        )

        get discovery_path(other_session, other_sandbox), headers: AUTH
        assert_response :ok
        assert_equal({"session_id" => other_session, "sandbox_id" => other_sandbox, "previews" => []}, response.parsed_body)

        catalog_claims = @claims.merge(
          "session_id" => other_session,
          "sub" => other_sandbox,
          "project" => "scratch",
          "compartment" => "personal",
          "repository" => "scratch",
          "policy_revision" => rev
        )
        catalog_result = @result.merge("sandbox_id" => other_sandbox)
        reply 200, catalog_result
        submit(sign(catalog_claims, header: {alg: "EdDSA", typ: "ap-preview-request+jwt"}))
        assert_response :ok
        assert_equal catalog_result, response.parsed_body

        get discovery_path(other_session, other_sandbox), headers: AUTH
        assert_response :ok
        assert_equal 1, response.parsed_body.fetch("previews").size

        reply 200, preview_id: ID, status: "revoked"
        revoke(sign(
          @scope.merge("sub" => ID, "session_id" => other_session, "project" => "scratch",
            "compartment" => "personal", "repository" => "scratch", "policy_revision" => rev),
          header: {alg: "EdDSA", typ: "ap-preview-revoke+jwt"}
        ))
        assert_response :ok
        assert other_workspace.reload
      end
    ensure
      FileUtils.rm_rf(catalog_dir)
    end
  end

  private

  def discovery_path(session_id = SESSION, sandbox_id = SANDBOX_ID)
    "/v1/workspaces/#{session_id}/#{sandbox_id}/previews"
  end

  def assert_unknown_sandbox(path = discovery_path)
    get path, headers: AUTH
    assert_response :not_found
    assert_equal({"error" => "unknown_sandbox"}, response.parsed_body)
  end

  def record_preview(preview_id, workspace: @workspace, port: 3000, **receipt)
    PreviewOperation.create!(sandbox_operation: workspace, preview_id: preview_id, port: port, launch_digest: "digest", **receipt)
  end

  def token(changes = {})
    sign(@claims.merge(changes), header: {alg: "EdDSA", typ: "ap-preview-request+jwt"})
  end

  def revoke_token(changes = {})
    sign(@scope.merge("sub" => ID).merge(changes), header: {alg: "EdDSA", typ: "ap-preview-revoke+jwt"})
  end

  def submit(launch)
    post PATH, params: {launch: launch}, headers: AUTH, as: :json
  end

  def revoke(launch)
    post "#{PATH}/#{ID}/revoke", params: {launch: launch}, headers: AUTH, as: :json
  end

  def assert_forwarded(path, launch)
    method, target, headers, body = @broker_requests.pop(true)
    assert_equal ["POST", path], [method, target]
    assert_equal "Bearer #{BROKER_TOKEN}", headers.fetch("authorization")
    assert_equal({"launch" => launch}, JSON.parse(body))
  end

  def init_catalog_git_repo(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "routes.yml"), "claude-code:\n  provider: anthropic\n  billing: subscription\n  priority: 1\n  inference_policies: [unrestricted, usa-no-train]\n  allowed_harnesses: [pi]\n")
    File.write(File.join(dir, "models.yml"), "models:\n  - id: claude-opus-5-5\n    route: claude-code\n    harnesses: [pi]\n")
    File.write(File.join(dir, "templates/github.yml"), "name: github\nscope: reusable\ninference_policy: usa-no-train\nharness: pi\nmodel: claude-opus-5-5\nmodel_set: [claude-opus-5-5]\nmodel_route: claude-code\n")
    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: github
      projects:
        - name: acme/web
          title: Acme
          compartment: acme
          inference_policy: usa-no-train
          repositories:
            - url: https://github.com/acme/web.git
              path: /work/web
          default_template: github
    YAML
    raise "git init failed" unless system("git", "-C", dir, "init", "-b", "main", out: File::NULL, err: File::NULL)
    system("git", "-C", dir, "config", "user.name", "Test")
    system("git", "-C", dir, "config", "user.email", "test@example.com")
    system("git", "-C", dir, "add", ".")
    raise "git commit failed" unless system("git", "-C", dir, "commit", "-m", "init", out: File::NULL, err: File::NULL)
    `git -C #{Shellwords.escape(dir)} rev-parse HEAD`.strip
  end
end
