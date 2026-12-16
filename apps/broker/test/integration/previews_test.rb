require_relative "../support/placements_test_case"

class PreviewsTest < PlacementsTest
  setup do
    PreviewGrant.delete_all
    @env["BROKER_PREVIEW_TOKEN"] = SecureRandom.hex(32)
    configure
    @session = SecureRandom.hex(16)
    submit(workspace_launch(@session))
    assert_response :ok
    @sandbox = response.parsed_body.fetch("sandbox_id")
    @provider.requests.pop
    @id = SecureRandom.hex(16)
    base = payload(launch).except("command", "cpus", "memory_mib")
    @claims = base.merge(
      "jti" => @id, "sub" => @sandbox, "session_id" => @session, "exp" => base.fetch("iat") + 60,
      "port" => 3000, "audience" => "operator", "lease_seconds" => 600)
  end

  test "an existing workspace receives one bounded operator route, with independent gateway pulses" do
    request = preview_request
    token = connect(request)
    lease = CompactJws.verify(token, @runtime_key, type: "ap-preview+jwt")
    expiry = SandboxLease.sole.expires_at
    assert_equal @claims.slice("jti", "sub", "session_id", "project", "compartment", "port", "audience")
      .merge("aud" => "lab-runtime", "iat" => PreviewGrant.sole.issued_at, "exp" => expiry), lease
    assert_equal({"preview_id" => @id, "sandbox_id" => @sandbox, "port" => 3000, "audience" => "operator",
      "expires_at" => expiry, "status" => "connected"}, response.parsed_body)
    assert_equal token, connect(request)
    assert_equal 1, PreviewGrant.count
    assert_equal 1, SandboxLease.count
    pulse(token)
    assert_response :ok
    proof = CompactJws.verify(response.parsed_body.fetch("pulse"), @runtime_key, type: "ap-preview-pulse+jwt")
    assert_equal({"aud" => "lab-runtime", "sub" => @id, "lease_sha256" => Digest::SHA256.hexdigest(token),
      "iat" => proof.fetch("iat"), "exp" => proof.fetch("iat") + 15}, proof)
    travel_to(Time.at(expiry - 3)) do
      pulse(token)
      assert_response :ok
      assert_equal expiry, payload(response.parsed_body.fetch("pulse")).fetch("exp")
    end
    travel_to(Time.at(expiry)) do
      pulse(token)
      assert_error 403, "preview_not_authorized"
    end
    assert @provider.requests.empty?
  end

  test "only a previously reserved request retries past its short authorization window" do
    request = preview_request
    token = connect(request)
    travel 65.seconds do
      assert_equal token, connect(request)
      create_preview(preview_request("jti" => SecureRandom.hex(16)))
      assert_error 403, "launch_not_authorized"
      assert @provider.requests.empty?
    end
  end

  test "invalid encodings and non-JSON preview receipts never confirm" do
    ["/*comment*/#{JSON.generate(preview_id: @id, status: "connected")}", "\xff".b].each do |body|
      @provider.replies << ->(_) { ["200 OK", body] }
      create_preview(preview_request)
      assert_error 502, "provisioner_unconfirmed"
    end
  end

  test "no unsigned, mismatched, overbroad or cross-session binding reaches the Provisioner" do
    create_preview(preview_request, @env.fetch("BROKER_PREVIEW_TOKEN"))
    assert_error 401, "unauthorized"
    create_preview(CompactJws.sign(@claims, @broker, type: "ap-preview-request+jwt"))
    assert_error 403, "launch_not_authorized"
    create_preview(CompactJws.sign(@claims, @operator))
    assert_error 403, "launch_not_authorized"
    [{"aud" => "other"}, {"session_id" => SecureRandom.hex(16)}, {"sub" => SecureRandom.hex(16)},
      {"audience" => "public"}, {"port" => 80}, {"port" => 65536}, {"port" => 3000.0}, {"lease_seconds" => 0},
      {"lease_seconds" => 3601}, {"project" => "other"}, {"compartment" => "other"}, {"policy_revision" => "old"},
      {"exp" => @claims.fetch("iat")}, {"exp" => @claims.fetch("iat") + 61}, {"host" => "127.0.0.1"}].each do |change|
      create_preview(preview_request(change))
      assert_error 403, "launch_not_authorized"
    end
    @env.delete("BROKER_PREVIEW_TOKEN")
    configure
    create_preview(preview_request)
    assert_error 403, "launch_not_authorized"
    assert_empty PreviewGrant.all
    assert @provider.requests.empty?
  end

  test "revocation, including after an uncertain registration, fences new pulses and exact replay" do
    request = preview_request
    @provider.replies << ->(_) { ["200 OK", JSON.generate(preview_id: @id, status: "connected", extra: true)] }
    create_preview(request)
    assert_error 502, "provisioner_unconfirmed"
    token = @provider.requests.pop.body.fetch("lease")
    assert_equal token, connect(request)
    create_preview(preview_request("port" => 4000))
    assert_error 409, "operation_conflict"
    revoke("session_id" => SecureRandom.hex(16))
    assert_error 403, "launch_not_authorized"
    pulse(token)
    assert_response :ok
    2.times do
      revoke
      assert_response :ok
      assert_equal({"preview_id" => @id, "status" => "revoked"}, response.parsed_body)
    end
    pulse(token)
    assert_error 403, "preview_not_authorized"
    create_preview(request)
    assert_error 409, "operation_conflict"
    assert @provider.requests.empty?
  end

  test "pulses require the exact authorized lease, same gateway, current placement and policy" do
    token = connect(preview_request)
    pulse(token, @env.fetch("BROKER_DISPATCHER_TOKEN"))
    assert_error 401, "unauthorized"
    pulse(token + "x")
    assert_error 403, "preview_not_authorized"
    %w[BROKER_PREVIEW_TOKEN BROKER_RUNTIME_ID BROKER_POLICY_REVISION].each do |key|
      original = @env[key]
      @env[key] = SecureRandom.hex(32)
      configure
      pulse(token)
      assert_error 403, "preview_not_authorized"
      @env[key] = original
    end
    @operator_pem.rewind
    @operator_pem.write(OpenSSL::PKey.generate_key("ED25519").public_to_pem)
    @operator_pem.flush
    configure
    pulse(token)
    assert_error 403, "preview_not_authorized"
    @operator_pem.rewind
    @operator_pem.write(@operator.public_to_pem)
    @operator_pem.flush
    configure
    SandboxLease.sole.confirm!("suspended")
    pulse(token)
    assert_error 403, "preview_not_authorized"
    create_preview(preview_request("jti" => SecureRandom.hex(16)))
    assert_error 409, "operation_conflict"
    assert @provider.requests.empty?
  end

  test "a late success from the Provisioner cannot revive a revoked route" do
    @provider.replies << lambda do |_|
      PreviewGrant.with_connection { PreviewGrant.sole.update!(revoked_at: Time.now) }
      ["200 OK", JSON.generate(preview_id: @id, status: "connected")]
    end
    create_preview(preview_request)
    assert_error 409, "operation_conflict"
    pulse(@provider.requests.pop.body.fetch("lease"))
    assert_error 403, "preview_not_authorized"
  end

  test "the per-workspace limit counts reservations, but not revoked grants" do
    PreviewGrant::MAX_PER_SANDBOX.times do
      @id = SecureRandom.hex(16)
      connect(preview_request("jti" => @id))
    end
    create_preview(preview_request)
    assert_error 409, "capacity_exhausted"
    assert @provider.requests.empty?
    revoke
    assert_response :ok
    @id = @claims.fetch("jti")
    connect(preview_request)
  end

  test "gateway identity cannot be shared with neighboring services" do
    @env["BROKER_PREVIEW_TOKEN"] = @env.fetch("BROKER_DISPATCHER_TOKEN")
    assert_raises(ArgumentError) { configure }
  end

  test "catalog mode authorizes previews for workspaces belonging to non-default catalog projects" do
    catalog_dir = Dir.mktmpdir("ap-broker-preview-catalog-")
    begin
      rev = init_catalog_git_repo(catalog_dir)
      @env["BROKER_CATALOG_PATH"] = catalog_dir
      @env["BROKER_POLICY_REVISION"] = rev
      configure

      session_id = SecureRandom.hex(16)
      now = Time.now.to_i
      ws_token = CompactJws.sign({
        "aud" => @env.fetch("BROKER_ID"),
        "jti" => SecureRandom.hex(16),
        "project" => "acme/web",
        "compartment" => "acme",
        "policy_revision" => rev,
        "iat" => now,
        "exp" => now + 60,
        "repository" => "acme/web",
        "cpus" => 1,
        "memory_mib" => 512,
        "lease_seconds" => 600,
        "workspace" => {"session_id" => session_id, "resume_from" => nil}
      }, @operator)
      submit(ws_token)
      assert_response :ok
      sandbox_id = response.parsed_body.fetch("sandbox_id")
      @provider.requests.pop

      preview_id = SecureRandom.hex(16)
      req = CompactJws.sign({
        "aud" => @env.fetch("BROKER_ID"),
        "jti" => preview_id,
        "sub" => sandbox_id,
        "session_id" => session_id,
        "project" => "scratch",
        "compartment" => "personal",
        "repository" => "scratch",
        "policy_revision" => rev,
        "iat" => now,
        "exp" => now + 60,
        "port" => 3000,
        "audience" => "operator",
        "lease_seconds" => 300
      }, @operator, type: "ap-preview-request+jwt")
      @provider.replies << ->(_) { ["200 OK", JSON.generate(preview_id: preview_id, status: "connected")] }
      create_preview(req)
      assert_response :ok
      assert_equal preview_id, response.parsed_body.fetch("preview_id")
      @provider.requests.pop

      rev_token = CompactJws.sign({
        "aud" => @env.fetch("BROKER_ID"),
        "sub" => preview_id,
        "session_id" => session_id,
        "project" => "scratch",
        "compartment" => "personal",
        "repository" => "scratch",
        "policy_revision" => rev,
        "iat" => now,
        "exp" => now + 60
      }, @operator, type: "ap-preview-revoke+jwt")
      post "/v1/previews/#{preview_id}/revoke", params: JSON.generate(launch: rev_token), headers: headers
      assert_response :ok
      assert_equal({"preview_id" => preview_id, "status" => "revoked"}, response.parsed_body)
    ensure
      FileUtils.rm_rf(catalog_dir)
    end
  end

  private

  def preview_request(changes = {})
    CompactJws.sign(@claims.merge(changes), @operator, type: "ap-preview-request+jwt")
  end

  def create_preview(token, bearer = @env.fetch("BROKER_DISPATCHER_TOKEN"))
    post "/v1/previews", params: JSON.generate(launch: token), headers: headers(bearer)
  end

  def revoke(changes = {})
    claims = @claims.except("jti", "audience", "port", "lease_seconds").merge("sub" => @id).merge(changes)
    token = CompactJws.sign(claims, @operator, type: "ap-preview-revoke+jwt")
    post "/v1/previews/#{@id}/revoke", params: JSON.generate(launch: token), headers: headers
  end

  def pulse(token, bearer = @env.fetch("BROKER_PREVIEW_TOKEN"))
    post "/v1/previews/pulse", params: JSON.generate(lease: token), headers: headers(bearer)
  end

  def connect(request)
    @provider.replies << ->(_) { ["200 OK", JSON.generate(preview_id: @id, status: "connected")] }
    create_preview(request)
    assert_response :ok
    forwarded = @provider.requests.pop
    assert_equal "/v1/previews", forwarded.path
    assert_equal "Bearer #{@env.fetch("BROKER_PROVISIONER_TOKEN")}", forwarded.headers.fetch("authorization")
    assert_equal ["lease"], forwarded.body.keys
    forwarded.body.fetch("lease")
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
