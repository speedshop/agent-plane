require_relative "../support/placements_test_case"

class DirtyTreeLaunchTest < PlacementsTest
  setup do
    @host = Tempfile.create("host-key")
    @host_key = SecureRandom.hex(32)
    @host.write(@host_key)
    @host.flush
    @env.merge!(
      "BROKER_HOST_KEY_FILE" => @host.path,
      "BROKER_PI_MODEL" => "local/model",
      "BROKER_CLAUDE_MODEL" => "claude-test",
      "BROKER_MAX_MEMORY_MIB" => "2048"
    )
    @session_id = SecureRandom.hex(16)
    configure
  end

  teardown do
    ScratchSnapshot.delete_all
    @host.close
    File.unlink(@host.path)
  end

  test "scratch snapshot upload binds git_ref to session, embeds scratch_git_url into WorkspaceDemand lease, and rejects cross-session refs" do
    scratch_ref = "refs/scratch/snap0123456789abcdef"
    scratch_url = "http://127.0.0.1:9418/v1/sessions/#{@session_id}/scratch_git/snap0123456789abcdef?token=signedtok"

    @provider.replies << ->(req) do
      assert_equal "POST", req.method
      assert_equal "/v1/sessions/#{@session_id}/scratch_snapshot", req.path
      assert_equal "feat/dirty", req.headers["x-agent-plane-scratch-branch"]
      [201, JSON.generate({"session_id" => @session_id, "ref" => scratch_ref, "scratch_git_url" => scratch_url})]
    end

    post "/v1/sessions/#{@session_id}/scratch_snapshot",
      params: "# v2 git bundle\nfake-bundle-bytes",
      headers: headers.merge(
        "Content-Type" => "application/octet-stream",
        "X-Agent-Plane-Scratch-Branch" => "feat/dirty"
      )

    assert_response :created
    body = response.parsed_body
    assert_equal @session_id, body["session_id"]
    assert_equal scratch_ref, body["ref"]
    assert_nil body["scratch_git_url"], "Broker must not leak internal scratch_git_url to Dispatcher/client"
    @provider.requests.pop(true)

    # Rejects unknown scratch ref
    place(hosted("workspace_seconds" => 90, "git_ref" => "refs/scratch/doesnotexist"))
    assert_error 403, "launch_not_authorized"

    # Rejects cross-session scratch ref
    other_session = SecureRandom.hex(16)
    place(hosted("session_id" => other_session, "workspace_seconds" => 90, "git_ref" => scratch_ref))
    assert_error 403, "launch_not_authorized"

    # Accepts valid session-bound scratch ref
    provider_status("running")
    place(hosted("workspace_seconds" => 90, "git_ref" => scratch_ref))
    assert_response :ok

    lease = HarnessLease.sole
    assert_equal scratch_ref, lease.git_ref
    grant = payload(@provider.requests.pop(true).body.fetch("lease"))
    tokens = decrypt(grant)
    demand_key = tokens.fetch("demand_key")

    # First workspace demand embeds scratch_git_url and git_ref into the signed SandboxLease
    demand(lease, demand_key)
    assert_response :ok

    sandbox_jwt = @provider.requests.pop(true).body.fetch("lease")
    sandbox_claims = payload(sandbox_jwt)
    assert_equal scratch_url, sandbox_claims.dig("workspace", "scratch_git_url")
    assert_equal scratch_ref, sandbox_claims.dig("workspace", "git_ref")

    # Revoking session deletes ScratchSnapshot records and notifies provisioner
    sandbox_id = response.parsed_body.fetch("sandbox_id")
    @provider.replies << ->(_req) { [200, JSON.generate({"sandbox_id" => sandbox_id, "status" => "suspended"})] }
    @provider.replies << ->(_req) { [200, JSON.generate({"harness_id" => lease.harness_id, "status" => "suspended"})] }
    @provider.replies << ->(req) do
      assert_equal "POST", req.method
      assert_equal "/v1/sessions/#{@session_id}/revoke", req.path
      [200, JSON.generate({"session_id" => @session_id, "cancelled_sandboxes" => [], "scratch_git_cleaned" => true})]
    end
    post "/v1/sessions/#{@session_id}/revoke", headers: headers
    assert_response :ok
    assert_equal 0, ScratchSnapshot.where(session_id: @session_id).count
  end

  private

  def bindings
    payload(launch).slice("aud", "project", "compartment", "policy_revision", "repository", "iat", "exp")
      .merge("session_id" => @session_id)
  end

  def hosted(overrides = {})
    claims = bindings.merge("jti" => SecureRandom.hex(16), "harness" => "pi", "interface" => "rpc",
      "model_id" => "local/model", "lease_seconds" => 300, "resume_from" => nil, "sandbox_id" => nil)
    CompactJws.sign(claims.merge(overrides), @operator, type: "ap-host+jwt")
  end

  def place(token)
    post "/v1/harnesses", params: JSON.generate(launch: token), headers: headers
  end

  def demand(lease, key, after: "new", issued: Time.now.to_i)
    msg = ["ap-workspace-demand-v1", lease.harness_id, after, issued].join("\n")
    sig = OpenSSL::HMAC.hexdigest("SHA256", key, msg)
    post "/v1/harnesses/#{lease.harness_id}/workspace",
      params: JSON.generate(launch: "v1.#{issued}.#{after}.#{sig}"),
      headers: headers
  end

  def provider_status(status)
    @provider.replies << lambda do |request|
      id = request.body ? payload(request.body.fetch("lease")).fetch("sub") : request.path.split("/").last
      ["200 OK", JSON.generate(harness_id: id, status: status)]
    end
  end

  def decrypt(grant)
    bytes = Base64.urlsafe_decode64(grant.fetch("sealed"))
    cipher = OpenSSL::Cipher.new("aes-256-gcm").decrypt
    cipher.key = [@host_key].pack("H*")
    cipher.iv = bytes.byteslice(0, 12)
    cipher.auth_tag = bytes.byteslice(-16, 16)
    cipher.auth_data = "ap-harness-v1:#{grant.fetch("aud")}:#{grant.fetch("sub")}"
    JSON.parse(cipher.update(bytes.byteslice(12...-16)) + cipher.final)
  end
end
